"""AI Router : sélection du fournisseur, appel, repli, statistiques.

Adaptateur actuel : « openai » (API compatible OpenAI /chat/completions).
Pour ajouter un format, écrire un adaptateur dans ADAPTERS — rien d'autre à changer.
"""
import logging
import time
from datetime import timedelta

import requests
from sqlalchemy import func, or_

from extensions import db
from models_ai import AICredential, AIModel, AIProvider, AIRequestLog, utcnow
from ai_center.security import decrypt_secret, free_only, validate_provider_url

logger = logging.getLogger(__name__)

MAX_ATTEMPTS = 3                       # tentatives totales par requête (contrôlées)
CONNECT_TIMEOUT, READ_TIMEOUT = 5, 60
PASSTHROUGH = ("messages", "temperature", "top_p", "max_tokens", "stop", "presence_penalty",
               "frequency_penalty", "seed", "response_format", "tools", "tool_choice")


# ------------------------------------------------------------ adaptateurs ----
def _auth_headers(provider: AIProvider, secret):
    h = {"Content-Type": "application/json"}
    if provider.auth_type == "bearer" and secret:
        h["Authorization"] = f"Bearer {secret}"
    elif provider.auth_type == "header" and secret and provider.auth_header:
        h[provider.auth_header] = secret
    return h


def openai_chat(provider, secret, body):
    return requests.post(provider.base_url.rstrip("/") + "/chat/completions", json=body,
                         headers=_auth_headers(provider, secret),
                         timeout=(CONNECT_TIMEOUT, READ_TIMEOUT), allow_redirects=False)


def openai_ping(provider, secret):
    return requests.get(provider.base_url.rstrip("/") + "/models",
                        headers=_auth_headers(provider, secret),
                        timeout=(CONNECT_TIMEOUT, 10), allow_redirects=False)


ADAPTERS = {"openai": {"chat": openai_chat, "ping": openai_ping}}


# ------------------------------------------------------------- utilitaires ----
def _since(**kw):
    return utcnow() - timedelta(**kw)


def tokens_today(provider_id) -> int:
    day = utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    q = db.session.query(func.coalesce(func.sum(func.coalesce(AIRequestLog.input_tokens, 0) +
                                                func.coalesce(AIRequestLog.output_tokens, 0)), 0))
    return int(q.filter(AIRequestLog.provider_id == provider_id, AIRequestLog.created_at >= day).scalar() or 0)


def _has_images(messages):
    for m in messages:
        c = m.get("content") if isinstance(m, dict) else None
        if isinstance(c, list) and any(isinstance(p, dict) and p.get("type") == "image_url" for p in c):
            return True
    return False


def _extract_tokens(data, body, reply_text):
    usage = data.get("usage") if isinstance(data, dict) else None
    if isinstance(usage, dict) and isinstance(usage.get("prompt_tokens"), int):
        return usage["prompt_tokens"], int(usage.get("completion_tokens") or 0), "measured"
    # Pas d'info du fournisseur : estimation (≈ 4 caractères / token), clairement marquée.
    return max(1, len(str(body.get("messages", ""))) // 4), max(0, len(reply_text or "") // 4), "estimated"


def candidates(alias, payload):
    q = (db.session.query(AIModel, AIProvider).join(AIProvider, AIProvider.id == AIModel.provider_id)
         .filter(AIModel.enabled.is_(True), AIProvider.enabled.is_(True),
                 or_(AIModel.alias == alias, AIModel.model_id == alias)))
    if free_only():
        q = q.filter(AIProvider.is_free.is_(True), AIModel.is_free.is_(True))
    rows = q.order_by(AIProvider.priority, AIModel.priority, AIModel.id).all()
    out = []
    for m, p in rows:
        caps = set(m.capabilities or ["chat"])
        if payload.get("tools") and "tools" not in caps:
            continue
        if _has_images(payload.get("messages", [])) and "vision" not in caps:
            continue
        out.append((m, p))
    return out


def usable_credentials(provider):
    now = utcnow()
    creds = (provider.credentials.filter(AICredential.enabled.is_(True),
                                         AICredential.status != "auth_error").all())
    creds = [c for c in creds if (not c.cooldown_until or c.cooldown_until <= now)
             and (not c.expires_at or c.expires_at > now)]
    creds.sort(key=lambda c: (c.last_used_at is not None, c.last_used_at or now))  # rotation
    return creds


# ------------------------------------------------------------- test de clé ----
def probe(provider, secret):
    """Teste une clé auprès du fournisseur. Retourne (statut, erreur, liste_de_modèles)."""
    url, err = validate_provider_url(provider.base_url)
    if err:
        return "error", err, []
    try:
        r = ADAPTERS.get(provider.adapter, ADAPTERS["openai"])["ping"](provider, secret)
    except requests.RequestException as e:
        return "error", f"Fournisseur injoignable ({type(e).__name__})", []
    if r.status_code in (401, 403):
        return "auth_error", f"Clé refusée par le fournisseur (HTTP {r.status_code})", []
    if r.status_code >= 400:
        return "error", f"Réponse inattendue du fournisseur (HTTP {r.status_code})", []
    models = []
    try:
        data = r.json()
        items = data.get("data") if isinstance(data, dict) else None
        models = [m for m in (items or []) if isinstance(m, dict) and m.get("id")]
    except ValueError:
        pass
    return "ok", "", models


def test_credential(cred: AICredential):
    provider = cred.provider
    secret = decrypt_secret(cred.secret_enc)
    cred.last_tested_at = provider.last_checked_at = utcnow()
    if secret is None:
        status, error = "error", "Clé illisible (FERNET_KEY modifiée ?)"
    else:
        status, error, _ = probe(provider, secret)
    cred.status, cred.last_error = status, (error or None)
    provider.last_status = status
    db.session.commit()
    return status


# ---------------------------------------------------------------- routage ----
def route_chat(platform, payload, ip):
    """Retourne (réponse_json, code_http). Journalise toujours le résultat."""
    t0 = time.time()
    alias = str(payload.get("model") or "").strip()

    def finish(status, http, body=None, **kw):
        db.session.add(AIRequestLog(platform_id=platform.id, model_alias=alias[:160], status=status,
                                    http_status=http, latency_ms=int((time.time() - t0) * 1000), ip=ip, **kw))
        db.session.commit()
        return body, http

    def err(msg, code, typ):
        return {"error": {"message": msg, "type": typ}}

    if not alias or not isinstance(payload.get("messages"), list) or not payload["messages"]:
        return finish("invalid", 400, err("« model » et « messages » sont requis.", 400, "invalid_request"))
    if payload.get("stream"):
        return finish("invalid", 400, err("Le streaming n’est pas encore pris en charge.", 400, "invalid_request"))

    allowed = platform.allowed_models or ["*"]
    if "*" not in allowed and alias not in allowed:
        return finish("forbidden", 403, err("Modèle non autorisé pour cette plateforme.", 403, "forbidden"))

    recent = AIRequestLog.query.filter(AIRequestLog.platform_id == platform.id,
                                       AIRequestLog.created_at >= _since(seconds=60)).count()
    if platform.rpm_limit and recent >= platform.rpm_limit:
        return finish("rate_limited", 429, err("Limite de requêtes par minute atteinte.", 429, "rate_limit"))
    if platform.daily_request_limit:
        day = utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
        if AIRequestLog.query.filter(AIRequestLog.platform_id == platform.id,
                                     AIRequestLog.created_at >= day).count() >= platform.daily_request_limit:
            return finish("rate_limited", 429, err("Quota journalier de la plateforme atteint.", 429, "rate_limit"))

    attempts, last_msg = 0, None
    for model, provider in candidates(alias, payload):
        if attempts >= MAX_ATTEMPTS:
            break
        if provider.rpm_limit and AIRequestLog.query.filter(
                AIRequestLog.provider_id == provider.id, AIRequestLog.created_at >= _since(seconds=60)).count() >= provider.rpm_limit:
            continue
        if provider.daily_token_limit and tokens_today(provider.id) >= provider.daily_token_limit:
            continue
        url, uerr = validate_provider_url(provider.base_url)
        if uerr:
            provider.last_status = "blocked"
            db.session.commit()
            continue
        adapter = ADAPTERS.get(provider.adapter)
        if not adapter:
            continue
        body = {k: payload[k] for k in PASSTHROUGH if k in payload}
        body["model"] = model.model_id
        if model.max_output_tokens and isinstance(body.get("max_tokens"), int):
            body["max_tokens"] = min(body["max_tokens"], model.max_output_tokens)

        for cred in usable_credentials(provider):
            if attempts >= MAX_ATTEMPTS:
                break
            secret = decrypt_secret(cred.secret_enc)
            if secret is None and provider.auth_type != "none":
                continue
            attempts += 1
            cred.last_used_at = utcnow()
            try:
                r = adapter["chat"](provider, secret, body)
            except requests.RequestException as e:
                cred.last_error, last_msg = type(e).__name__, "Fournisseur injoignable."
                provider.last_status = "unreachable"
                db.session.commit()
                continue
            provider.last_checked_at = utcnow()
            if r.status_code == 200:
                try:
                    data = r.json()
                except ValueError:
                    last_msg = "Réponse fournisseur invalide."
                    continue
                text = ""
                try:
                    text = data["choices"][0]["message"].get("content") or ""
                except (KeyError, IndexError, TypeError, AttributeError):
                    pass
                tin, tout, src = _extract_tokens(data, body, text if isinstance(text, str) else "")
                cred.status, cred.last_error, provider.last_status = "ok", None, "ok"
                data["x_indpns"] = {"provider": provider.slug, "model": model.model_id}
                platform.last_used_at = utcnow()
                return finish("success", 200, data, provider_id=provider.id, model_id=model.model_id,
                              attempts=attempts, input_tokens=tin, output_tokens=tout, tokens_source=src)
            if r.status_code in (401, 403):
                cred.status, cred.last_error = "auth_error", f"HTTP {r.status_code}"
                last_msg = "Authentification fournisseur refusée."
            elif r.status_code == 429:
                try:
                    wait = min(int(r.headers.get("Retry-After", "60")), 3600)
                except ValueError:
                    wait = 60
                cred.cooldown_until = utcnow() + timedelta(seconds=max(wait, 1))
                cred.last_error, last_msg = "HTTP 429", "Quota fournisseur épuisé."
            elif 400 <= r.status_code < 500:   # requête invalide : inutile de réessayer ailleurs
                db.session.commit()
                return finish("invalid", 400, err("Requête refusée par le fournisseur.", 400, "invalid_request"),
                              provider_id=provider.id, model_id=model.model_id, attempts=attempts,
                              error=f"HTTP {r.status_code}")
            else:
                cred.last_error, last_msg = f"HTTP {r.status_code}", "Erreur du fournisseur."
                provider.last_status = "error"
            db.session.commit()

    if attempts == 0:
        msg = ("Aucune ressource gratuite disponible pour ce modèle (mode FREE PROVIDERS ONLY)."
               if free_only() else "Aucun fournisseur disponible pour ce modèle.")
        return finish("no_capacity", 503, err(msg, 503, "no_capacity"))
    return finish("error", 502, err(last_msg or "Tous les fournisseurs ont échoué.", 502, "upstream_error"),
                  attempts=attempts, error=last_msg)
