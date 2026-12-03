"""Routes INDPNS AI Center.

  /ai-center/*          pages d'administration (propriétaire uniquement)
  /ai-gateway/v1/*      passerelle API pour les plateformes INDPNS (clé aic_…)
"""
import re
from datetime import timedelta

from flask import Blueprint, flash, jsonify, redirect, render_template, request
from sqlalchemy import func

from extensions import db
from models_ai import (AIAdminLog, AICredential, AIModel, AIPlatform, AIProvider,
                       AIRequestLog, utcnow)
from ai_center import catalog, router
from ai_center.security import (audit, check_csrf, client_ip, csrf_token, decrypt_secret, encrypt_secret, free_only,
                                hash_platform_key, new_platform_key, owner_required, set_setting,
                                validate_provider_url, get_setting)

ai_center_bp = Blueprint("ai_center", __name__, url_prefix="/ai-center")
ai_gateway_bp = Blueprint("ai_gateway", __name__, url_prefix="/ai-gateway/v1")

PRESETS = [(p.name, p.slug, p.base_url) for p in catalog.PRESET_LIST]  # suggestions d'URL
CAPABILITIES = ["chat", "tools", "vision", "json"]
PLATFORM_HINTS = ["Mindus Forge", "INDPNS Market", "INDPNS Cloud", "INDPNS Pay"]


# ============================================================ utilitaires ====
@ai_center_bp.after_request
def _no_store(resp):
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    resp.headers["X-Robots-Tag"] = "noindex"
    return resp


@ai_center_bp.context_processor
def _ctx():
    return {"ai_csrf": csrf_token(), "ai_free_only": free_only()}


@ai_center_bp.before_request
def _guard():
    """Toutes les pages : propriétaire obligatoire ; tous les POST : CSRF."""
    resp = owner_required(lambda: None)()
    if resp is not None:
        return resp
    if request.method == "POST":
        check_csrf()


def _int(name, default=None, lo=0, hi=10**9):
    raw = (request.form.get(name) or "").strip()
    if not raw:
        return default
    try:
        return max(lo, min(hi, int(raw)))
    except ValueError:
        return default


def _slug(text):
    return re.sub(r"[^a-z0-9-]+", "-", (text or "").lower()).strip("-")[:60]


def _day_start():
    return utcnow().replace(hour=0, minute=0, second=0, microsecond=0)


# ================================================================ Overview ====
@ai_center_bp.get("/")
def overview():
    providers = AIProvider.query.all()
    active = [p for p in providers if p.enabled]
    unavailable = []
    for p in active:
        if not router.usable_credentials(p) and p.auth_type != "none":
            unavailable.append((p, "Aucune clé utilisable"))
        elif p.last_status in ("error", "unreachable", "blocked", "auth_error"):
            unavailable.append((p, f"Dernier statut : {p.last_status}"))
    day = _day_start()
    total_req = AIRequestLog.query.count()
    tin, tout = db.session.query(func.coalesce(func.sum(AIRequestLog.input_tokens), 0),
                                 func.coalesce(func.sum(AIRequestLog.output_tokens), 0)).one()
    quotas = [(p, router.tokens_today(p.id)) for p in active if p.daily_token_limit]
    n_models = AIModel.query.filter_by(enabled=True).count()
    if not active or not n_models:
        health = ("Non configuré", "warn")
    elif unavailable and len(unavailable) >= len(active):
        health = ("Indisponible", "bad")
    elif unavailable:
        health = ("Dégradé", "warn")
    else:
        health = ("Opérationnel", "ok")
    return render_template("ai_center/overview.html", tab="overview", n_providers=len(providers),
                           n_active=len(active), n_models=n_models, total_req=total_req,
                           today_req=AIRequestLog.query.filter(AIRequestLog.created_at >= day).count(),
                           tokens_total=int(tin) + int(tout), unavailable=unavailable, quotas=quotas,
                           health=health, n_platforms=AIPlatform.query.count())


# =============================================================== Providers ====
@ai_center_bp.get("/providers")
def providers():
    return render_template("ai_center/providers.html", tab="providers",
                           items=AIProvider.query.order_by(AIProvider.priority, AIProvider.name).all(),
                           presets=PRESETS)


def _fill_provider(p):
    name = (request.form.get("name") or "").strip()
    url, err = validate_provider_url(request.form.get("base_url"))
    if not 2 <= len(name) <= 80:
        return "Le nom doit contenir entre 2 et 80 caractères."
    if err:
        return err
    auth = request.form.get("auth_type", "bearer")
    if auth not in ("bearer", "header", "none"):
        return "Type d’authentification invalide."
    header = (request.form.get("auth_header") or "").strip()[:60] or None
    if auth == "header" and not header:
        return "Nom d’en-tête requis pour ce type d’authentification."
    p.name, p.base_url, p.auth_type, p.auth_header = name, url, auth, header
    p.is_free = request.form.get("is_free") == "1"
    p.priority = _int("priority", 100, 0, 9999)
    p.rpm_limit = _int("rpm_limit")
    p.daily_token_limit = _int("daily_token_limit", None, 0, 10**13)
    p.notes = (request.form.get("notes") or "").strip()[:500] or None
    return None


@ai_center_bp.post("/providers")
def provider_create():
    p = AIProvider(slug=_slug(request.form.get("slug") or request.form.get("name")), adapter="openai")
    err = _fill_provider(p)
    if not err and (not p.slug or AIProvider.query.filter_by(slug=p.slug).first()):
        err = "Identifiant technique vide ou déjà utilisé."
    if err:
        flash(err, "error")
    else:
        db.session.add(p)
        audit("provider.create", p.slug)
        db.session.commit()
        flash(f"Fournisseur « {p.name} » ajouté. Ajoutez maintenant une clé API puis un modèle.", "success")
    return redirect("/ai-center/providers")


@ai_center_bp.post("/providers/<int:pid>/update")
def provider_update(pid):
    p = db.get_or_404(AIProvider, pid)
    err = _fill_provider(p)
    if err:
        db.session.rollback()
        flash(err, "error")
    else:
        audit("provider.update", p.slug)
        db.session.commit()
        flash("Fournisseur mis à jour.", "success")
    return redirect("/ai-center/providers")


@ai_center_bp.post("/providers/<int:pid>/toggle")
def provider_toggle(pid):
    p = db.get_or_404(AIProvider, pid)
    p.enabled = not p.enabled
    audit("provider.toggle", f"{p.slug}={p.enabled}")
    db.session.commit()
    return redirect("/ai-center/providers")


@ai_center_bp.post("/providers/<int:pid>/delete")
def provider_delete(pid):
    p = db.get_or_404(AIProvider, pid)
    audit("provider.delete", p.slug)
    db.session.delete(p)
    db.session.commit()
    flash("Fournisseur supprimé (clés et modèles associés inclus).", "success")
    return redirect("/ai-center/providers")


# ================================================================== Models ====
@ai_center_bp.get("/models")
def models():
    return render_template("ai_center/models.html", tab="models", providers=AIProvider.query.order_by(AIProvider.name).all(),
                           items=db.session.query(AIModel, AIProvider).join(AIProvider)
                           .order_by(AIModel.alias, AIProvider.priority, AIModel.priority).all(),
                           capabilities=CAPABILITIES)


def _fill_model(m):
    model_id = (request.form.get("model_id") or "").strip()[:160]
    if not model_id:
        return "Identifiant du modèle requis."
    m.model_id = model_id
    m.alias = (request.form.get("alias") or model_id).strip()[:160]
    m.display_name = (request.form.get("display_name") or "").strip()[:120] or None
    m.capabilities = [c for c in CAPABILITIES if c in request.form.getlist("capabilities")] or ["chat"]
    m.context_window = _int("context_window", None, 1, 10**8)
    m.max_output_tokens = _int("max_output_tokens", None, 1, 10**7)
    m.is_free = request.form.get("is_free") == "1"
    m.priority = _int("priority", 100, 0, 9999)
    return None


@ai_center_bp.post("/models")
def model_create():
    prov = db.session.get(AIProvider, _int("provider_id", 0))
    m = AIModel(provider_id=prov.id if prov else 0)
    err = "Fournisseur introuvable." if not prov else _fill_model(m)
    if err:
        flash(err, "error")
    else:
        db.session.add(m)
        audit("model.create", f"{prov.slug}:{m.model_id}")
        db.session.commit()
        flash("Modèle ajouté.", "success")
    return redirect("/ai-center/models")


@ai_center_bp.post("/models/<int:mid>/update")
def model_update(mid):
    m = db.get_or_404(AIModel, mid)
    err = _fill_model(m)
    if err:
        db.session.rollback()
        flash(err, "error")
    else:
        audit("model.update", m.model_id)
        db.session.commit()
        flash("Modèle mis à jour.", "success")
    return redirect("/ai-center/models")


@ai_center_bp.post("/models/<int:mid>/toggle")
def model_toggle(mid):
    m = db.get_or_404(AIModel, mid)
    m.enabled = not m.enabled
    audit("model.toggle", f"{m.model_id}={m.enabled}")
    db.session.commit()
    return redirect("/ai-center/models")


@ai_center_bp.post("/models/<int:mid>/delete")
def model_delete(mid):
    m = db.get_or_404(AIModel, mid)
    audit("model.delete", m.model_id)
    db.session.delete(m)
    db.session.commit()
    return redirect("/ai-center/models")


# ============================================================== Credentials ====
@ai_center_bp.get("/credentials")
def credentials():
    return render_template("ai_center/credentials.html", tab="credentials", presets=PRESETS,
                           providers=AIProvider.query.order_by(AIProvider.name).all(),
                           items=db.session.query(AICredential, AIProvider).join(AIProvider)
                           .order_by(AIProvider.name, AICredential.id).all())


def _parse_date(name):
    raw = (request.form.get(name) or "").strip()
    if not raw:
        return None
    from datetime import datetime
    try:
        return datetime.strptime(raw, "%Y-%m-%d")
    except ValueError:
        return None


@ai_center_bp.post("/credentials")
def credential_create():
    prov = db.session.get(AIProvider, _int("provider_id", 0))
    secret = (request.form.get("secret") or "").strip()
    label = (request.form.get("label") or "").strip()[:80] or "Clé principale"
    if not prov or len(secret) < 8:
        flash("Fournisseur et clé API (8 caractères minimum) requis.", "error")
    else:
        c = AICredential(provider_id=prov.id, label=label, secret_enc=encrypt_secret(secret), last4=secret[-4:],
                         expires_at=_parse_date("expires_at"),
                         conditions=(request.form.get("conditions") or "").strip()[:300] or None)
        db.session.add(c)
        audit("credential.create", f"{prov.slug}:{label}")
        db.session.commit()
        flash("Clé enregistrée et chiffrée. Elle ne sera plus jamais affichée.", "success")
    return redirect("/ai-center/credentials")


_SKIP_MODELS = ("embed", "whisper", "tts", "guard", "moderation", "rerank", "dall-e", "image", "audio", "transcribe", "speech")


def _import_models(provider, items, limit=40):
    """Déclare les modèles de chat renvoyés par le fournisseur (capacité « chat » seulement :
    ajoutez tools/vision vous-même dans l'onglet Modèles si le fournisseur les déclare)."""
    existing = {m.model_id for m in provider.models}
    added = 0
    for it in items:
        mid = str(it["id"])
        mid = mid[7:] if mid.startswith("models/") else mid
        if mid in existing or any(w in mid.lower() for w in _SKIP_MODELS):
            continue
        pricing = it.get("pricing") if isinstance(it.get("pricing"), dict) else None
        if pricing is not None:
            free = str(pricing.get("prompt")) in ("0", "0.0") and str(pricing.get("completion")) in ("0", "0.0")
            if provider.is_free and not free:
                continue          # fournisseur gratuit : on n'importe que ses modèles gratuits
            is_free = free
        else:
            is_free = provider.is_free
        ctx = it.get("context_length") or it.get("context_window")
        db.session.add(AIModel(provider_id=provider.id, model_id=mid[:160], alias=mid[:160],
                               capabilities=["chat"], context_window=ctx if isinstance(ctx, int) else None,
                               is_free=is_free, enabled=True, priority=100))
        added += 1
        if added >= limit:
            break
    return added


@ai_center_bp.post("/credentials/quick")
def credential_quick():
    """Ajout rapide : on colle la clé ; le fournisseur est détecté, la clé testée, puis activée."""
    secret = (request.form.get("secret") or "").strip()
    if len(secret) < 8 or any(ch.isspace() for ch in secret):
        flash("Collez une clé API valide (sans espace).", "error")
        return redirect("/ai-center/credentials")

    provider, preset, choice = None, None, (request.form.get("provider_choice") or "")
    if choice.startswith("id:") and choice[3:].isdigit():
        provider = db.session.get(AIProvider, int(choice[3:]))
    elif choice.startswith("preset:") and choice[7:] in catalog.PRESETS:
        preset = catalog.PRESETS[choice[7:]]
    else:
        kind, found = catalog.detect(secret)
        if kind == "unsupported":
            flash(f"Clé {found} reconnue, mais ce fournisseur n’est pas encore pris en charge (API non compatible OpenAI).", "error")
            return redirect("/ai-center/credentials")
        if kind == "unknown":
            flash("Fournisseur non reconnu d’après la clé. Choisissez-le dans la liste « Fournisseur » puis réessayez "
                  "(la clé n’a été envoyée à personne).", "warning")
            return redirect("/ai-center/credentials")
        preset = found
    if provider is None and preset is None:
        flash("Fournisseur introuvable. Choisissez-le dans la liste.", "error")
        return redirect("/ai-center/credentials")
    created = False
    if provider is None:
        provider = AIProvider.query.filter_by(slug=preset.slug).first()
        if provider is None:
            provider = AIProvider(name=preset.name, slug=preset.slug, base_url=preset.base_url, adapter="openai",
                                  auth_type="bearer", is_free=preset.is_free, priority=100)
            created = True

    if not created:
        for c in provider.credentials.all():
            if decrypt_secret(c.secret_enc) == secret:
                flash(f"Cette clé est déjà enregistrée pour {provider.name}.", "warning")
                return redirect("/ai-center/credentials")

    status, error, models = router.probe(provider, secret)
    if status == "auth_error":
        db.session.rollback()
        flash(f"{provider.name} a refusé cette clé : elle n’a pas été enregistrée. Vérifiez qu’elle est complète et active.", "error")
        return redirect("/ai-center/credentials")

    if created:
        db.session.add(provider)
        db.session.flush()
    now = utcnow()
    n = provider.credentials.count() + 1
    cred = AICredential(provider_id=provider.id, label=f"Clé {n}", secret_enc=encrypt_secret(secret), last4=secret[-4:],
                        status=status, last_error=error or None, last_tested_at=now)
    provider.last_checked_at, provider.last_status = now, status
    db.session.add(cred)
    imported = _import_models(provider, models) if status == "ok" else 0
    audit("credential.quick", f"{provider.slug}:{status}")
    db.session.commit()
    if status == "ok":
        extra = f" · {imported} modèle(s) ajouté(s)" if imported else ""
        paid = "" if provider.is_free else " ⚠ Fournisseur payant : bloqué tant que FREE PROVIDERS ONLY est activé (onglet Sécurité)."
        flash(f"✅ {provider.name} — ACTIF. Clé analysée et testée avec succès{extra}.{paid}", "success")
    else:
        flash(f"{provider.name} reconnu, clé enregistrée mais le test a échoué : {error}. Réessayez avec « Tester ».", "warning")
    return redirect("/ai-center/credentials")


@ai_center_bp.post("/credentials/<int:cid>/rotate")
def credential_rotate(cid):
    c = db.get_or_404(AICredential, cid)
    secret = (request.form.get("secret") or "").strip()
    if len(secret) < 8:
        flash("Nouvelle clé trop courte.", "error")
    else:
        c.secret_enc, c.last4 = encrypt_secret(secret), secret[-4:]
        c.status, c.last_error, c.cooldown_until = "untested", None, None
        c.expires_at = _parse_date("expires_at") or c.expires_at
        audit("credential.rotate", f"#{c.id}")
        db.session.commit()
        flash("Clé remplacée. Pensez à tester la connexion.", "success")
    return redirect("/ai-center/credentials")


@ai_center_bp.post("/credentials/<int:cid>/toggle")
def credential_toggle(cid):
    c = db.get_or_404(AICredential, cid)
    c.enabled = not c.enabled
    audit("credential.toggle", f"#{c.id}={c.enabled}")
    db.session.commit()
    return redirect("/ai-center/credentials")


@ai_center_bp.post("/credentials/<int:cid>/test")
def credential_test(cid):
    c = db.get_or_404(AICredential, cid)
    status = router.test_credential(c)
    audit("credential.test", f"#{c.id}={status}")
    db.session.commit()
    flash("Connexion réussie." if status == "ok" else f"Échec du test : {c.last_error}",
          "success" if status == "ok" else "error")
    return redirect("/ai-center/credentials")


@ai_center_bp.post("/credentials/<int:cid>/delete")
def credential_delete(cid):
    c = db.get_or_404(AICredential, cid)
    audit("credential.delete", f"#{c.id}")
    db.session.delete(c)
    db.session.commit()
    flash("Clé supprimée.", "success")
    return redirect("/ai-center/credentials")


# ================================================================ Platforms ====
@ai_center_bp.get("/platforms")
def platforms():
    day = _day_start()
    usage = dict(db.session.query(AIRequestLog.platform_id, func.count(AIRequestLog.id))
                 .filter(AIRequestLog.created_at >= day).group_by(AIRequestLog.platform_id).all())
    return render_template("ai_center/platforms.html", tab="platforms", usage=usage, hints=PLATFORM_HINTS,
                           items=AIPlatform.query.order_by(AIPlatform.name).all())


def _models_field():
    raw = [x.strip() for x in (request.form.get("allowed_models") or "").replace("\n", ",").split(",") if x.strip()]
    return raw[:100] or ["*"]


@ai_center_bp.post("/platforms")
def platform_create():
    name = (request.form.get("name") or "").strip()
    slug = _slug(name)
    if not 2 <= len(name) <= 80 or not slug or AIPlatform.query.filter_by(slug=slug).first():
        flash("Nom invalide ou plateforme déjà existante.", "error")
        return redirect("/ai-center/platforms")
    raw, h, prefix = new_platform_key()
    p = AIPlatform(name=name, slug=slug, key_hash=h, key_prefix=prefix, allowed_models=_models_field(),
                   rpm_limit=_int("rpm_limit", 60, 1, 100000), daily_request_limit=_int("daily_request_limit"))
    db.session.add(p)
    audit("platform.create", slug)
    db.session.commit()
    flash(f"Plateforme « {name} » créée. Copiez cette clé maintenant, elle ne sera plus affichée : {raw}", "success_credentials")
    return redirect("/ai-center/platforms")


@ai_center_bp.post("/platforms/<int:pid>/update")
def platform_update(pid):
    p = db.get_or_404(AIPlatform, pid)
    p.allowed_models = _models_field()
    p.rpm_limit = _int("rpm_limit", p.rpm_limit, 1, 100000)
    p.daily_request_limit = _int("daily_request_limit")
    audit("platform.update", p.slug)
    db.session.commit()
    flash("Permissions et limites mises à jour.", "success")
    return redirect("/ai-center/platforms")


@ai_center_bp.post("/platforms/<int:pid>/rotate")
def platform_rotate(pid):
    p = db.get_or_404(AIPlatform, pid)
    raw, p.key_hash, p.key_prefix = new_platform_key()
    audit("platform.rotate", p.slug)
    db.session.commit()
    flash(f"Nouvelle clé pour « {p.name} » (l’ancienne ne fonctionne plus). Copiez-la maintenant : {raw}", "success_credentials")
    return redirect("/ai-center/platforms")


@ai_center_bp.post("/platforms/<int:pid>/revoke")
def platform_revoke(pid):
    p = db.get_or_404(AIPlatform, pid)
    p.key_hash, p.key_prefix, p.enabled = None, None, False
    audit("platform.revoke", p.slug)
    db.session.commit()
    flash("Clé révoquée : la plateforme n’a plus accès. Utilisez « Renouveler » pour en émettre une nouvelle.", "success")
    return redirect("/ai-center/platforms")


@ai_center_bp.post("/platforms/<int:pid>/toggle")
def platform_toggle(pid):
    p = db.get_or_404(AIPlatform, pid)
    p.enabled = not p.enabled
    audit("platform.toggle", f"{p.slug}={p.enabled}")
    db.session.commit()
    return redirect("/ai-center/platforms")


@ai_center_bp.post("/platforms/<int:pid>/delete")
def platform_delete(pid):
    p = db.get_or_404(AIPlatform, pid)
    audit("platform.delete", p.slug)
    db.session.delete(p)
    db.session.commit()
    return redirect("/ai-center/platforms")


# ================================================================ Analytics ====
@ai_center_bp.get("/analytics")
def analytics():
    days = request.args.get("days", "7")
    days = int(days) if days in ("1", "7", "30", "90") else 7
    since = utcnow() - timedelta(days=days)
    L = AIRequestLog
    base = L.created_at >= since

    def sums(*flt):
        r = db.session.query(func.count(L.id), func.coalesce(func.sum(L.input_tokens), 0),
                             func.coalesce(func.sum(L.output_tokens), 0),
                             func.coalesce(func.sum(db.case((L.tokens_source == "estimated", 1), else_=0)), 0)
                             ).filter(*flt).one()
        return {"requests": r[0], "in": int(r[1]), "out": int(r[2]), "estimated": int(r[3])}

    totals = sums(base)
    ok = L.query.filter(base, L.status == "success").count()

    def group(col, join_model=None):
        rows = (db.session.query(col, func.count(L.id), func.coalesce(func.sum(L.input_tokens), 0),
                                 func.coalesce(func.sum(L.output_tokens), 0))
                .filter(base).group_by(col).order_by(func.count(L.id).desc()).all())
        return rows

    prov_names = {p.id: p.name for p in AIProvider.query.all()}
    plat_names = {p.id: p.name for p in AIPlatform.query.all()}
    by_provider = [(prov_names.get(k, "—"), n, int(i), int(o)) for k, n, i, o in group(L.provider_id)]
    by_platform = [(plat_names.get(k, "— (non authentifié)"), n, int(i), int(o)) for k, n, i, o in group(L.platform_id)]
    by_model = [(k or "—", n, int(i), int(o)) for k, n, i, o in group(L.model_id)]
    errors = (db.session.query(L.status, func.count(L.id)).filter(base, L.status != "success")
              .group_by(L.status).order_by(func.count(L.id).desc()).all())
    daily = (db.session.query(func.date(L.created_at), func.count(L.id),
                              func.coalesce(func.sum(func.coalesce(L.input_tokens, 0) + func.coalesce(L.output_tokens, 0)), 0))
             .filter(base).group_by(func.date(L.created_at)).order_by(func.date(L.created_at)).all())
    daily = [{"date": str(d), "requests": n, "tokens": int(t)} for d, n, t in daily]
    now = utcnow()
    periods = {"Aujourd’hui": sums(L.created_at >= _day_start()),
               "7 jours": sums(L.created_at >= now - timedelta(days=7)),
               "30 jours": sums(L.created_at >= now - timedelta(days=30))}
    return render_template("ai_center/analytics.html", tab="analytics", days=days, totals=totals,
                           success_rate=round(ok / totals["requests"] * 100, 1) if totals["requests"] else None,
                           by_provider=by_provider, by_platform=by_platform, by_model=by_model,
                           errors=errors, daily=daily, periods=periods,
                           max_daily=max([d["requests"] for d in daily] + [1]))


# ================================================================= Security ====
@ai_center_bp.get("/security")
def security():
    from flask import current_app
    return render_template("ai_center/security.html", tab="security",
                           logs=AIAdminLog.query.order_by(AIAdminLog.id.desc()).limit(60).all(),
                           owner=current_app.config.get("AI_CENTER_OWNER_EMAIL"),
                           blocked=AIRequestLog.query.filter(AIRequestLog.status == "unauthorized",
                                                             AIRequestLog.created_at >= utcnow() - timedelta(days=1)).count())


@ai_center_bp.post("/security/free-only")
def security_free_only():
    on = request.form.get("free_only") == "1"
    set_setting("free_only", "1" if on else "0")
    audit("setting.free_only", str(on))
    db.session.commit()
    flash("Mode FREE PROVIDERS ONLY activé : les fournisseurs payants sont bloqués." if on else
          "Mode FREE PROVIDERS ONLY désactivé : les fournisseurs payants peuvent être utilisés (risque de facturation).",
          "success" if on else "warning")
    return redirect("/ai-center/security")


# ===================================================== Passerelle plateformes ====
def _authenticate():
    ip = client_ip()
    # Anti-abus : trop d'échecs d'authentification récents depuis cette IP.
    fails = AIRequestLog.query.filter(AIRequestLog.ip == ip, AIRequestLog.status == "unauthorized",
                                      AIRequestLog.created_at >= utcnow() - timedelta(minutes=10)).count()
    if fails >= 20:
        return None, (jsonify({"error": {"message": "Trop d’échecs d’authentification.", "type": "rate_limit"}}), 429)
    auth = request.headers.get("Authorization", "")
    raw = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    plat = AIPlatform.query.filter_by(key_hash=hash_platform_key(raw)).first() if raw else None
    if not plat or not plat.enabled:
        db.session.add(AIRequestLog(status="unauthorized", http_status=401, ip=ip))
        db.session.commit()
        return None, (jsonify({"error": {"message": "Clé d’accès invalide.", "type": "unauthorized"}}), 401)
    return plat, None


@ai_gateway_bp.post("/chat/completions")
def gateway_chat():
    plat, bad = _authenticate()
    if bad:
        return bad
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": {"message": "Corps JSON requis.", "type": "invalid_request"}}), 400
    body, code = router.route_chat(plat, payload, client_ip())
    return jsonify(body), code


@ai_gateway_bp.get("/models")
def gateway_models():
    plat, bad = _authenticate()
    if bad:
        return bad
    q = (db.session.query(AIModel.alias).join(AIProvider).filter(AIModel.enabled.is_(True), AIProvider.enabled.is_(True)))
    if free_only():
        q = q.filter(AIProvider.is_free.is_(True), AIModel.is_free.is_(True))
    allowed = plat.allowed_models or ["*"]
    aliases = sorted({a for (a,) in q.all() if "*" in allowed or a in allowed})
    return jsonify({"object": "list", "data": [{"id": a, "object": "model"} for a in aliases]})


@ai_gateway_bp.get("/health")
def gateway_health():
    return jsonify({"service": "indpns-ai-center", "status": "ok"})
