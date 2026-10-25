# =============================================================================
# INDPNS AUTH — ROUTES AUTH (Providers OAuth externes)
# =============================================================================
# Fichier : routes_auth.py
# Rôle    : Intégration GitHub, Google, GitLab, Bitbucket
# Version : 1.1 (PRODUCTION + 2FA TOTP)
# Auteur  : MindusX / Indpns
# =============================================================================
#
# v1.1 — 2FA (TOTP) : si le compte a le 2FA actif, la connexion via provider
#        n'est PAS finalisée dans le callback. On mémorise l'étape en session et
#        on redirige vers /signin/2fa ; `finalize_provider_login()` (ci-dessous)
#        est appelée par routes_2fa.py une fois le code validé. Sans 2FA, le
#        comportement est identique à la v1.0.
#
# Ce fichier expose les endpoints pour l'authentification via providers
# externes :
#
#   GET /auth/github           → Redirige vers GitHub
#   GET /auth/github/callback  → Callback GitHub
#   GET /auth/google           → Redirige vers Google
#   GET /auth/google/callback  → Callback Google
#   GET /auth/gitlab           → Redirige vers GitLab
#   GET /auth/gitlab/callback  → Callback GitLab
#   GET /auth/bitbucket        → Redirige vers Bitbucket
#   GET /auth/bitbucket/callback → Callback Bitbucket
#
# FLUX :
#   1. User clique "Se connecter avec GitHub"
#   2. /auth/github génère state + nonce, stocke en session
#   3. Redirige vers GitHub
#   4. GitHub redirige vers /auth/github/callback?code=...&state=...
#   5. Le callback échange code → token, récupère user_info
#   6. upsert_user_from_identity() crée ou lie le user
#   7. create_session() crée la session
#   8. Redirige vers /signin/continue (ou ?next=)
#
# =============================================================================

import logging
from urllib.parse import urlencode

from flask import (
    Blueprint,
    current_app,
    jsonify,
    make_response,
    redirect,
    request,
    session,
    url_for,
)

from handlers_2fa import (
    begin_two_factor_challenge,
    user_requires_two_factor,
)
from handlers_provider import (
    get_provider_auth_url,
    exchange_provider_code,
    get_provider_user_info,
    is_provider_configured,
)
from handlers_user import upsert_user_from_identity
from handlers_session import create_session, set_session_cookie
from handlers_audit import log_provider_login, log_signin
from handlers_security import (
    generate_state_token,
    generate_nonce,
    verify_state_token,
    verify_nonce,
    get_client_ip,
    get_user_agent,
    is_safe_redirect_url,
)
from handlers_rate_limit import check_provider_login_rate_limit
from utils_constants import OAuthProvider


logger = logging.getLogger(__name__)


# =============================================================================
# BLUEPRINT
# =============================================================================

auth_bp = Blueprint(
    "auth",
    __name__,
    url_prefix="/auth",
)


# =============================================================================
# CONSTANTES DE SESSION
# =============================================================================

SESSION_KEY_STATE = "oauth_state"
SESSION_KEY_NONCE = "oauth_nonce"
SESSION_KEY_PROVIDER = "oauth_provider"
SESSION_KEY_NEXT = "oauth_next"


# =============================================================================
# HELPERS
# =============================================================================

def _store_oauth_session(provider: str, next_url: str = None) -> tuple:
    """
    Stocke state + nonce en session pour vérification ultérieure.

    Returns:
        Tuple (state, nonce).
    """
    state = generate_state_token()
    nonce = generate_nonce() if provider == OAuthProvider.GOOGLE else None

    session[SESSION_KEY_STATE] = state
    session[SESSION_KEY_PROVIDER] = provider

    if nonce:
        session[SESSION_KEY_NONCE] = nonce

    if next_url and is_safe_redirect_url(next_url):
        session[SESSION_KEY_NEXT] = next_url

    return state, nonce


def _get_next_url() -> str:
    """
    Récupère l'URL de redirection après auth.

    Returns:
        URL sûre ou "/".
    """
    # ⭐ Priorité 1 : flow OAuth Indpns en attente (stocké par /oauth/authorize)
    # Chemin relatif uniquement (même hôte) → pas de risque d'open-redirect.
    resume = session.pop("oauth_next_url", None)
    if (
        resume
        and isinstance(resume, str)
        and resume.startswith("/")
        and not resume.startswith("//")
        and "\\" not in resume
    ):
        session.pop(SESSION_KEY_NEXT, None)
        return resume

    # Priorité 2 : ?next= classique
    next_url = session.pop(SESSION_KEY_NEXT, None) or request.args.get("next")

    if next_url and is_safe_redirect_url(next_url):
        return next_url

    return "/"


def _clear_oauth_session() -> None:
    """Supprime les données OAuth temporaires de la session."""
    for key in (
        SESSION_KEY_STATE,
        SESSION_KEY_NONCE,
        SESSION_KEY_PROVIDER,
        SESSION_KEY_NEXT,
    ):
        session.pop(key, None)


def _error_redirect(message: str, code: str = "provider_error"):
    """
    Redirige vers /signin avec un message d'erreur.

    Args:
        message: Message lisible.
        code: Code d'erreur.

    Returns:
        Response de redirection.
    """
    url = f"/signin?{urlencode({'error': code, 'error_description': message})}"
    return redirect(url, code=302)


def _validate_provider(provider: str):
    """
    Vérifie que le provider est supporté et configuré.

    Returns:
        Tuple (is_valid, error_response).
    """
    if provider not in OAuthProvider.ALL:
        return False, _error_redirect(
            f"Provider inconnu : {provider}",
            code="invalid_provider",
        )

    if not is_provider_configured(provider):
        return False, _error_redirect(
            f"Le provider {provider} n'est pas configuré.",
            code="provider_not_configured",
        )

    return True, None


# =============================================================================
# FLUX GÉNÉRIQUE (utilisé par tous les providers)
# =============================================================================

def _start_provider_flow(provider: str):
    """
    Démarre le flow OAuth pour un provider.

    Args:
        provider: "github", "google", "gitlab", "bitbucket".

    Returns:
        Response de redirection vers le provider.
    """
    ip_address = get_client_ip()
    user_agent = get_user_agent()

    # Vérifie le provider
    is_valid, error_response = _validate_provider(provider)
    if not is_valid:
        return error_response

    # Rate limiting par IP
    allowed, retry_after = check_provider_login_rate_limit(provider, ip_address)
    if not allowed:
        logger.warning(f"Rate limit provider_login : provider={provider} ip={ip_address}")
        return _error_redirect(
            f"Trop de tentatives. Réessayez dans {retry_after}s.",
            code="rate_limited",
        )

    # Récupère l'URL next
    next_url = request.args.get("next")

    # Stocke state + nonce en session
    state, nonce = _store_oauth_session(provider, next_url=next_url)

    # Génère l'URL d'autorisation
    auth_url, error = get_provider_auth_url(provider, state, nonce=nonce)

    if error or not auth_url:
        logger.error(f"Erreur get_provider_auth_url ({provider}) : {error}")
        return _error_redirect(
            error or "Erreur lors de la génération de l'URL d'autorisation.",
            code="provider_error",
        )

    logger.info(f"Redirection vers {provider} (state={state[:8]}...)")

    return redirect(auth_url, code=302)


def _handle_provider_callback(provider: str):
    """
    Gère le callback OAuth d'un provider.

    Args:
        provider: "github", "google", "gitlab", "bitbucket".

    Returns:
        Response de redirection.
    """
    ip_address = get_client_ip()
    user_agent = get_user_agent()

    # -------------------------------------------------------------------------
    # 1. Vérifie que le provider est supporté
    # -------------------------------------------------------------------------

    is_valid, error_response = _validate_provider(provider)
    if not is_valid:
        return error_response

    # -------------------------------------------------------------------------
    # 2. Vérifie que le flow a été initié (state en session)
    # -------------------------------------------------------------------------

    stored_state = session.get(SESSION_KEY_STATE)
    stored_provider = session.get(SESSION_KEY_PROVIDER)

    if not stored_state or stored_provider != provider:
        logger.warning(
            f"Callback {provider} sans state en session (possible CSRF)"
        )
        _clear_oauth_session()
        return _error_redirect(
            "Session OAuth expirée. Veuillez réessayer.",
            code="invalid_state",
        )

    # -------------------------------------------------------------------------
    # 3. Vérifie le state (anti-CSRF)
    # -------------------------------------------------------------------------

    received_state = request.args.get("state")

    if not verify_state_token(received_state, stored_state):
        logger.warning(
            f"State OAuth invalide : received={received_state} stored={stored_state}"
        )
        _clear_oauth_session()
        return _error_redirect(
            "État OAuth invalide. Veuillez réessayer.",
            code="invalid_state",
        )

    # -------------------------------------------------------------------------
    # 4. Vérifie si le provider a renvoyé une erreur
    # -------------------------------------------------------------------------

    error_param = request.args.get("error")
    if error_param:
        error_description = request.args.get("error_description", "")
        logger.info(
            f"Provider {provider} a renvoyé une erreur : {error_param} — {error_description}"
        )
        _clear_oauth_session()
        return _error_redirect(
            f"Authentification refusée : {error_description or error_param}",
            code=error_param,
        )

    # -------------------------------------------------------------------------
    # 5. Récupère le code
    # -------------------------------------------------------------------------

    code = request.args.get("code")
    if not code:
        _clear_oauth_session()
        return _error_redirect(
            "Code d'autorisation manquant.",
            code="missing_code",
        )

    # -------------------------------------------------------------------------
    # 6. Échange code → tokens provider
    # -------------------------------------------------------------------------

    tokens_dict, error = exchange_provider_code(provider, code)

    if error or not tokens_dict:
        logger.error(f"Erreur exchange_provider_code ({provider}) : {error}")
        _clear_oauth_session()
        return _error_redirect(
            error or "Erreur lors de l'échange du code.",
            code="exchange_failed",
        )

    access_token = tokens_dict.get("access_token")
    if not access_token:
        _clear_oauth_session()
        return _error_redirect(
            "Access token provider manquant.",
            code="missing_access_token",
        )

    # -------------------------------------------------------------------------
    # 7. Récupère les infos utilisateur
    # -------------------------------------------------------------------------

    user_info, error = get_provider_user_info(provider, access_token)

    if error or not user_info:
        logger.error(f"Erreur get_provider_user_info ({provider}) : {error}")
        _clear_oauth_session()
        return _error_redirect(
            error or "Erreur lors de la récupération des informations utilisateur.",
            code="userinfo_failed",
        )

    # -------------------------------------------------------------------------
    # 8. Crée ou lie le user Indpns
    # -------------------------------------------------------------------------

    user, error, is_new_user = upsert_user_from_identity(provider, user_info)

    if error or not user:
        logger.error(f"Erreur upsert_user_from_identity ({provider}) : {error}")
        _clear_oauth_session()
        return _error_redirect(
            error or "Erreur lors de la création du compte.",
            code="user_creation_failed",
        )

    # -------------------------------------------------------------------------
    # 9. Récupère l'URL de reprise + nettoie la session OAuth temporaire
    # -------------------------------------------------------------------------

    next_url = _get_next_url()
    _clear_oauth_session()

    # -------------------------------------------------------------------------
    # 10. 🔐 2FA (TOTP) : si activé, on s'arrête ici.
    #     La connexion est finalisée dans /signin/2fa (routes_2fa.py) via
    #     finalize_provider_login(), une fois le code validé.
    # -------------------------------------------------------------------------

    if user_requires_two_factor(user):
        begin_two_factor_challenge(
            user,
            provider=provider,
            next_url=next_url,
            is_new_user=is_new_user,
        )
        logger.info(
            f"🔐 2FA requis après {provider} : user_id={user.id} → /signin/2fa"
        )
        return redirect("/signin/2fa", code=302)

    # -------------------------------------------------------------------------
    # 11. Pas de 2FA → connexion immédiate
    # -------------------------------------------------------------------------

    return finalize_provider_login(
        user=user,
        provider=provider,
        is_new_user=is_new_user,
        next_url=next_url,
    )


def finalize_provider_login(
    user,
    provider: str,
    is_new_user: bool = False,
    next_url: str = None,
    two_factor_method: str = None,
):
    """
    Finalise une connexion via provider : session navigateur, audit, session
    Flask, cookie, redirection.

    Appelée :
      - directement par `_handle_provider_callback` (compte SANS 2FA) ;
      - par `routes_2fa._complete_login` (compte AVEC 2FA, code validé).

    Args:
        user: L'utilisateur Indpns (créé ou lié).
        provider: "github", "google", "gitlab", "bitbucket".
        is_new_user: True si le compte vient d'être créé.
        next_url: URL de reprise (chemin relatif sûr) ou None → "/".
        two_factor_method: "totp" / "recovery" si le 2FA a été validé, sinon None.

    Returns:
        Response de redirection (avec le cookie de session).
    """
    ip_address = get_client_ip()
    user_agent = get_user_agent()

    # -------------------------------------------------------------------------
    # Crée une session navigateur
    # -------------------------------------------------------------------------

    session_token, session_obj, error = create_session(
        user=user,
        ip_address=ip_address,
        user_agent=user_agent,
    )

    if error or not session_token:
        logger.error(f"Erreur create_session ({provider}) : {error}")
        _clear_oauth_session()
        return _error_redirect(
            "Erreur lors de la création de la session.",
            code="session_failed",
        )

    # -------------------------------------------------------------------------
    # Audit
    # -------------------------------------------------------------------------

    log_provider_login(
        user_id=user.id,
        provider=provider,
        is_new_user=is_new_user,
        ip_address=ip_address,
        user_agent=user_agent,
    )

    log_signin(
        user_id=user.id,
        success=True,
        email=user.primary_email,
        provider=provider,
        ip_address=ip_address,
        user_agent=user_agent,
        two_factor=two_factor_method,
    )

    # -------------------------------------------------------------------------
    # Session Flask + redirection
    # -------------------------------------------------------------------------

    # ⭐ Remplit aussi la session Flask (celle lue par /oauth/authorize,
    # /consent, /profile…) pour que l'utilisateur soit reconnu après le
    # retour du provider (Google/GitHub).
    from handlers_auth import login_user as _flask_login_user
    _flask_login_user(user)
    session["user_platform"] = provider

    if not (next_url and is_safe_redirect_url(next_url)):
        next_url = "/"

    logger.info(
        f"Authentification {provider} réussie : user_id={user.id} "
        f"(new={is_new_user}, 2fa={two_factor_method or 'non'}) → redirect {next_url}"
    )

    # Crée la réponse de redirection + cookie de session
    response = make_response(redirect(next_url, code=302))
    set_session_cookie(response, session_token)

    return response


# =============================================================================
# ROUTES GITHUB
# =============================================================================

@auth_bp.route("/github", methods=["GET"])
def github_start():
    """Démarre le flow OAuth GitHub."""
    return _start_provider_flow(OAuthProvider.GITHUB)


@auth_bp.route("/github/callback", methods=["GET"])
def github_callback():
    """Callback OAuth GitHub."""
    return _handle_provider_callback(OAuthProvider.GITHUB)


# =============================================================================
# ROUTES GOOGLE
# =============================================================================

@auth_bp.route("/google", methods=["GET"])
def google_start():
    """Démarre le flow OAuth Google."""
    return _start_provider_flow(OAuthProvider.GOOGLE)


@auth_bp.route("/google/callback", methods=["GET"])
def google_callback():
    """Callback OAuth Google."""
    return _handle_provider_callback(OAuthProvider.GOOGLE)


# =============================================================================
# ROUTES GITLAB
# =============================================================================

@auth_bp.route("/gitlab", methods=["GET"])
def gitlab_start():
    """Démarre le flow OAuth GitLab."""
    return _start_provider_flow(OAuthProvider.GITLAB)


@auth_bp.route("/gitlab/callback", methods=["GET"])
def gitlab_callback():
    """Callback OAuth GitLab."""
    return _handle_provider_callback(OAuthProvider.GITLAB)


# =============================================================================
# ROUTES BITBUCKET
# =============================================================================

@auth_bp.route("/bitbucket", methods=["GET"])
def bitbucket_start():
    """Démarre le flow OAuth Bitbucket."""
    return _start_provider_flow(OAuthProvider.BITBUCKET)


@auth_bp.route("/bitbucket/callback", methods=["GET"])
def bitbucket_callback():
    """Callback OAuth Bitbucket."""
    return _handle_provider_callback(OAuthProvider.BITBUCKET)


# =============================================================================
# ROUTE ANNEXE : Liste des providers configurés
# =============================================================================

@auth_bp.route("/providers", methods=["GET"])
def list_providers():
    """
    Liste les providers OAuth actuellement configurés.

    Utile pour l'UI qui n'affiche que les boutons des providers disponibles.

    Returns:
        JSON avec la liste des providers.
    """
    from handlers_provider import get_configured_providers

    try:
        configured = get_configured_providers()

        providers_data = []
        for provider in OAuthProvider.ALL:
            providers_data.append({
                "id": provider,
                "name": OAuthProvider.DISPLAY_NAMES.get(provider, provider),
                "configured": provider in configured,
                "auth_url": f"/auth/{provider}",
            })

        return jsonify({
            "providers": providers_data,
            "configured_count": len(configured),
        }), 200

    except Exception as e:
        logger.exception(f"Erreur list_providers : {e}")
        return jsonify({"error": "server_error"}), 500


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    "auth_bp",
    "finalize_provider_login",
]
