# =============================================================================
# INDPNS AUTH — ROUTES 2FA (TOTP)
# =============================================================================
# Fichier : routes_2fa.py
# Rôle    : Double authentification par application (Google Authenticator, ...)
# Version : 1.0.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# ROUTES :
#
#   GET/POST /signin/2fa                  → Étape « code à 6 chiffres » après
#                                           le mot de passe / le provider
#   GET      /security/2fa/setup          → Configuration (QR code)
#   POST     /security/2fa/enable         → Confirme l'activation (+ codes de secours)
#   POST     /security/2fa/disable        → Désactive (mot de passe + code)
#   POST     /security/2fa/recovery-codes → Régénère les codes de secours (code requis)
#
# MÉTHODE MINDUS FORGE : session Flask native, formulaires HTML classiques,
# pas de JWT, pas de CSRF (désactivé dans extensions.py).
#
# =============================================================================

import logging
from urllib.parse import urlencode

from flask import (
    Blueprint,
    current_app,
    flash,
    make_response,
    redirect,
    render_template,
    request,
    session,
)

from extensions import db
from handlers_2fa import (
    AUDIT_2FA_CODES_REGENERATED,
    AUDIT_2FA_DISABLED,
    AUDIT_2FA_ENABLED,
    AUDIT_2FA_FAILED,
    AUDIT_2FA_RECOVERY_USED,
    AUDIT_2FA_VERIFIED,
    begin_setup,
    build_setup_payload,
    clear_pending_challenge,
    confirm_setup,
    disable_two_factor,
    get_pending_challenge,
    get_two_factor,
    regenerate_recovery_codes,
    user_requires_two_factor,
    verify_second_factor,
)
from handlers_audit import log_event, log_signin
from handlers_auth import (
    get_current_user_from_session,
    login_required,
    login_user,
)
from handlers_security import (
    get_client_ip,
    get_user_agent,
    is_safe_redirect_url,
)
from handlers_user import find_user_by_id


logger = logging.getLogger(__name__)


# =============================================================================
# BLUEPRINT
# =============================================================================

two_factor_bp = Blueprint(
    "two_factor",
    __name__,
    url_prefix="",
)


# =============================================================================
# HELPERS
# =============================================================================

def _no_store(response):
    """Interdit la mise en cache (pages contenant un secret ou des codes)."""
    response.headers["Cache-Control"] = "no-store, max-age=0"
    response.headers["Pragma"] = "no-cache"
    return response


def _check_rate_limit(ip_address: str, user_id: int):
    """
    Limite le nombre d'essais de code (par IP et par utilisateur).

    S'ajoute au verrouillage du compte (handlers_2fa.verify_second_factor).
    En cas de panne du limiteur, on laisse passer : le verrouillage du compte
    reste actif.

    Returns:
        Tuple (allowed, retry_after).
    """
    try:
        from handlers_rate_limit import check_rate_limit

        if ip_address:
            allowed, retry_after, _ = check_rate_limit(
                key=f"2fa:ip:{ip_address}",
                max_requests=20,
                window_seconds=900,
            )
            if not allowed:
                return False, retry_after

        allowed, retry_after, _ = check_rate_limit(
            key=f"2fa:user:{user_id}",
            max_requests=10,
            window_seconds=900,
        )
        return allowed, retry_after

    except Exception as e:
        logger.warning(f"Rate limit 2FA indisponible (ignoré) : {e}")
        try:
            db.session.rollback()
        except Exception:
            pass
        return True, 0


def _register_failure(user) -> None:
    """Compte un échec (mot de passe faux) sur le compteur de verrouillage."""
    user.record_failed_login(
        max_attempts=current_app.config.get("MAX_FAILED_LOGIN_ATTEMPTS", 5),
        lockout_seconds=current_app.config.get("ACCOUNT_LOCKOUT_DURATION", 900),
    )
    db.session.commit()


def _error_text(detail: str) -> str:
    """Message utilisateur pour un résultat de verify_second_factor()."""
    if detail == "locked":
        return "Votre compte est temporairement verrouillé. Réessayez dans quelques minutes."
    if detail == "not_enabled":
        return "L'authentification à deux facteurs n'est pas activée."
    return "Code incorrect. Vérifiez le code affiché dans votre application, ou utilisez un code de secours."


def _guard_action(user, back_url: str):
    """
    Contrôles communs des actions sensibles de /security/2fa/*.

    Returns:
        Une redirection si l'action doit être bloquée, sinon None.
    """
    if user.is_account_locked():
        db.session.commit()
        flash("Votre compte est temporairement verrouillé. Réessayez dans quelques minutes.", "error")
        return redirect(back_url, code=302)

    allowed, retry_after = _check_rate_limit(get_client_ip(), user.id)
    if not allowed:
        flash(f"Trop de tentatives. Réessayez dans {max(1, retry_after // 60)} minute(s).", "error")
        return redirect(back_url, code=302)

    return None


def _render_challenge(user, status: int = 200, **ctx):
    """Rend la page de saisie du code 2FA."""
    response = make_response(
        render_template("two_factor.html", email=user.primary_email, **ctx),
        status,
    )
    return _no_store(response)


def _render_setup(user, status: int = 200, **ctx):
    """Rend la page de configuration / d'affichage des codes de secours."""
    response = make_response(
        render_template(
            "two_factor_setup.html",
            user=user,
            has_password=bool(user.has_password()),
            **ctx,
        ),
        status,
    )
    return _no_store(response)


# =============================================================================
# 1. CONNEXION — ÉTAPE 2FA
# =============================================================================

@two_factor_bp.route("/signin/2fa", methods=["GET", "POST"])
def challenge():
    """
    Deuxième étape de connexion : saisie du code à 6 chiffres
    (ou d'un code de secours).
    """
    pending = get_pending_challenge()
    if not pending:
        return redirect("/signin?" + urlencode({"error": "invalid_state"}), code=302)

    user = find_user_by_id(pending.get("uid"))
    if not user or not user.is_active or not user_requires_two_factor(user):
        clear_pending_challenge()
        return redirect("/signin?" + urlencode({"error": "invalid_state"}), code=302)

    if request.method == "GET":
        return _render_challenge(user)

    # --- POST ---
    ip_address = get_client_ip()
    user_agent = get_user_agent()
    provider = pending.get("provider") or "email"

    allowed, retry_after = _check_rate_limit(ip_address, user.id)
    if not allowed:
        log_event(
            AUDIT_2FA_FAILED,
            user_id=user.id,
            success=False,
            error_message=f"Rate limit 2FA (retry_after={retry_after})",
            log_level="warning",
            ip_address=ip_address,
            user_agent=user_agent,
            provider=provider,
        )
        return _render_challenge(user, status=429, error="rate_limited", retry_after=retry_after)

    ok, detail = verify_second_factor(user, request.form.get("code") or "")

    if ok:
        return _complete_login(user, pending, detail, ip_address, user_agent)

    log_event(
        AUDIT_2FA_FAILED,
        user_id=user.id,
        success=False,
        error_message="Compte verrouillé" if detail == "locked" else "Code 2FA incorrect",
        log_level="warning",
        ip_address=ip_address,
        user_agent=user_agent,
        provider=provider,
    )

    if detail == "locked":
        clear_pending_challenge()
        return _render_challenge(user, status=423, error="account_locked")

    if detail == "not_enabled":
        clear_pending_challenge()
        return redirect("/signin?" + urlencode({"error": "invalid_state"}), code=302)

    return _render_challenge(user, status=401, error="invalid_code")


def _complete_login(user, pending: dict, method: str, ip_address: str, user_agent: str):
    """
    Finalise la connexion une fois le code 2FA validé.

    Args:
        method: "totp" ou "recovery".
    """
    clear_pending_challenge()

    provider = pending.get("provider") or "email"
    next_url = pending.get("next")

    record = get_two_factor(user.id)
    remaining = record.recovery_remaining if record else 0

    log_event(
        AUDIT_2FA_RECOVERY_USED if method == "recovery" else AUDIT_2FA_VERIFIED,
        user_id=user.id,
        success=True,
        ip_address=ip_address,
        user_agent=user_agent,
        provider=provider,
        recovery_codes_remaining=remaining if method == "recovery" else None,
    )

    if method == "recovery" and remaining <= 3:
        flash(
            f"Il vous reste {remaining} code(s) de secours. "
            "Générez-en de nouveaux depuis la page Sécurité.",
            "warning",
        )

    # --- Connexion via provider externe (GitHub, Google, ...) ---
    if provider != "email":
        from routes_auth import finalize_provider_login

        return finalize_provider_login(
            user=user,
            provider=provider,
            is_new_user=bool(pending.get("new")),
            next_url=next_url,
            two_factor_method=method,
        )

    # --- Connexion email + mot de passe (même séquence que routes_ui.signin) ---
    user.record_login(ip_address=ip_address)
    db.session.commit()

    login_user(user)

    log_signin(
        user_id=user.id,
        success=True,
        email=user.primary_email,
        provider="email",
        ip_address=ip_address,
        user_agent=user_agent,
        two_factor=method,
    )

    from routes_ui import _pop_oauth_next

    oauth_next = _pop_oauth_next()
    if oauth_next:
        return redirect(oauth_next, code=302)

    if next_url and is_safe_redirect_url(next_url):
        return redirect(next_url, code=302)

    return redirect("/profile", code=302)


# =============================================================================
# 2. CONFIGURATION (page Sécurité)
# =============================================================================

@two_factor_bp.route("/security/2fa/setup", methods=["GET"])
@login_required
def setup_page():
    """Affiche le QR code et la clé de configuration."""
    user = get_current_user_from_session()
    if not user:
        return redirect("/signin", code=302)

    record = begin_setup(user)
    if record is None:
        flash("L'authentification à deux facteurs est déjà activée.", "info")
        return redirect("/security", code=302)

    return _render_setup(user, step="scan", **build_setup_payload(record, user))


@two_factor_bp.route("/security/2fa/enable", methods=["POST"])
@login_required
def setup_enable():
    """Confirme l'activation avec le premier code, puis affiche les codes de secours."""
    user = get_current_user_from_session()
    if not user:
        return redirect("/signin", code=302)

    blocked = _guard_action(user, "/security/2fa/setup")
    if blocked:
        return blocked

    ip_address = get_client_ip()
    user_agent = get_user_agent()

    # Ré-authentification : empêche une session volée d'enrôler SON appareil
    if user.has_password() and not user.check_password(request.form.get("password") or ""):
        _register_failure(user)
        log_event(
            AUDIT_2FA_FAILED,
            user_id=user.id,
            success=False,
            error_message="Mot de passe incorrect (activation 2FA)",
            log_level="warning",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        flash("Mot de passe incorrect.", "error")
        return redirect("/security/2fa/setup", code=302)

    ok, recovery_codes = confirm_setup(user, request.form.get("code") or "")

    if not ok:
        flash(
            "Code incorrect. Vérifiez que l'heure de votre téléphone est automatique, puis réessayez.",
            "error",
        )
        return redirect("/security/2fa/setup", code=302)

    log_event(
        AUDIT_2FA_ENABLED,
        user_id=user.id,
        success=True,
        ip_address=ip_address,
        user_agent=user_agent,
    )

    return _render_setup(user, step="codes", recovery_codes=recovery_codes)


# =============================================================================
# 3. DÉSACTIVATION
# =============================================================================

@two_factor_bp.route("/security/2fa/disable", methods=["POST"])
@login_required
def disable():
    """Désactive le 2FA (exige le mot de passe, s'il y en a un, ET un code)."""
    user = get_current_user_from_session()
    if not user:
        return redirect("/signin", code=302)

    blocked = _guard_action(user, "/security")
    if blocked:
        return blocked

    ip_address = get_client_ip()
    user_agent = get_user_agent()

    if user.has_password() and not user.check_password(request.form.get("password") or ""):
        _register_failure(user)
        log_event(
            AUDIT_2FA_FAILED,
            user_id=user.id,
            success=False,
            error_message="Mot de passe incorrect (désactivation 2FA)",
            log_level="warning",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        flash("Mot de passe incorrect.", "error")
        return redirect("/security", code=302)

    ok, detail = verify_second_factor(user, request.form.get("code") or "")
    if not ok:
        log_event(
            AUDIT_2FA_FAILED,
            user_id=user.id,
            success=False,
            error_message="Code 2FA incorrect (désactivation)",
            log_level="warning",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        flash(_error_text(detail), "error")
        return redirect("/security", code=302)

    disable_two_factor(user)

    log_event(
        AUDIT_2FA_DISABLED,
        user_id=user.id,
        success=True,
        ip_address=ip_address,
        user_agent=user_agent,
    )

    flash("L'authentification à deux facteurs a été désactivée.", "success")
    return redirect("/security", code=302)


# =============================================================================
# 4. CODES DE SECOURS
# =============================================================================

@two_factor_bp.route("/security/2fa/recovery-codes", methods=["POST"])
@login_required
def recovery_codes():
    """Génère un nouveau lot de codes de secours (annule les anciens)."""
    user = get_current_user_from_session()
    if not user:
        return redirect("/signin", code=302)

    blocked = _guard_action(user, "/security")
    if blocked:
        return blocked

    ok, detail = verify_second_factor(user, request.form.get("code") or "")
    if not ok:
        flash(_error_text(detail), "error")
        return redirect("/security", code=302)

    new_codes = regenerate_recovery_codes(user)
    if not new_codes:
        flash("Impossible de générer de nouveaux codes de secours.", "error")
        return redirect("/security", code=302)

    log_event(
        AUDIT_2FA_CODES_REGENERATED,
        user_id=user.id,
        success=True,
        ip_address=get_client_ip(),
        user_agent=get_user_agent(),
    )

    return _render_setup(user, step="codes", recovery_codes=new_codes)


# =============================================================================
# 5. VARIABLE DE TEMPLATE : two_factor_status()
# =============================================================================
# Utilisée par templates/_security_2fa.html (inclus dans security.html) pour
# afficher l'état du 2FA SANS modifier routes_account.py.
# =============================================================================

@two_factor_bp.app_context_processor
def _inject_two_factor_status():
    def two_factor_status() -> dict:
        status = {"enabled": False, "recovery_remaining": 0, "enabled_at": None}

        user_id = session.get("user_id")
        if not user_id:
            return status

        try:
            record = get_two_factor(user_id)
        except Exception as e:
            logger.warning(f"two_factor_status : lecture impossible ({e})")
            try:
                db.session.rollback()
            except Exception:
                pass
            return status

        if record and record.is_enabled:
            status["enabled"] = True
            status["recovery_remaining"] = record.recovery_remaining
            status["enabled_at"] = record.enabled_at

        return status

    return {"two_factor_status": two_factor_status}


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    "two_factor_bp",
]
