# =============================================================================
# INDPNS AUTH — ROUTES ACCOUNT (Espace utilisateur connecté)
# =============================================================================
# Fichier : routes_account.py
# Rôle    : Pages de gestion du compte (profil, sécurité, sessions, apps)
# Version : 1.0.3 (SANS ?next= — MÉTHODE MINDUS FORGE + FIX now)
# Auteur  : MindusX / Indpns
# =============================================================================
#
# CORRECTIONS :
#   v1.0.3 : ⭐ Ajout de `now=datetime.utcnow()` dans `sessions_page()`
#            → Nécessaire pour le calcul `time_since` dans sessions.html
#            → Évite l'erreur 500 sur /sessions
#   v1.0.2 : ⭐ Retrait COMPLET de `_require_auth()` et du `?next=`
#            → Utilise UNIQUEMENT `@login_required` (simple redirect)
#            → PAS de `?next=` dans l'URL
#   v1.0.1 : Remplacement de _require_auth() par @login_required
#
# =============================================================================

import logging
from datetime import datetime

from flask import (
    Blueprint,
    current_app,
    flash,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
)

from handlers_user import (
    update_user_profile,
    change_user_password,
    find_user_by_id,
)
from handlers_session import (
    get_user_sessions,
    revoke_session_by_id,
    revoke_all_sessions,
    verify_session_token,
    count_active_sessions,
)
from handlers_consent import (
    get_user_consents,
    revoke_consent,
    get_consent_scopes_with_descriptions,
)
from handlers_audit import (
    log_password_changed,
    log_consent_revoked,
)
from handlers_security import (
    get_client_ip,
    get_user_agent,
    sanitize_html,
)

# ⭐ MÉTHODE MINDUS FORGE : import depuis handlers_auth
from handlers_auth import (
    login_required,
    get_current_user_from_session,
)

from utils_constants import (
    ErrorMessages,
    AuditEvent,
)


logger = logging.getLogger(__name__)


# =============================================================================
# BLUEPRINT
# =============================================================================

account_bp = Blueprint(
    "account",
    __name__,
    url_prefix="",
)


# =============================================================================
# HELPERS
# =============================================================================

def _wants_json() -> bool:
    """Vérifie si le client attend du JSON."""
    if request.is_json:
        return True
    if request.path.startswith(("/api/", "/oauth/", "/internal/")):
        return True
    accept = request.headers.get("Accept", "")
    if "application/json" in accept and "text/html" not in accept:
        return True
    if request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return True
    return False


# =============================================================================
# ROUTE 1 : GET /profile
# =============================================================================

@account_bp.route("/profile", methods=["GET"])
@login_required
def profile_page():
    user = get_current_user_from_session()
    if not user:
        return redirect('/signin')

    # ⭐ Précalcule is_admin
    is_admin = False
    try:
        is_admin = user.is_admin()
    except Exception:
        is_admin = False

    # Statistiques
    try:
        from handlers_admin import get_user_stats
        stats = get_user_stats(user.id, days=30)
    except Exception:
        stats = {"events": 0}

    # Sessions actives
    try:
        from handlers_session import count_active_sessions
        session_count = count_active_sessions(user.id)
    except Exception:
        session_count = 0

    # Applications
    try:
        from handlers_consent import get_user_consents
        consents = get_user_consents(user.id, active_only=True)
        consent_count = len(consents)
    except Exception:
        consent_count = 0

    return render_template(
        "profile.html",
        user=user,
        stats=stats,
        session_count=session_count,
        consent_count=consent_count,
        is_admin=is_admin,     # ⭐ Passé au template
    )


# =============================================================================
# ROUTE 2 : POST/PUT /profile
# =============================================================================

@account_bp.route("/profile", methods=["POST", "PUT"])
@login_required
def profile_update():
    """Mise à jour du profil utilisateur."""
    user = get_current_user_from_session()

    # Récupère les données (form ou JSON)
    if request.is_json:
        data = request.get_json() or {}
    else:
        data = request.form.to_dict()

    # Sanitization
    display_name = data.get("display_name")
    if display_name:
        display_name = sanitize_html(display_name.strip())[:255]

    locale = data.get("locale")
    if locale:
        locale = locale.strip()[:10]

    timezone = data.get("timezone")
    if timezone:
        timezone = timezone.strip()[:50]

    avatar_url = data.get("avatar_url")
    if avatar_url:
        avatar_url = avatar_url.strip()

    # Mise à jour
    success, error = update_user_profile(
        user=user,
        display_name=display_name,
        locale=locale,
        timezone=timezone,
        avatar_url=avatar_url,
    )

    # Réponse
    if _wants_json():
        if success:
            return jsonify({"success": True, "user": user.to_dict()}), 200
        return jsonify({"error": error or ErrorMessages.INTERNAL_ERROR}), 400

    if success:
        flash("Profil mis à jour avec succès.", "success")
    else:
        flash(error or ErrorMessages.INTERNAL_ERROR, "error")

    return redirect("/profile", code=302)


# =============================================================================
# ROUTE 3 : POST /profile/avatar
# =============================================================================

@account_bp.route("/profile/avatar", methods=["POST"])
@login_required
def profile_avatar():
    """Upload d'avatar (URL externe uniquement au MVP)."""
    user = get_current_user_from_session()

    if request.is_json:
        data = request.get_json() or {}
        avatar_url = data.get("avatar_url")
    else:
        avatar_url = request.form.get("avatar_url")

    if not avatar_url:
        if _wants_json():
            return jsonify({"error": "avatar_url manquant"}), 400
        flash("URL d'avatar manquante.", "error")
        return redirect("/profile", code=302)

    from utils_validators import is_valid_url
    if not is_valid_url(avatar_url):
        if _wants_json():
            return jsonify({"error": "URL invalide"}), 400
        flash("URL d'avatar invalide.", "error")
        return redirect("/profile", code=302)

    success, error = update_user_profile(user=user, avatar_url=avatar_url)

    if _wants_json():
        if success:
            return jsonify({"success": True, "avatar_url": avatar_url}), 200
        return jsonify({"error": error}), 400

    if success:
        flash("Avatar mis à jour.", "success")
    else:
        flash(error or ErrorMessages.INTERNAL_ERROR, "error")

    return redirect("/profile", code=302)


# =============================================================================
# ROUTE 4 : GET /security
# =============================================================================

@account_bp.route("/security", methods=["GET"])
@login_required
def security_page():
    """Page de sécurité (mot de passe, sessions, etc.)."""
    user = get_current_user_from_session()

    # Sessions actives
    try:
        sessions = get_user_sessions(user.id, active_only=True)
    except Exception as e:
        logger.warning(f"Erreur get_user_sessions : {e}")
        sessions = []

    # Identités OAuth liées
    try:
        from models_core import UserIdentity
        identities = UserIdentity.query.filter_by(user_id=user.id).all()
    except Exception as e:
        logger.warning(f"Erreur récupération identities : {e}")
        identities = []

    return render_template(
        "security.html",
        user=user,
        sessions=sessions,
        identities=identities,
    )


# =============================================================================
# ROUTE 5 : POST/PUT /security/password
# =============================================================================

@account_bp.route("/security/password", methods=["POST", "PUT"])
@login_required
def security_change_password():
    """Changement de mot de passe."""
    user = get_current_user_from_session()

    ip_address = get_client_ip()
    user_agent = get_user_agent()

    if request.is_json:
        data = request.get_json() or {}
    else:
        data = request.form.to_dict()

    old_password = data.get("old_password")
    new_password = data.get("new_password")
    new_password_confirm = data.get("new_password_confirm")

    # Validations
    if not old_password or not new_password:
        error = "Tous les champs sont requis."
        if _wants_json():
            return jsonify({"error": error}), 400
        flash(error, "error")
        return redirect("/security", code=302)

    if new_password != new_password_confirm:
        error = "Les nouveaux mots de passe ne correspondent pas."
        if _wants_json():
            return jsonify({"error": error}), 400
        flash(error, "error")
        return redirect("/security", code=302)

    # Changement
    success, error = change_user_password(user, old_password, new_password)

    if success:
        log_password_changed(
            user_id=user.id,
            success=True,
            ip_address=ip_address,
            user_agent=user_agent,
        )

        if _wants_json():
            return jsonify({"success": True, "message": "Mot de passe modifié."}), 200

        flash("Mot de passe modifié avec succès.", "success")
    else:
        log_password_changed(
            user_id=user.id,
            success=False,
            error_message=error,
            ip_address=ip_address,
            user_agent=user_agent,
        )

        if _wants_json():
            return jsonify({"error": error}), 400

        flash(error or ErrorMessages.INTERNAL_ERROR, "error")

    return redirect("/security", code=302)


# =============================================================================
# ROUTE 6 : GET /sessions
# =============================================================================
# ⭐ v1.0.3 : Ajout de `now=datetime.utcnow()` pour le template
# =============================================================================

@account_bp.route("/sessions", methods=["GET"])
@login_required
def sessions_page():
    """
    Page des sessions actives.
    
    ⭐ v1.0.3 : Ajout de `now` pour le calcul `time_since` dans le template.
    """
    user = get_current_user_from_session()

    # Récupère toutes les sessions (actives + récentes)
    try:
        sessions = get_user_sessions(user.id, active_only=False, limit=50)
    except Exception as e:
        logger.warning(f"Erreur get_user_sessions : {e}")
        sessions = []

    # Détermine la session courante
    cookie_name = current_app.config.get("SESSION_COOKIE_NAME", "session")
    current_token = request.cookies.get(cookie_name)
    current_session = verify_session_token(current_token) if current_token else None
    current_session_id = current_session.id if current_session else None

    return render_template(
        "sessions.html",
        user=user,
        sessions=sessions,
        current_session_id=current_session_id,
        now=datetime.utcnow(),  # ⭐ v1.0.3 : IMPORTANT pour le template
    )


# =============================================================================
# ROUTE 7 : POST/DELETE /sessions/<id>
# =============================================================================

@account_bp.route("/sessions/<int:session_id>", methods=["DELETE", "POST"])
@login_required
def sessions_revoke(session_id: int):
    """Révoque une session spécifique."""
    user = get_current_user_from_session()

    success, error = revoke_session_by_id(session_id, user.id)

    if _wants_json():
        if success:
            return jsonify({"success": True}), 200
        return jsonify({"error": error}), 400

    if success:
        flash("Session révoquée.", "success")
    else:
        flash(error or ErrorMessages.INTERNAL_ERROR, "error")

    return redirect("/sessions", code=302)


# =============================================================================
# ROUTE 8 : POST/DELETE /sessions/all
# =============================================================================

@account_bp.route("/sessions/all", methods=["DELETE", "POST"])
@login_required
def sessions_revoke_all():
    """Révoque toutes les sessions SAUF la courante."""
    user = get_current_user_from_session()

    cookie_name = current_app.config.get("SESSION_COOKIE_NAME", "session")
    current_token = request.cookies.get(cookie_name)
    current_session = verify_session_token(current_token) if current_token else None
    current_session_id = current_session.id if current_session else None

    count = revoke_all_sessions(
        user_id=user.id,
        except_session_id=current_session_id,
    )

    logger.info(f"Sessions révoquées : user_id={user.id} count={count}")

    if _wants_json():
        return jsonify({"success": True, "revoked_count": count}), 200

    flash(f"{count} session(s) révoquée(s).", "success")
    return redirect("/sessions", code=302)


# =============================================================================
# ROUTE 9 : GET /applications
# =============================================================================

@account_bp.route("/applications", methods=["GET"])
@login_required
def applications_page():
    """Page des applications autorisées."""
    user = get_current_user_from_session()

    # Récupère les consentements actifs
    try:
        consents = get_user_consents(user.id, active_only=True)
    except Exception as e:
        logger.warning(f"Erreur get_user_consents : {e}")
        consents = []

    # Enrichit avec les descriptions de scopes
    consents_data = []
    for consent in consents:
        consent_dict = consent.to_dict()
        consent_dict["scopes_with_desc"] = get_consent_scopes_with_descriptions(
            list(consent.scopes or [])
        )
        consents_data.append(consent_dict)

    return render_template(
        "applications.html",
        user=user,
        consents=consents_data,
    )


# =============================================================================
# ROUTE 10 : POST/DELETE /applications/<id>
# =============================================================================

@account_bp.route("/applications/<int:consent_id>", methods=["DELETE", "POST"])
@login_required
def applications_revoke(consent_id: int):
    """Révoque un consentement (application autorisée)."""
    user = get_current_user_from_session()

    ip_address = get_client_ip()
    user_agent = get_user_agent()

    # Vérifie que le consentement appartient bien à l'user
    from models_oauth import OAuthAuthorization
    consent = OAuthAuthorization.query.filter_by(
        id=consent_id,
        user_id=user.id,
    ).first()

    if not consent:
        error = "Application introuvable."
        if _wants_json():
            return jsonify({"error": error}), 404
        flash(error, "error")
        return redirect("/applications", code=302)

    client_id = consent.client_id
    client_name = consent.client.name if consent.client else "Inconnu"

    # Révoque
    success, error = revoke_consent(user.id, client_id)

    if success:
        log_consent_revoked(
            user_id=user.id,
            client_id=client_id,
            ip_address=ip_address,
            user_agent=user_agent,
        )

        logger.info(f"Consentement révoqué : user_id={user.id} client={client_name}")

        if _wants_json():
            return jsonify({"success": True}), 200

        flash(f"Accès révoqué pour {client_name}.", "success")
    else:
        if _wants_json():
            return jsonify({"error": error}), 400
        flash(error or ErrorMessages.INTERNAL_ERROR, "error")

    return redirect("/applications", code=302)


# =============================================================================
# ROUTE 11 : GET /api/me
# =============================================================================

@account_bp.route("/api/me", methods=["GET"])
@login_required
def api_me():
    """API : retourne les infos du user connecté (JSON)."""
    user = get_current_user_from_session()

    return jsonify({
        "success": True,
        "user": user.to_dict(),
        "email_verified": user.email_verified,
        "has_password": user.has_password(),
    }), 200


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    "account_bp",
]
