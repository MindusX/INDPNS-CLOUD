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
# HELPERS DU TABLEAU DE BORD /profile
# =============================================================================

# Événements affichés dans « Activité récente » : type → (libellé, icône)
_ACTIVITY_EVENTS = {
    "signup": ("Création du compte", "user"),
    "signin_success": ("Connexion réussie", "log-in"),
    "signin_failed": ("Échec de connexion", "alert-triangle"),
    "signout": ("Déconnexion", "log-out"),
    "signout_all": ("Déconnexion de tous les appareils", "log-out"),
    "password_changed": ("Mot de passe modifié", "lock"),
    "password_reset_requested": ("Réinitialisation du mot de passe demandée", "lock"),
    "password_reset_completed": ("Mot de passe réinitialisé", "lock"),
    "email_verified": ("Adresse email vérifiée", "mail"),
    "oauth_consent_granted": ("Application autorisée", "link"),
    "oauth_consent_revoked": ("Accès d'une application retiré", "link"),
    "provider_linked": ("Compte externe lié", "link"),
    "provider_unlinked": ("Compte externe délié", "link"),
    "provider_login": ("Connexion via un fournisseur", "log-in"),
    "session_revoked": ("Session fermée", "smartphone"),
    "account_locked": ("Compte verrouillé", "lock"),
    "account_unlocked": ("Compte déverrouillé", "unlock"),
    "profile_updated": ("Profil mis à jour", "user"),
}


def _parse_device(user_agent):
    """Retourne un texte court « Chrome · Android » à partir d'un User-Agent."""
    ua = (user_agent or "").lower()
    if not ua:
        return "Appareil inconnu"

    if "edg/" in ua:
        browser = "Edge"
    elif "opr/" in ua or "opera" in ua:
        browser = "Opera"
    elif "firefox" in ua:
        browser = "Firefox"
    elif "chrome" in ua or "crios" in ua:
        browser = "Chrome"
    elif "safari" in ua:
        browser = "Safari"
    else:
        browser = "Navigateur"

    if "android" in ua:
        system = "Android"
    elif "iphone" in ua or "ipad" in ua or "ios" in ua:
        system = "iOS"
    elif "windows" in ua:
        system = "Windows"
    elif "mac os" in ua or "macintosh" in ua:
        system = "macOS"
    elif "linux" in ua:
        system = "Linux"
    else:
        system = None

    return f"{browser} · {system}" if system else browser


def _build_activity(logs):
    """Transforme des AuditLog en lignes prêtes à afficher."""
    items = []
    for log in logs or []:
        label, icon = _ACTIVITY_EVENTS.get(
            log.event_type,
            (str(log.event_type).replace("_", " ").capitalize(), "activity"),
        )
        items.append({
            "label": label,
            "icon": icon,
            "success": bool(log.success),
            "ip": log.ip_address or "—",
            "device": _parse_device(log.user_agent),
            "created_at": log.created_at,
        })
    return items


def _build_security_report(user, session_count):
    """
    Bilan de sécurité du compte (style « Contrôle de sécurité » Google).

    Returns:
        dict {score, level, tone, checks: [{label, detail, ok, href, action}]}
    """
    failed = int(getattr(user, "failed_login_count", 0) or 0)

    try:
        has_password = bool(user.has_password())
    except Exception:
        has_password = False

    checks = [
        {
            "label": "Adresse email vérifiée",
            "ok": bool(user.email_verified),
            "detail": user.primary_email if user.email_verified
                      else "Vérifiez votre email pour pouvoir récupérer votre compte.",
            "href": None,
            "action": None,
        },
        {
            "label": "Mot de passe défini",
            "ok": has_password,
            "detail": "Votre compte est protégé par un mot de passe." if has_password
                      else "Aucun mot de passe : vous vous connectez via un compte externe.",
            "href": "/security",
            "action": "Gérer",
        },
        {
            "label": "Aucune tentative suspecte",
            "ok": failed == 0,
            "detail": "Aucun échec de connexion récent." if failed == 0
                      else f"{failed} tentative(s) de connexion échouée(s) récemment.",
            "href": "/security",
            "action": "Changer le mot de passe",
        },
        {
            "label": "Appareils connectés",
            "ok": session_count <= 5,
            "detail": f"{session_count} session(s) active(s)." if session_count <= 5
                      else f"{session_count} sessions actives : fermez celles que vous ne reconnaissez pas.",
            "href": "/sessions",
            "action": "Vérifier",
        },
    ]

    ok_count = sum(1 for c in checks if c["ok"])
    score = round(ok_count * 100 / len(checks))

    if score >= 100:
        level, tone = "Excellent", "ok"
    elif score >= 75:
        level, tone = "Bon", "ok"
    elif score >= 50:
        level, tone = "À renforcer", "warn"
    else:
        level, tone = "Fragile", "bad"

    return {"score": score, "level": level, "tone": tone, "checks": checks, "ok_count": ok_count}


# =============================================================================
# ROUTE 1 : GET /profile  (tableau de bord du compte)
# =============================================================================
# Les formulaires de modification NE sont PAS affichés dans la page : ils
# s'ouvrent dans une fenêtre quand l'utilisateur clique sur « Modifier ».
# Les formulaires envoient toujours vers POST /profile (route 2).
# =============================================================================

def _cover_url_for(user_id):
    """URL de la couverture (ou None) — jamais d'exception."""
    try:
        from routes_media import get_cover_url
        return get_cover_url(user_id)
    except Exception:
        return None


@account_bp.route("/profile", methods=["GET"])
@login_required
def profile_page():
    user = get_current_user_from_session()
    if not user:
        return redirect('/signin')

    is_admin = False
    try:
        is_admin = user.is_admin()
    except Exception:
        is_admin = False

    # Statistiques (30 jours)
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

    # Applications autorisées
    try:
        from handlers_consent import get_user_consents
        consents = get_user_consents(user.id, active_only=True)
    except Exception:
        consents = []
    consent_count = len(consents)

    # Tokens API actifs
    try:
        from models_core import ApiKey
        api_key_count = ApiKey.query.filter_by(user_id=user.id, status="active").count()
    except Exception:
        api_key_count = 0

    # Comptes externes liés
    try:
        from models_core import UserIdentity
        identities = UserIdentity.query.filter_by(user_id=user.id).all()
    except Exception:
        identities = []

    # Activité récente (5 derniers événements pertinents)
    try:
        from handlers_audit import get_user_audit_logs
        logs = get_user_audit_logs(
            user.id, limit=5, event_types=list(_ACTIVITY_EVENTS.keys())
        )
    except Exception as e:
        logger.warning(f"Erreur activité récente : {e}")
        logs = []

    name_source = user.display_name or (user.primary_email or "").split("@")[0]
    first_name = name_source.split()[0] if name_source else ""

    return render_template(
        "profile.html",
        user=user,
        stats=stats,
        session_count=session_count,
        consent_count=consent_count,
        api_key_count=api_key_count,
        recent_consents=consents[:3],
        identities=identities,
        activity=_build_activity(logs),
        security=_build_security_report(user, session_count),
        first_name=first_name,
        is_admin=is_admin,
        cover_url=_cover_url_for(user.id),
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
