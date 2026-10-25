# =============================================================================
# INDPNS AUTH — ROUTES ADMIN
# =============================================================================
# Fichier : routes_admin.py
# Rôle    : Interface d'administration complète (/admin/*)
# Version : 1.0 (PRODUCTION)
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier expose l'INTERFACE D'ADMINISTRATION :
#
#   DASHBOARD :
#     GET  /admin                          → Dashboard avec stats
#
#   USERS :
#     GET  /admin/users                    → Liste paginée
#     GET  /admin/users/<id>               → Détails
#     POST /admin/users/<id>               → Modifier
#     POST /admin/users/<id>/delete        → Supprimer (hard)
#     POST /admin/users/<id>/lock          → Verrouiller
#     POST /admin/users/<id>/unlock        → Déverrouiller
#     POST /admin/users/<id>/verify-email  → Forcer vérification email
#
#   CLIENTS OAUTH :
#     GET  /admin/clients                  → Liste paginée
#     GET  /admin/clients/new              → Formulaire création
#     POST /admin/clients                  → Créer
#     GET  /admin/clients/<id>             → Détails
#     POST /admin/clients/<id>             → Modifier
#     POST /admin/clients/<id>/delete      → Supprimer
#     POST /admin/clients/<id>/rotate      → Régénérer secret (modal)
#
#   AUDIT :
#     GET  /admin/audit                    → Logs avec filtres
#
#   STATS :
#     GET  /admin/stats                    → Statistiques détaillées
#
#   SETTINGS :
#     GET  /admin/settings                 → Feature flags
#     POST /admin/settings                 → Mise à jour flags
#
#   ADMINS :
#     GET  /admin/admins                   → Liste admins
#     POST /admin/admins/grant             → Accorder rôle
#     POST /admin/admins/revoke            → Retirer rôle
#
# CARACTÉRISTIQUES PRODUCTION :
#   - Auth obligatoire (session) + rôle admin
#   - CSRF Flask-WTF
#   - Pagination sur toutes les listes
#   - Filtres + recherche
#   - Audit de TOUTES les actions admin
#   - Protection du dernier super_admin
#   - Affichage secret client UNE SEULE FOIS
#
# =============================================================================

import logging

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

from handlers_admin import (
    # Clients OAuth
    create_auth_client,
    update_auth_client,
    rotate_client_secret,
    delete_auth_client,
    list_clients_paginated,
    # Users
    list_users_paginated,
    admin_update_user,
    admin_delete_user,
    admin_lock_user,
    admin_unlock_user,
    # Admins
    is_admin_user,
    is_super_admin_user,
    get_admin_role,
    grant_admin,
    revoke_admin,
    list_admins,
    # Stats
    get_global_stats,
    get_client_stats,
    get_user_stats,
    # Audit
    list_audit_logs_paginated,
)
from handlers_user import find_user_by_id
from handlers_session import get_current_user_from_session
from handlers_audit import (
    log_admin_action,
    get_audit_stats,
)
from handlers_security import (
    get_client_ip,
    get_user_agent,
)
from utils_constants import (
    AdminRole,
    ErrorMessages,
    SUPPORTED_SCOPES,
)


logger = logging.getLogger(__name__)


# =============================================================================
# BLUEPRINT
# =============================================================================

admin_bp = Blueprint(
    "admin",
    __name__,
    url_prefix="/admin",
)


# =============================================================================
# HELPERS
# =============================================================================

def _require_admin(require_super: bool = False):
    """
    Vérifie que l'user est connecté ET admin.

    Args:
        require_super: Si True, exige le rôle super_admin.

    Returns:
        Tuple (user, error_response).
    """
    user = get_current_user_from_session()

    if not user:
        # Redirection vers /signin
        next_url = request.full_path if request.query_string else request.path
        return None, redirect(f"/signin?next={next_url}", code=302)

    if not is_admin_user(user.id):
        logger.warning(f"Accès admin refusé : user_id={user.id}")
        return None, _render_error(
            403,
            "Accès interdit",
            "Vous n'avez pas les droits d'administration.",
        )

    if require_super and not is_super_admin_user(user.id):
        return None, _render_error(
            403,
            "Accès super-admin requis",
            "Cette action nécessite le rôle super_admin.",
        )

    return user, None


def _render_error(code: int, message: str, description: str = ""):
    """Rend une page d'erreur (layout admin)."""
    return render_template(
        "error.html",
        error_code=code,
        error_message=message,
        error_description=description,
        is_admin=True,
    ), code


def _to_bool(value):
    """Convertit une valeur de formulaire/JSON en bool (None si vide).

    ⚠️ bool("false") vaut True en Python : on interprète donc les chaînes.
    """
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "on", "yes", "oui")


def _wants_json() -> bool:
    """Vérifie si le client attend du JSON."""
    if request.is_json:
        return True
    accept = request.headers.get("Accept", "")
    if "application/json" in accept and "text/html" not in accept:
        return True
    if request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return True
    return False


def _get_pagination_params() -> dict:
    """Récupère les paramètres de pagination standard."""
    return {
        "page": max(1, int(request.args.get("page", 1))),
        "per_page": min(100, max(5, int(request.args.get("per_page", 25)))),
        "search": request.args.get("search", "").strip() or None,
    }


# =============================================================================
# ROUTE 1 : GET /admin — Dashboard
# =============================================================================

@admin_bp.route("/", methods=["GET"])
@admin_bp.route("", methods=["GET"])
def dashboard():
    """Dashboard principal avec stats globales."""
    user, error_response = _require_admin()
    if error_response:
        return error_response

    # Stats globales (30 jours)
    stats = get_global_stats(days=30)

    # Stats d'audit (7 jours)
    audit_stats = get_audit_stats(days=7)

    # Derniers événements (10)
    recent_logs = list_audit_logs_paginated(page=1, per_page=10).get("items", [])

    return render_template(
        "admin/dashboard.html",
        user=user,
        stats=stats,
        audit_stats=audit_stats,
        recent_logs=recent_logs,
    )


# =============================================================================
# ROUTES USERS
# =============================================================================

@admin_bp.route("/users", methods=["GET"])
def users_list():
    """Liste paginée des users."""
    user, error_response = _require_admin()
    if error_response:
        return error_response

    params = _get_pagination_params()

    pagination = list_users_paginated(
        page=params["page"],
        per_page=params["per_page"],
        search=params["search"],
        active_only=request.args.get("active_only") == "1",
        verified_only=request.args.get("verified_only") == "1",
    )

    return render_template(
        "admin/users.html",
        user=user,
        pagination=pagination,
        search=params["search"] or "",
        filters={
            "active_only": request.args.get("active_only") == "1",
            "verified_only": request.args.get("verified_only") == "1",
        },
    )


@admin_bp.route("/users/<int:user_id>", methods=["GET"])
def user_detail(user_id: int):
    """Détails d'un user."""
    user, error_response = _require_admin()
    if error_response:
        return error_response

    target_user = find_user_by_id(user_id)
    if not target_user:
        return _render_error(404, "Utilisateur introuvable", "")

    # Stats du user
    user_stats = get_user_stats(user_id, days=30)

    # Sessions actives
    from handlers_session import get_user_sessions
    sessions = get_user_sessions(user_id, active_only=True)

    # Consentements
    from handlers_consent import get_user_consents
    consents = get_user_consents(user_id, active_only=True)

    # Identités OAuth
    from models_core import UserIdentity
    identities = UserIdentity.query.filter_by(user_id=user_id).all()

    # Derniers logs d'audit
    from handlers_audit import get_user_audit_logs
    recent_logs = get_user_audit_logs(user_id, limit=20)

    return render_template(
        "admin/user_detail.html",
        user=user,
        target_user=target_user,
        user_stats=user_stats,
        sessions=sessions,
        consents=consents,
        identities=identities,
        recent_logs=recent_logs,
        target_is_admin=is_admin_user(user_id),
        target_admin_role=get_admin_role(user_id),
    )


@admin_bp.route("/users/<int:user_id>", methods=["POST", "PUT"])
def user_update(user_id: int):
    """Modifie un user."""
    admin_user, error_response = _require_admin()
    if error_response:
        return error_response

    target_user = find_user_by_id(user_id)
    if not target_user:
        if _wants_json():
            return jsonify({"error": "Utilisateur introuvable"}), 404
        return _render_error(404, "Utilisateur introuvable", "")

    data = request.get_json() if request.is_json else request.form.to_dict()

    success, error = admin_update_user(
        user_id=user_id,
        is_active=_to_bool(data.get("is_active")),
        email_verified=_to_bool(data.get("email_verified")),
        display_name=data.get("display_name"),
        admin_user_id=admin_user.id,
    )

    log_admin_action(
        admin_user_id=admin_user.id,
        action="update_user",
        target_type="user",
        target_id=user_id,
        success=success,
        error_message=error,
        ip_address=get_client_ip(),
        user_agent=get_user_agent(),
    )

    if _wants_json():
        if success:
            return jsonify({"success": True, "user": target_user.to_dict_full()}), 200
        return jsonify({"error": error}), 400

    if success:
        flash("Utilisateur mis à jour.", "success")
    else:
        flash(error or ErrorMessages.INTERNAL_ERROR, "error")

    return redirect(f"/admin/users/{user_id}", code=302)


@admin_bp.route("/users/<int:user_id>/delete", methods=["POST"])
def user_delete(user_id: int):
    """Supprime un user (hard delete)."""
    admin_user, error_response = _require_admin()
    if error_response:
        return error_response

    # Protection : ne pas se supprimer soi-même
    if user_id == admin_user.id:
        if _wants_json():
            return jsonify({"error": "Vous ne pouvez pas vous supprimer vous-même."}), 400
        flash("Vous ne pouvez pas vous supprimer vous-même.", "error")
        return redirect(f"/admin/users/{user_id}", code=302)

    # Protection : ne pas supprimer un super_admin (sauf si on est super_admin)
    target_role = get_admin_role(user_id)
    if target_role == AdminRole.SUPER_ADMIN and not is_super_admin_user(admin_user.id):
        if _wants_json():
            return jsonify({"error": "Seul un super_admin peut supprimer un super_admin."}), 403
        flash("Seul un super_admin peut supprimer un super_admin.", "error")
        return redirect(f"/admin/users/{user_id}", code=302)

    success, error = admin_delete_user(
        user_id=user_id,
        admin_user_id=admin_user.id,
    )

    log_admin_action(
        admin_user_id=admin_user.id,
        action="delete_user",
        target_type="user",
        target_id=user_id,
        success=success,
        error_message=error,
        ip_address=get_client_ip(),
        user_agent=get_user_agent(),
    )

    if _wants_json():
        if success:
            return jsonify({"success": True}), 200
        return jsonify({"error": error}), 400

    if success:
        flash("Utilisateur supprimé.", "success")
        return redirect("/admin/users", code=302)

    flash(error or ErrorMessages.INTERNAL_ERROR, "error")
    return redirect(f"/admin/users/{user_id}", code=302)


@admin_bp.route("/users/<int:user_id>/lock", methods=["POST"])
def user_lock(user_id: int):
    """Verrouille un user."""
    admin_user, error_response = _require_admin()
    if error_response:
        return error_response

    duration = int(request.form.get("duration", 900))

    success, error = admin_lock_user(
        user_id=user_id,
        duration_seconds=duration,
        admin_user_id=admin_user.id,
    )

    log_admin_action(
        admin_user_id=admin_user.id,
        action="lock_user",
        target_type="user",
        target_id=user_id,
        success=success,
        error_message=error,
        duration=duration,
        ip_address=get_client_ip(),
        user_agent=get_user_agent(),
    )

    if _wants_json():
        return jsonify({"success": success, "error": error}), 200 if success else 400

    if success:
        flash("Utilisateur verrouillé.", "success")
    else:
        flash(error or ErrorMessages.INTERNAL_ERROR, "error")

    return redirect(f"/admin/users/{user_id}", code=302)


@admin_bp.route("/users/<int:user_id>/unlock", methods=["POST"])
def user_unlock(user_id: int):
    """Déverrouille un user."""
    admin_user, error_response = _require_admin()
    if error_response:
        return error_response

    success, error = admin_unlock_user(
        user_id=user_id,
        admin_user_id=admin_user.id,
    )

    log_admin_action(
        admin_user_id=admin_user.id,
        action="unlock_user",
        target_type="user",
        target_id=user_id,
        success=success,
        error_message=error,
        ip_address=get_client_ip(),
        user_agent=get_user_agent(),
    )

    if _wants_json():
        return jsonify({"success": success, "error": error}), 200 if success else 400

    if success:
        flash("Utilisateur déverrouillé.", "success")
    else:
        flash(error or ErrorMessages.INTERNAL_ERROR, "error")

    return redirect(f"/admin/users/{user_id}", code=302)


# =============================================================================
# ROUTES CLIENTS OAUTH
# =============================================================================

@admin_bp.route("/clients", methods=["GET"])
def clients_list():
    """Liste paginée des clients OAuth."""
    user, error_response = _require_admin()
    if error_response:
        return error_response

    params = _get_pagination_params()

    pagination = list_clients_paginated(
        page=params["page"],
        per_page=params["per_page"],
        search=params["search"],
        active_only=request.args.get("active_only") == "1",
    )

    return render_template(
        "admin/clients.html",
        user=user,
        pagination=pagination,
        search=params["search"] or "",
        filters={"active_only": request.args.get("active_only") == "1"},
    )


@admin_bp.route("/clients/new", methods=["GET"])
def client_create_page():
    """Page de création d'un client OAuth."""
    user, error_response = _require_admin()
    if error_response:
        return error_response

    return render_template(
        "admin/client_create.html",
        user=user,
        supported_scopes=SUPPORTED_SCOPES,
    )


@admin_bp.route("/clients", methods=["POST"])
def client_create():
    """Crée un nouveau client OAuth."""
    admin_user, error_response = _require_admin()
    if error_response:
        return error_response

    data = request.form.to_dict()

    name = (data.get("name") or "").strip()
    redirect_uris_raw = (data.get("redirect_uris") or "").strip()
    scopes_raw = (data.get("scopes") or "").strip()
    description = (data.get("description") or "").strip() or None
    logo_url = (data.get("logo_url") or "").strip() or None
    homepage_url = (data.get("homepage_url") or "").strip() or None
    is_confidential = data.get("is_confidential") != "0"
    owner_email = (data.get("owner_email") or "").strip() or None

    # Parse redirect_uris (1 par ligne ou séparés par virgules)
    redirect_uris = [
        uri.strip()
        for uri in redirect_uris_raw.replace(",", "\n").split("\n")
        if uri.strip()
    ]

    # Parse scopes
    scopes = [
        s.strip()
        for s in scopes_raw.replace(",", " ").split()
        if s.strip()
    ]

    # Crée le client
    client, client_secret, error = create_auth_client(
        name=name,
        redirect_uris=redirect_uris,
        scopes=scopes,
        description=description,
        logo_url=logo_url,
        homepage_url=homepage_url,
        is_confidential=is_confidential,
        owner_email=owner_email,
        created_by_user_id=admin_user.id,
    )

    log_admin_action(
        admin_user_id=admin_user.id,
        action="create_client",
        target_type="client",
        target_id=client.id if client else None,
        success=client is not None,
        error_message=error,
        client_name=name,
        ip_address=get_client_ip(),
        user_agent=get_user_agent(),
    )

    if error or not client:
        flash(error or "Erreur lors de la création du client.", "error")
        return render_template(
            "admin/client_create.html",
            user=admin_user,
            supported_scopes=SUPPORTED_SCOPES,
            form_data=data,
        ), 400

    # ⚠️ Affiche le secret UNE SEULE FOIS (dans un flash de type "success")
    flash(
        f"Client créé ! ⚠️ COPIEZ LE SECRET MAINTENANT : {client_secret}",
        "success_credentials",
    )

    return redirect(f"/admin/clients/{client.id}", code=302)


@admin_bp.route("/clients/<int:client_id>", methods=["GET"])
def client_detail(client_id: int):
    """Détails d'un client OAuth."""
    user, error_response = _require_admin()
    if error_response:
        return error_response

    from models_oauth import OAuthClient
    client = OAuthClient.query.get(client_id)
    if not client:
        return _render_error(404, "Client introuvable", "")

    # Stats du client
    client_stats = get_client_stats(client_id, days=30)

    # Consentements actifs
    from handlers_consent import get_client_consent_count
    consent_count = get_client_consent_count(client_id)

    # Derniers logs
    from handlers_audit import get_client_audit_logs
    recent_logs = get_client_audit_logs(client_id, limit=20)

    return render_template(
        "admin/client_detail.html",
        user=user,
        client=client,
        client_stats=client_stats,
        consent_count=consent_count,
        recent_logs=recent_logs,
        supported_scopes=SUPPORTED_SCOPES,
    )


@admin_bp.route("/clients/<int:client_id>", methods=["POST", "PUT"])
def client_update(client_id: int):
    """Modifie un client OAuth."""
    admin_user, error_response = _require_admin()
    if error_response:
        return error_response

    from models_oauth import OAuthClient
    client = OAuthClient.query.get(client_id)
    if not client:
        return _render_error(404, "Client introuvable", "")

    data = request.get_json() if request.is_json else request.form.to_dict()

    # Parse redirect_uris
    redirect_uris = None
    if "redirect_uris" in data:
        raw = data["redirect_uris"]
        if isinstance(raw, str):
            redirect_uris = [
                uri.strip()
                for uri in raw.replace(",", "\n").split("\n")
                if uri.strip()
            ]
        elif isinstance(raw, list):
            redirect_uris = raw

    # Parse scopes
    scopes = None
    if "scopes" in data:
        raw = data["scopes"]
        if isinstance(raw, str):
            scopes = [s.strip() for s in raw.replace(",", " ").split() if s.strip()]
        elif isinstance(raw, list):
            scopes = raw

    success, error = update_auth_client(
        client_id=client_id,
        name=data.get("name") if "name" in data else None,
        redirect_uris=redirect_uris,
        scopes=scopes,
        description=data.get("description") if "description" in data else None,
        logo_url=data.get("logo_url") if "logo_url" in data else None,
        homepage_url=data.get("homepage_url") if "homepage_url" in data else None,
        is_active=_to_bool(data.get("is_active")),
        admin_user_id=admin_user.id,
    )

    log_admin_action(
        admin_user_id=admin_user.id,
        action="update_client",
        target_type="client",
        target_id=client_id,
        success=success,
        error_message=error,
        ip_address=get_client_ip(),
        user_agent=get_user_agent(),
    )

    if _wants_json():
        if success:
            return jsonify({"success": True, "client": client.to_dict_admin()}), 200
        return jsonify({"error": error}), 400

    if success:
        flash("Client mis à jour.", "success")
    else:
        flash(error or ErrorMessages.INTERNAL_ERROR, "error")

    return redirect(f"/admin/clients/{client_id}", code=302)


@admin_bp.route("/clients/<int:client_id>/rotate", methods=["POST"])
def client_rotate_secret(client_id: int):
    """
    Régénère le client_secret.

    ⚠️ Le nouveau secret est affiché UNE SEULE FOIS.
    """
    admin_user, error_response = _require_admin()
    if error_response:
        return error_response

    new_secret, error = rotate_client_secret(
        client_id=client_id,
        admin_user_id=admin_user.id,
    )

    log_admin_action(
        admin_user_id=admin_user.id,
        action="rotate_client_secret",
        target_type="client",
        target_id=client_id,
        success=new_secret is not None,
        error_message=error,
        ip_address=get_client_ip(),
        user_agent=get_user_agent(),
    )

    if error or not new_secret:
        if _wants_json():
            return jsonify({"error": error}), 400
        flash(error or ErrorMessages.INTERNAL_ERROR, "error")
        return redirect(f"/admin/clients/{client_id}", code=302)

    # ⚠️ Affiche le nouveau secret UNE SEULE FOIS
    flash(
        f"Secret régénéré ! ⚠️ COPIEZ LE MAINTENANT : {new_secret}",
        "success_credentials",
    )

    return redirect(f"/admin/clients/{client_id}", code=302)


@admin_bp.route("/clients/<int:client_id>/delete", methods=["POST"])
def client_delete(client_id: int):
    """Supprime un client OAuth."""
    admin_user, error_response = _require_admin(require_super=True)
    if error_response:
        return error_response

    success, error = delete_auth_client(
        client_id=client_id,
        admin_user_id=admin_user.id,
    )

    log_admin_action(
        admin_user_id=admin_user.id,
        action="delete_client",
        target_type="client",
        target_id=client_id,
        success=success,
        error_message=error,
        ip_address=get_client_ip(),
        user_agent=get_user_agent(),
    )

    if _wants_json():
        return jsonify({"success": success, "error": error}), 200 if success else 400

    if success:
        flash("Client supprimé.", "success")
        return redirect("/admin/clients", code=302)

    flash(error or ErrorMessages.INTERNAL_ERROR, "error")
    return redirect(f"/admin/clients/{client_id}", code=302)


# =============================================================================
# ROUTES AUDIT
# =============================================================================

@admin_bp.route("/audit", methods=["GET"])
def audit_logs():
    """Logs d'audit avec filtres."""
    user, error_response = _require_admin()
    if error_response:
        return error_response

    params = _get_pagination_params()

    # Filtres
    event_types = request.args.getlist("event_type") or None
    user_id = request.args.get("user_id", type=int)
    client_id = request.args.get("client_id", type=int)
    success_only = request.args.get("success_only") == "1"
    failures_only = request.args.get("failures_only") == "1"

    # Dates
    start_date = None
    end_date = None
    if request.args.get("start_date"):
        from utils_time import from_iso
        start_date = from_iso(request.args["start_date"])
    if request.args.get("end_date"):
        from utils_time import from_iso
        end_date = from_iso(request.args["end_date"])

    pagination = list_audit_logs_paginated(
        page=params["page"],
        per_page=params["per_page"],
        event_types=event_types,
        user_id=user_id,
        client_id=client_id,
        success_only=success_only,
        failures_only=failures_only,
        start_date=start_date,
        end_date=end_date,
    )

    return render_template(
        "admin/audit.html",
        user=user,
        pagination=pagination,
        filters={
            "event_types": event_types or [],
            "user_id": user_id,
            "client_id": client_id,
            "success_only": success_only,
            "failures_only": failures_only,
            "start_date": request.args.get("start_date", ""),
            "end_date": request.args.get("end_date", ""),
        },
    )


# =============================================================================
# ROUTES STATS
# =============================================================================

@admin_bp.route("/stats", methods=["GET"])
def stats_page():
    """Statistiques détaillées."""
    user, error_response = _require_admin()
    if error_response:
        return error_response

    days = int(request.args.get("days", 30))

    stats = get_global_stats(days=days)
    audit_stats = get_audit_stats(days=days)

    # Rate limit stats
    from handlers_rate_limit import get_rate_limit_stats
    rate_stats = get_rate_limit_stats()

    return render_template(
        "admin/stats.html",
        user=user,
        stats=stats,
        audit_stats=audit_stats,
        rate_stats=rate_stats,
        days=days,
    )


# =============================================================================
# ROUTES SETTINGS (feature flags uniquement)
# =============================================================================

@admin_bp.route("/settings", methods=["GET"])
def settings_page():
    """Configuration globale (feature flags)."""
    user, error_response = _require_admin(require_super=True)
    if error_response:
        return error_response

    # Récupère les feature flags actuels
    flags = {
        "signup_enabled": current_app.config.get("SIGNUP_ENABLED", True),
        "webhooks_enabled": current_app.config.get("WEBHOOKS_ENABLED", False),
        "two_factor_enabled": current_app.config.get("TWO_FACTOR_ENABLED", False),
        "require_email_verification": current_app.config.get(
            "REQUIRE_EMAIL_VERIFICATION", False
        ),
    }

    # Infos sur la configuration (lecture seule)
    config_info = {
        "environment": current_app.config.get("ENVIRONMENT"),
        "base_url": current_app.config.get("BASE_URL"),
        "issuer": current_app.config.get("ISSUER"),
        "access_token_ttl": current_app.config.get("ACCESS_TOKEN_TTL"),
        "refresh_token_ttl": current_app.config.get("REFRESH_TOKEN_TTL"),
        "session_ttl": current_app.config.get("SESSION_TTL"),
        "bcrypt_cost": current_app.config.get("BCRYPT_COST"),
    }

    return render_template(
        "admin/settings.html",
        user=user,
        flags=flags,
        config_info=config_info,
    )


@admin_bp.route("/settings", methods=["POST"])
def settings_update():
    """Mise à jour des feature flags."""
    user, error_response = _require_admin(require_super=True)
    if error_response:
        return error_response

    data = request.form.to_dict()

    # ⚠️ Les feature flags modifiables à chaud
    # (les TTL restent en env, nécessitent un redémarrage)
    changes = {}

    if "signup_enabled" in data:
        current_app.config["SIGNUP_ENABLED"] = data["signup_enabled"] == "1"
        changes["signup_enabled"] = current_app.config["SIGNUP_ENABLED"]

    if "webhooks_enabled" in data:
        current_app.config["WEBHOOKS_ENABLED"] = data["webhooks_enabled"] == "1"
        changes["webhooks_enabled"] = current_app.config["WEBHOOKS_ENABLED"]

    if "two_factor_enabled" in data:
        current_app.config["TWO_FACTOR_ENABLED"] = data["two_factor_enabled"] == "1"
        changes["two_factor_enabled"] = current_app.config["TWO_FACTOR_ENABLED"]

    if "require_email_verification" in data:
        current_app.config["REQUIRE_EMAIL_VERIFICATION"] = (
            data["require_email_verification"] == "1"
        )
        changes["require_email_verification"] = current_app.config[
            "REQUIRE_EMAIL_VERIFICATION"
        ]

    log_admin_action(
        admin_user_id=user.id,
        action="update_settings",
        success=True,
        changes=changes,
        ip_address=get_client_ip(),
        user_agent=get_user_agent(),
    )

    logger.warning(
        f"Feature flags modifiés par admin={user.id} : {changes}"
    )

    flash("Configuration mise à jour.", "success")
    return redirect("/admin/settings", code=302)


# =============================================================================
# ROUTES ADMINS
# =============================================================================

@admin_bp.route("/admins", methods=["GET"])
def admins_list():
    """Liste des administrateurs."""
    user, error_response = _require_admin(require_super=True)
    if error_response:
        return error_response

    admins = list_admins()

    return render_template(
        "admin/admins.html",
        user=user,
        admins=admins,
    )


@admin_bp.route("/admins/grant", methods=["POST"])
def admin_grant():
    """Accorde le rôle admin à un user."""
    admin_user, error_response = _require_admin(require_super=True)
    if error_response:
        return error_response

    data = request.form.to_dict()
    target_email = (data.get("email") or "").strip().lower()
    role = data.get("role", AdminRole.ADMIN)

    if not target_email:
        flash("Email requis.", "error")
        return redirect("/admin/admins", code=302)

    # Cherche le user
    from handlers_user import find_user_by_email
    target = find_user_by_email(target_email)

    if not target:
        flash("Utilisateur introuvable.", "error")
        return redirect("/admin/admins", code=302)

    success, error = grant_admin(
        user_id=target.id,
        role=role,
        granted_by_user_id=admin_user.id,
    )

    log_admin_action(
        admin_user_id=admin_user.id,
        action="grant_admin",
        target_type="user",
        target_id=target.id,
        success=success,
        error_message=error,
        role=role,
        ip_address=get_client_ip(),
        user_agent=get_user_agent(),
    )

    if success:
        flash(f"Rôle '{role}' accordé à {target.primary_email}.", "success")
    else:
        flash(error or ErrorMessages.INTERNAL_ERROR, "error")

    return redirect("/admin/admins", code=302)


@admin_bp.route("/admins/revoke", methods=["POST"])
def admin_revoke():
    """Retire le rôle admin d'un user."""
    admin_user, error_response = _require_admin(require_super=True)
    if error_response:
        return error_response

    data = request.form.to_dict()
    target_user_id = data.get("user_id", type=int) if hasattr(data.get("user_id"), "type") else int(data.get("user_id", 0))

    if not target_user_id:
        flash("ID utilisateur requis.", "error")
        return redirect("/admin/admins", code=302)

    # Protection : ne pas se révoquer soi-même
    if target_user_id == admin_user.id:
        flash("Vous ne pouvez pas révoquer votre propre rôle.", "error")
        return redirect("/admin/admins", code=302)

    success, error = revoke_admin(
        user_id=target_user_id,
        revoked_by_user_id=admin_user.id,
    )

    log_admin_action(
        admin_user_id=admin_user.id,
        action="revoke_admin",
        target_type="user",
        target_id=target_user_id,
        success=success,
        error_message=error,
        ip_address=get_client_ip(),
        user_agent=get_user_agent(),
    )

    if success:
        flash("Rôle admin révoqué.", "success")
    else:
        flash(error or ErrorMessages.INTERNAL_ERROR, "error")

    return redirect("/admin/admins", code=302)


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    "admin_bp",
]
