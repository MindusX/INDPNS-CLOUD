# =============================================================================
# INDPNS AUTH — ROUTES INTERNES
# =============================================================================
# Fichier : routes_internal.py
# Rôle    : Endpoints internes (cron, health, admin API)
# Version : 1.0 (PRODUCTION)
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier expose les ENDPOINTS INTERNES utilisés par :
#   - Render (health check)
#   - Cron jobs (cleanup périodique)
#   - Produits Indpns (vérification user)
#   - Monitoring (stats)
#
# AUTHENTIFICATION :
#   Header `X-Internal-Token` obligatoire.
#   Valeur = INTERNAL_API_TOKEN (variable d'environnement).
#
# ENDPOINTS :
#   GET  /internal/health              → Health check (public, sans auth)
#   POST /internal/cleanup             → Cleanup sessions/tokens/logs/buckets
#   POST /internal/users/verify        → Vérifier un user (par email ou ID)
#   POST /internal/sessions/revoke-all → Révoquer toutes les sessions d'un user
#   GET  /internal/stats               → Stats rapides pour monitoring
#   GET  /internal/signing-keys/stats  → Stats des clés de signature
#
# =============================================================================

import logging
from datetime import datetime, timezone

from flask import (
    Blueprint,
    current_app,
    jsonify,
    make_response,
    request,
)

from handlers_session import cleanup_expired_sessions, revoke_all_sessions
from handlers_token import cleanup_expired_tokens, revoke_all_user_tokens
from handlers_audit import purge_old_logs
from handlers_rate_limit import cleanup_expired_buckets
from handlers_signing_key import (
    cleanup_old_signing_keys,
    get_signing_keys_stats,
    get_or_create_signing_key,
)
from handlers_user import find_user_by_email, find_user_by_id
from extensions import db


logger = logging.getLogger(__name__)


# =============================================================================
# BLUEPRINT
# =============================================================================

internal_bp = Blueprint(
    "internal",
    __name__,
    url_prefix="/internal",
)


# =============================================================================
# HELPERS
# =============================================================================

def _check_internal_token() -> bool:
    """
    Vérifie le header X-Internal-Token.

    Returns:
        True si le token est valide.
    """
    expected_token = current_app.config.get("INTERNAL_API_TOKEN")

    if not expected_token:
        logger.error("INTERNAL_API_TOKEN non configuré !")
        return False

    provided_token = request.headers.get("X-Internal-Token", "")

    if not provided_token:
        return False

    # Comparaison en temps constant (anti-timing attack)
    from utils_crypto import constant_time_compare
    return constant_time_compare(provided_token, expected_token)


def _require_internal_token():
    """
    Vérifie le token interne et retourne une erreur 401 si invalide.

    Returns:
        None si OK, Response d'erreur sinon.
    """
    if not _check_internal_token():
        logger.warning(
            f"Accès /internal refusé : ip={request.remote_addr} "
            f"path={request.path}"
        )
        return jsonify({
            "error": "unauthorized",
            "error_description": "Token interne invalide ou manquant.",
        }), 401
    return None


def _no_cache(response):
    """Ajoute les headers no-store."""
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    return response


# =============================================================================
# ROUTE 1 : GET /internal/health
# =============================================================================

@internal_bp.route("/health", methods=["GET"])
def health():
    """
    Health check (PUBLIC — pas d'authentification).

    Utilisé par Render pour vérifier que le service est vivant.

    Returns:
        JSON avec le statut.
    """
    try:
        # Test DB
        db_ok = False
        try:
            from sqlalchemy import text
            db.session.execute(text("SELECT 1")).scalar()
            db_ok = True
        except Exception as e:
            logger.error(f"Health check DB KO : {e}")

        # Test SigningKey
        signing_key_ok = False
        try:
            sk = get_or_create_signing_key()
            signing_key_ok = sk is not None
        except Exception as e:
            logger.error(f"Health check SigningKey KO : {e}")

        status_code = 200 if (db_ok and signing_key_ok) else 503

        return jsonify({
            "status": "ok" if status_code == 200 else "degraded",
            "service": "indpns-auth",
            "environment": current_app.config.get("ENVIRONMENT"),
            "checks": {
                "database": "ok" if db_ok else "error",
                "signing_key": "ok" if signing_key_ok else "error",
            },
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }), status_code

    except Exception as e:
        logger.exception(f"Erreur health check : {e}")
        return jsonify({
            "status": "error",
            "service": "indpns-auth",
            "error": str(e),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }), 503


# =============================================================================
# ROUTE 2 : POST /internal/cleanup
# =============================================================================

@internal_bp.route("/cleanup", methods=["POST"])
def cleanup():
    """
    Cleanup périodique (appelé par cron Render).

    Supprime :
      - Sessions expirées (> 30j après expiration)
      - Tokens OAuth expirés (> 30j après expiration)
      - Logs d'audit (> 90j)
      - Buckets de rate limit expirés
      - Clés de signature rotées (> 180j)

    Returns:
        JSON avec les compteurs.
    """
    error_response = _require_internal_token()
    if error_response:
        return error_response

    results = {}

    # Sessions
    try:
        results["sessions_deleted"] = cleanup_expired_sessions()
    except Exception as e:
        logger.exception(f"Erreur cleanup sessions : {e}")
        results["sessions_deleted"] = -1

    # Tokens
    try:
        results["tokens_deleted"] = cleanup_expired_tokens()
    except Exception as e:
        logger.exception(f"Erreur cleanup tokens : {e}")
        results["tokens_deleted"] = -1

    # Logs d'audit
    try:
        results["audit_logs_deleted"] = purge_old_logs()
    except Exception as e:
        logger.exception(f"Erreur cleanup audit logs : {e}")
        results["audit_logs_deleted"] = -1

    # Rate limit buckets
    try:
        results["rate_limit_buckets_deleted"] = cleanup_expired_buckets()
    except Exception as e:
        logger.exception(f"Erreur cleanup rate limit : {e}")
        results["rate_limit_buckets_deleted"] = -1

    # Signing keys
    try:
        results["signing_keys_deleted"] = cleanup_old_signing_keys()
    except Exception as e:
        logger.exception(f"Erreur cleanup signing keys : {e}")
        results["signing_keys_deleted"] = -1

    logger.info(f"Cleanup terminé : {results}")

    response = make_response(jsonify({
        "success": True,
        "results": results,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }), 200)
    return _no_cache(response)


# =============================================================================
# ROUTE 3 : POST /internal/users/verify
# =============================================================================

@internal_bp.route("/users/verify", methods=["POST"])
def users_verify():
    """
    Vérifie l'existence et le statut d'un user.

    Utilisé par les produits Indpns pour valider un user_id.

    Body JSON :
        {"user_id": 123} ou {"email": "user@example.com"}

    Returns:
        JSON avec les infos du user.
    """
    error_response = _require_internal_token()
    if error_response:
        return error_response

    data = request.get_json() or {}

    user_id = data.get("user_id")
    email = data.get("email")

    if not user_id and not email:
        return jsonify({
            "error": "invalid_request",
            "error_description": "user_id ou email requis.",
        }), 400

    user = None
    if user_id:
        try:
            user = find_user_by_id(int(user_id))
        except (ValueError, TypeError):
            return jsonify({"error": "invalid_user_id"}), 400
    elif email:
        user = find_user_by_email(email)

    if not user:
        return jsonify({
            "exists": False,
            "user": None,
        }), 200

    response = make_response(jsonify({
        "exists": True,
        "user": user.to_dict_full(),
        "is_admin": user.is_admin(),
        "is_locked": user.is_account_locked(),
        "can_login": user.can_login(),
    }), 200)
    return _no_cache(response)


# =============================================================================
# ROUTE 4 : POST /internal/sessions/revoke-all
# =============================================================================

@internal_bp.route("/sessions/revoke-all", methods=["POST"])
def sessions_revoke_all():
    """
    Révoque TOUTES les sessions + tokens d'un user.

    Utilisé par les produits Indpns en cas de :
      - Compromission de compte
      - Demande utilisateur (RGPD)
      - Suppression de compte

    Body JSON :
        {"user_id": 123, "revoke_tokens": true}

    Returns:
        JSON avec les compteurs.
    """
    error_response = _require_internal_token()
    if error_response:
        return error_response

    data = request.get_json() or {}
    user_id = data.get("user_id")
    revoke_tokens = data.get("revoke_tokens", True)

    if not user_id:
        return jsonify({"error": "user_id requis"}), 400

    try:
        user_id = int(user_id)
    except (ValueError, TypeError):
        return jsonify({"error": "user_id invalide"}), 400

    user = find_user_by_id(user_id)
    if not user:
        return jsonify({"error": "Utilisateur introuvable"}), 404

    results = {"user_id": user_id}

    # Révoque sessions
    try:
        results["sessions_revoked"] = revoke_all_sessions(user_id)
    except Exception as e:
        logger.exception(f"Erreur revoke sessions : {e}")
        results["sessions_revoked"] = -1

    # Révoque tokens OAuth
    if revoke_tokens:
        try:
            results["tokens_revoked"] = revoke_all_user_tokens(user_id)
        except Exception as e:
            logger.exception(f"Erreur revoke tokens : {e}")
            results["tokens_revoked"] = -1

    logger.info(f"Sessions révoquées via API interne : {results}")

    response = make_response(jsonify({
        "success": True,
        "results": results,
    }), 200)
    return _no_cache(response)


# =============================================================================
# ROUTE 5 : GET /internal/stats
# =============================================================================

@internal_bp.route("/stats", methods=["GET"])
def internal_stats():
    """
    Statistiques rapides pour monitoring.

    Returns:
        JSON avec les compteurs principaux.
    """
    error_response = _require_internal_token()
    if error_response:
        return error_response

    try:
        from models_core import User
        from models_oauth import OAuthClient, OAuthToken, OAuthAuthorization
        from models_session import Session
        from utils_time import utcnow

        now = utcnow()

        stats = {
            "users": {
                "total": db.session.query(User).count(),
                "active": db.session.query(User).filter(User.is_active.is_(True)).count(),
                "verified": db.session.query(User).filter(User.email_verified.is_(True)).count(),
            },
            "clients": {
                "total": db.session.query(OAuthClient).count(),
                "active": db.session.query(OAuthClient).filter(OAuthClient.is_active.is_(True)).count(),
            },
            "tokens": {
                "active": db.session.query(OAuthToken).filter(
                    OAuthToken.revoked.is_(False),
                    OAuthToken.access_expires_at > now,
                ).count(),
            },
            "sessions": {
                "active": db.session.query(Session).filter(
                    Session.revoked.is_(False),
                    Session.expires_at > now,
                ).count(),
            },
            "consents": {
                "active": db.session.query(OAuthAuthorization).filter(
                    OAuthAuthorization.revoked_at.is_(None),
                ).count(),
            },
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        response = make_response(jsonify(stats), 200)
        return _no_cache(response)

    except Exception as e:
        logger.exception(f"Erreur internal_stats : {e}")
        return jsonify({"error": "server_error", "error_description": str(e)}), 500


# =============================================================================
# ROUTE 6 : GET /internal/signing-keys/stats
# =============================================================================

@internal_bp.route("/signing-keys/stats", methods=["GET"])
def signing_keys_stats():
    """
    Statistiques sur les clés de signature JWT.

    Returns:
        JSON avec les stats des clés.
    """
    error_response = _require_internal_token()
    if error_response:
        return error_response

    try:
        stats = get_signing_keys_stats()
        response = make_response(jsonify(stats), 200)
        return _no_cache(response)

    except Exception as e:
        logger.exception(f"Erreur signing_keys_stats : {e}")
        return jsonify({"error": "server_error", "error_description": str(e)}), 500


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    "internal_bp",
]
