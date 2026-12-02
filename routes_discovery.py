# =============================================================================
# INDPNS AUTH — ROUTES DISCOVERY (OpenID Connect Discovery + JWKS)
# =============================================================================
# Fichier : routes_discovery.py
# Rôle    : Endpoints de découverte OIDC + JWKS
# Version : 1.0 (PRODUCTION)
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier expose les 2 endpoints de DÉCOUVERTE OIDC :
#
#   1. GET /.well-known/openid-configuration
#      → Configuration complète du serveur OIDC
#      → Utilisé par les clients pour découvrir les endpoints
#      → Conforme RFC 8414 + OpenID Connect Discovery 1.0
#
#   2. GET /.well-known/jwks.json
#      → Clés publiques JWT (RS256)
#      → Utilisé par les clients pour vérifier les signatures
#      → Conforme RFC 7517 (JSON Web Key Set)
#
# CARACTÉRISTIQUES PRODUCTION :
#   - Cache-Control : public, max-age=3600 (1h)
#   - ETag : supporté (via Flask)
#   - CORS : accessible depuis tous les domaines
#   - Rate limiting : 100 req/min par IP (défaut global)
#   - Aucune authentification requise (endpoints publics)
#
# =============================================================================

import logging
from datetime import datetime, timezone

from flask import Blueprint, jsonify, make_response, current_app

from handlers_signing_key import get_jwks, get_or_create_signing_key
from utils_constants import SUPPORTED_SCOPES, Endpoint


logger = logging.getLogger(__name__)


# =============================================================================
# BLUEPRINT
# =============================================================================

discovery_bp = Blueprint(
    "discovery",
    __name__,
    url_prefix="/.well-known",
)


# =============================================================================
# HELPERS
# =============================================================================

def _get_issuer() -> str:
    """
    Récupère l'issuer OIDC (sans trailing slash).

    Returns:
        Issuer (ex: "https://cloud.indpns.com").
    """
    issuer = current_app.config.get("ISSUER", "https://cloud.indpns.com")
    return issuer.rstrip("/")


def _get_base_url() -> str:
    """
    Récupère l'URL de base (sans trailing slash).

    Returns:
        URL de base.
    """
    base = current_app.config.get("BASE_URL", "https://cloud.indpns.com")
    return base.rstrip("/")


def _get_supported_scopes() -> list:
    """
    Récupère la liste des scopes supportés.

    Returns:
        Liste de scopes (ex: ["openid", "profile", "email"]).
    """
    return list(SUPPORTED_SCOPES.keys())


def _add_cache_headers(response, max_age: int = 3600):
    """
    Ajoute les headers de cache à une réponse.

    Args:
        response: Réponse Flask.
        max_age: Durée du cache en secondes (défaut 1h).

    Returns:
        Réponse modifiée.
    """
    response.headers["Cache-Control"] = f"public, max-age={max_age}"
    response.headers["Pragma"] = "cache"
    response.headers["Vary"] = "Accept-Encoding"
    return response


def _add_cors_headers(response):
    """
    Ajoute les headers CORS (accessibles depuis tous les domaines).

    Args:
        response: Réponse Flask.

    Returns:
        Réponse modifiée.
    """
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    response.headers["Access-Control-Max-Age"] = "3600"
    return response


# =============================================================================
# ROUTE 1 : /.well-known/openid-configuration
# =============================================================================

@discovery_bp.route("/openid-configuration", methods=["GET", "OPTIONS"])
def openid_configuration():
    """
    Endpoint de découverte OIDC.

    Retourne la configuration complète du serveur OIDC :
      - issuer
      - authorization_endpoint
      - token_endpoint
      - userinfo_endpoint
      - jwks_uri
      - scopes_supported
      - response_types_supported
      - grant_types_supported
      - subject_types_supported
      - id_token_signing_alg_values_supported
      - token_endpoint_auth_methods_supported
      - claims_supported
      - code_challenge_methods_supported
      - revocation_endpoint
      - introspection_endpoint

    Conforme :
      - RFC 8414 (OAuth 2.0 Authorization Server Metadata)
      - OpenID Connect Discovery 1.0
      - OpenID Connect Core 1.0

    Returns:
        JSON avec la config complète.
    """
    # Gère le preflight OPTIONS (CORS)
    if current_app and hasattr(current_app, "request_class"):
        from flask import request
        if request.method == "OPTIONS":
            response = make_response("", 204)
            return _add_cors_headers(response)

    issuer = _get_issuer()
    base_url = _get_base_url()

    # -------------------------------------------------------------------------
    # Construction de la configuration OIDC
    # -------------------------------------------------------------------------

    config = {
        # === Identité ===
        "issuer": issuer,

        # === Endpoints OAuth / OIDC ===
        "authorization_endpoint": f"{base_url}/oauth/authorize",
        "token_endpoint": f"{base_url}/oauth/token",
        "userinfo_endpoint": f"{base_url}/oauth/userinfo",
        "jwks_uri": f"{base_url}/.well-known/jwks.json",
        "revocation_endpoint": f"{base_url}/oauth/revoke",
        "introspection_endpoint": f"{base_url}/oauth/introspect",

        # === Types supportés ===
        "scopes_supported": _get_supported_scopes(),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": [
            "authorization_code",
            "refresh_token",
        ],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],

        # === Authentification client ===
        "token_endpoint_auth_methods_supported": [
            "client_secret_basic",
            "client_secret_post",
        ],
        "revocation_endpoint_auth_methods_supported": [
            "client_secret_basic",
            "client_secret_post",
        ],
        "introspection_endpoint_auth_methods_supported": [
            "client_secret_basic",
            "client_secret_post",
        ],

        # === PKCE ===
        "code_challenge_methods_supported": ["S256"],

        # === Claims ===
        "claims_supported": [
            "sub",
            "iss",
            "aud",
            "exp",
            "iat",
            "auth_time",
            "nonce",
            # Scope "email"
            "email",
            "email_verified",
            # Scope "profile"
            "name",
            "preferred_username",
            "picture",
            "locale",
            "zoneinfo",
            # Scope "profile.full"
            "phone_number",
            "phone_number_verified",
        ],
        "claims_parameter_supported": False,
        "request_parameter_supported": False,
        "request_uri_parameter_supported": False,
        "require_request_uri_registration": False,

        # === Claims locaux ===
        "service_documentation": f"{base_url}/docs",
        "ui_locales_supported": ["fr", "en"],
        "op_policy_uri": f"{base_url}/privacy",
        "op_tos_uri": f"{base_url}/terms",
    }

    # -------------------------------------------------------------------------
    # Réponse
    # -------------------------------------------------------------------------

    response = make_response(jsonify(config), 200)
    response.headers["Content-Type"] = "application/json; charset=utf-8"
    _add_cors_headers(response)
    _add_cache_headers(response, max_age=3600)

    logger.debug(f"openid-configuration servi (issuer={issuer})")

    return response


# =============================================================================
# ROUTE 2 : /.well-known/jwks.json
# =============================================================================

@discovery_bp.route("/jwks.json", methods=["GET", "OPTIONS"])
def jwks():
    """
    Endpoint JWKS (JSON Web Key Set).

    Retourne TOUTES les clés publiques JWT (RS256) pour permettre aux
    clients de vérifier les signatures des tokens.

    Les clés sont servies :
      - Actives (utilisées pour signer actuellement)
      - Rotées (mais non révoquées) — pour valider les anciens JWT

    Conforme :
      - RFC 7517 (JSON Web Key)
      - RFC 7515 (JSON Web Signature)
      - OpenID Connect Discovery 1.0 §3

    Returns:
        JSON avec les clés publiques.
    """
    # Gère le preflight OPTIONS (CORS)
    from flask import request
    if request.method == "OPTIONS":
        response = make_response("", 204)
        return _add_cors_headers(response)

    # -------------------------------------------------------------------------
    # Vérification qu'au moins une clé active existe
    # -------------------------------------------------------------------------

    try:
        signing_key = get_or_create_signing_key()
        if not signing_key:
            logger.error("Aucune SigningKey active — JWKS ne peut pas être servi")
            return jsonify({
                "error": "server_error",
                "error_description": "Aucune clé de signature configurée.",
            }), 500
    except Exception as e:
        logger.exception(f"Erreur récupération SigningKey : {e}")
        return jsonify({
            "error": "server_error",
            "error_description": "Erreur de configuration des clés.",
        }), 500

    # -------------------------------------------------------------------------
    # Récupération du JWKS
    # -------------------------------------------------------------------------

    try:
        jwks_data = get_jwks()
    except Exception as e:
        logger.exception(f"Erreur get_jwks : {e}")
        return jsonify({
            "error": "server_error",
            "error_description": "Erreur lors de la récupération des clés.",
        }), 500

    # -------------------------------------------------------------------------
    # Réponse
    # -------------------------------------------------------------------------

    response = make_response(jsonify(jwks_data), 200)
    response.headers["Content-Type"] = "application/json; charset=utf-8"
    _add_cors_headers(response)
    _add_cache_headers(response, max_age=3600)

    logger.debug(f"JWKS servi ({len(jwks_data.get('keys', []))} clé(s))")

    return response


# =============================================================================
# ROUTE ANNEXE : /.well-known/health (optionnel, diagnostic)
# =============================================================================

@discovery_bp.route("/health", methods=["GET"])
def discovery_health():
    """
    Endpoint de santé du module discovery.

    Utile pour les health checks Render.

    Returns:
        JSON avec le statut.
    """
    try:
        signing_key = get_or_create_signing_key()
        jwks_data = get_jwks()

        return jsonify({
            "status": "ok",
            "module": "discovery",
            "signing_key_active": signing_key.kid if signing_key else None,
            "signing_key_algorithm": signing_key.algorithm if signing_key else None,
            "jwks_keys_count": len(jwks_data.get("keys", [])),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }), 200
    except Exception as e:
        logger.exception(f"Erreur discovery_health : {e}")
        return jsonify({
            "status": "error",
            "module": "discovery",
            "error": str(e),
        }), 500


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    "discovery_bp",
]
