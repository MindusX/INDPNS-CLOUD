# =============================================================================
# INDPNS AUTH — POINT D'ENTRÉE DES ROUTES (BLUEPRINTS)
# =============================================================================
# Fichier : routes.py
# Rôle    : Enregistrement centralisé de TOUS les blueprints Flask
# Version : 1.0 (PRODUCTION)
# Auteur  : MindusX / Indpns
# =============================================================================
#
# POURQUOI CE FICHIER EST CRITIQUE ?
#
#   Flask utilise le concept de "Blueprints" pour organiser les routes en
#   modules. Chaque fichier `routes_*.py` définit un blueprint. Ce fichier
#   les IMPORTE tous et les ENREGISTRE sur l'application via `app.register_blueprint()`.
#
#   Sans ce fichier, AUCUNE route n'existe dans l'application.
#
# ORDRE D'ENREGISTREMENT :
#
#   L'ordre est important car Flask résout les routes dans l'ordre
#   d'enregistrement. Voici l'ordre appliqué :
#
#     1. discovery  → /.well-known/* (doit être en premier, chemins spécifiques)
#     2. oauth      → /oauth/*        (endpoints OAuth 2.0)
#     3. auth       → /auth/*         (providers externes)
#     4. internal   → /internal/*     (endpoints internes, X-Internal-Token)
#     5. admin      → /admin/*        (interface admin)
#     6. account    → /profile, /security, /sessions, /applications
#     6bis. two_factor → /signin/2fa, /security/2fa/* (2FA TOTP)
#     7. ui         → /, /signin, /signup, /consent, etc. (dernier car catch-all)
#
# UTILISATION :
#
#   # Dans app.py
#   from routes import init_routes
#   init_routes(app)
#
# =============================================================================

import logging

from flask import current_app, jsonify, render_template, request


logger = logging.getLogger(__name__)


# =============================================================================
# 1. IMPORT DES BLUEPRINTS
# =============================================================================
# Chaque blueprint est défini dans un fichier routes_*.py à la racine.
# =============================================================================

# Discovery OIDC (/.well-known/*)
from routes_discovery import discovery_bp

# OAuth 2.0 (/oauth/*)
from routes_oauth import oauth_bp

# Providers externes (/auth/*)
from routes_auth import auth_bp

# Endpoints internes (/internal/*)
from routes_internal import internal_bp

# Interface admin (/admin/*)
from routes_admin import admin_bp

# Compte utilisateur (/profile, /security, /sessions, /applications)
from routes_account import account_bp
from routes_media import media_bp

# Double authentification TOTP (/signin/2fa, /security/2fa/*)
from routes_2fa import two_factor_bp

# Pages UI (/, /signin, /signup, /consent, etc.)
from routes_ui import ui_bp

# INDPNS Cloud control plane (authenticated console + project API)
from cloud.routes import cloud_bp

# INDPNS AI Center (admin propriétaire + passerelle API)
from ai_center.routes import ai_center_bp, ai_gateway_bp


# =============================================================================
# 2. LISTE ORDONNÉE DES BLUEPRINTS
# =============================================================================
# L'ordre détermine la priorité de résolution des routes.
# =============================================================================

BLUEPRINTS_IN_ORDER = [
    # 1. Discovery (chemins spécifiques /.well-known/*)
    ("discovery", discovery_bp),

    # 2. OAuth 2.0 (endpoints protocole)
    ("oauth", oauth_bp),

    # 3. Providers externes
    ("auth", auth_bp),

    # 4. Endpoints internes (X-Internal-Token)
    ("internal", internal_bp),

    # 5. Interface admin
    ("admin", admin_bp),

    # 6. Compte utilisateur
    ("account", account_bp),

    # 6bis. Double authentification (2FA / TOTP)
    ("two_factor", two_factor_bp),

    # 6ter. Photos de profil / couverture
    ("media", media_bp),

    # 7. Pages UI (doit être en DERNIER car chemins racine)
    ("ui", ui_bp),

    # 8. INDPNS Cloud console (isolated /cloud namespace)
    ("cloud", cloud_bp),

    # 9. INDPNS AI Center (/ai-center = propriétaire ; /ai-gateway/v1 = plateformes)
    ("ai_center", ai_center_bp),
    ("ai_gateway", ai_gateway_bp),
]


# =============================================================================
# 3. FONCTION PRINCIPALE — init_routes()
# =============================================================================

def init_routes(app) -> None:
    """
    Enregistre TOUS les blueprints sur l'application Flask.

    Args:
        app: L'instance Flask créée par create_app().

    Raises:
        RuntimeError: Si l'enregistrement d'un blueprint échoue.
    """
    logger.info("=" * 70)
    logger.info("Enregistrement des blueprints...")
    logger.info("=" * 70)

    registered_count = 0
    failed_blueprints = []

    for name, blueprint in BLUEPRINTS_IN_ORDER:
        try:
            app.register_blueprint(blueprint)
            registered_count += 1

            # Compte les routes du blueprint
            routes_count = _count_blueprint_routes(app, blueprint)

            logger.debug(
                f"  ✓ Blueprint '{name}' enregistré "
                f"({routes_count} route(s), url_prefix='{blueprint.url_prefix or ''}')"
            )

        except Exception as e:
            logger.exception(f"  ✗ Erreur enregistrement blueprint '{name}' : {e}")
            failed_blueprints.append((name, str(e)))

    # -------------------------------------------------------------------------
    # Résumé
    # -------------------------------------------------------------------------

    total_routes = _count_all_routes(app)

    if failed_blueprints:
        logger.error(
            f"Enregistrement terminé avec ERREURS : "
            f"{registered_count}/{len(BLUEPRINTS_IN_ORDER)} blueprints OK, "
            f"{len(failed_blueprints)} échec(s)"
        )
        for name, error in failed_blueprints:
            logger.error(f"  - {name} : {error}")
        raise RuntimeError(
            f"Échec d'enregistrement de {len(failed_blueprints)} blueprint(s) : "
            f"{[name for name, _ in failed_blueprints]}"
        )

    logger.info(
        f"✓ {registered_count} blueprints enregistrés, "
        f"{total_routes} routes au total"
    )
    logger.info("=" * 70)


def _count_blueprint_routes(app, blueprint) -> int:
    """
    Compte le nombre de routes d'un blueprint.

    Args:
        app: L'application Flask.
        blueprint: Le blueprint.

    Returns:
        Nombre de routes.
    """
    count = 0
    for rule in app.url_map.iter_rules():
        if rule.endpoint.startswith(f"{blueprint.name}."):
            count += 1
    return count


def _count_all_routes(app) -> int:
    """
    Compte toutes les routes de l'application (hors statiques).

    Args:
        app: L'application Flask.

    Returns:
        Nombre de routes.
    """
    return sum(
        1 for rule in app.url_map.iter_rules()
        if not rule.endpoint.startswith("static")
    )


# =============================================================================
# 4. ERROR HANDLERS GLOBAUX
# =============================================================================
# Complètent ceux définis dans app.py (qui gère déjà 400, 401, 403, 404,
# 405, 429, 500, 503). Ceux-ci sont spécifiques au routage.
# =============================================================================

def register_routing_error_handlers(app) -> None:
    """
    Enregistre les error handlers spécifiques au routage.

    Ajoute :
      - 404 : si la route n'existe pas et que le client veut du JSON
      - 405 : méthode non autorisée sur une route existante
    """

    @app.errorhandler(404)
    def not_found(error):
        """Gère les 404 avec réponse JSON pour les endpoints API."""
        # Détecte si le client attend du JSON
        if _client_wants_json():
            return jsonify({
                "error": "not_found",
                "error_description": "La ressource demandée n'existe pas.",
                "status": 404,
            }), 404

        # Sinon, laisse le handler de app.py gérer
        from flask import render_template as rt
        return rt(
            "error.html",
            error_code=404,
            error_message="Page introuvable",
            error_description="La page demandée n'existe pas.",
        ), 404

    @app.errorhandler(405)
    def method_not_allowed(error):
        """Gère les 405 avec réponse JSON pour les endpoints API."""
        if _client_wants_json():
            return jsonify({
                "error": "method_not_allowed",
                "error_description": f"La méthode {request.method} n'est pas autorisée.",
                "status": 405,
            }), 405

        from flask import render_template as rt
        return rt(
            "error.html",
            error_code=405,
            error_message="Méthode non autorisée",
            error_description=f"La méthode {request.method} n'est pas autorisée sur cette URL.",
        ), 405


def _client_wants_json() -> bool:
    """
    Détermine si le client attend une réponse JSON.

    Returns:
        True si JSON attendu.
    """
    # Requête AJAX
    if request.is_json:
        return True

    # Endpoint API connu
    if request.path.startswith(("/oauth/", "/internal/", "/.well-known/")):
        return True

    # Header Accept
    accept = request.headers.get("Accept", "")
    if "application/json" in accept and "text/html" not in accept:
        return True

    # X-Requested-With
    if request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return True

    return False


# =============================================================================
# 5. ENDPOINT DE DIAGNOSTIC — /internal/routes
# =============================================================================
# Liste toutes les routes enregistrées (protégé par X-Internal-Token).
# Utile pour le debug et la documentation automatique.
# =============================================================================

def register_routes_diagnostic(app) -> None:
    """
    Enregistre un endpoint de diagnostic listant toutes les routes.

    ⚠️ Protégé par X-Internal-Token (même mécanisme que /internal/*).
    """

    @app.route("/internal/routes", methods=["GET"])
    def list_all_routes():
        """Liste toutes les routes enregistrées (diagnostic)."""
        # Vérification du token interne
        from utils_crypto import constant_time_compare

        expected = app.config.get("INTERNAL_API_TOKEN")
        provided = request.headers.get("X-Internal-Token", "")

        if not expected or not provided or not constant_time_compare(provided, expected):
            return jsonify({
                "error": "unauthorized",
                "error_description": "Token interne requis.",
            }), 401

        # Construit la liste des routes
        routes = []
        for rule in sorted(app.url_map.iter_rules(), key=lambda r: str(r)):
            # Exclut les routes statiques
            if rule.endpoint.startswith("static"):
                continue

            routes.append({
                "endpoint": rule.endpoint,
                "rule": str(rule),
                "methods": sorted(
                    m for m in rule.methods
                    if m not in ("HEAD", "OPTIONS")
                ),
                "blueprint": rule.endpoint.split(".")[0] if "." in rule.endpoint else None,
            })

        # Groupe par blueprint
        by_blueprint = {}
        for route in routes:
            bp = route["blueprint"] or "app"
            by_blueprint.setdefault(bp, []).append(route)

        return jsonify({
            "total_routes": len(routes),
            "total_blueprints": len(by_blueprint),
            "blueprints": {
                bp: {
                    "count": len(routes),
                    "routes": routes,
                }
                for bp, routes in sorted(by_blueprint.items())
            },
            "timestamp": __import__("datetime").datetime.now(
                __import__("datetime").timezone.utc
            ).isoformat(),
        }), 200


# =============================================================================
# 6. FONCTION COMPLÈTE (routing + error handlers + diagnostic)
# =============================================================================

def init_routes_full(app) -> None:
    """
    Initialise TOUT le routage :
      - Enregistre les blueprints
      - Enregistre les error handlers de routage
      - Enregistre l'endpoint de diagnostic

    Args:
        app: L'instance Flask.
    """
    # 1. Blueprints
    init_routes(app)

    # 2. Error handlers
    register_routing_error_handlers(app)
    logger.debug("Error handlers de routage enregistrés.")

    # 3. Diagnostic
    register_routes_diagnostic(app)
    logger.debug("Endpoint /internal/routes enregistré.")


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    "init_routes",
    "init_routes_full",
    "register_routing_error_handlers",
    "register_routes_diagnostic",
]
