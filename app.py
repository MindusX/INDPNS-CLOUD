# =============================================================================
# INDPNS AUTH — FACTORY DE L'APPLICATION FLASK (MÉTHODE MINDUS FORGE)
# =============================================================================
# Fichier : app.py
# Rôle    : Factory create_app() — cœur de l'application
# Version : 3.1.0 (MÉTHODE MINDUS FORGE + DEBUG ADMIN_EMAILS)
# Auteur  : MindusX / Indpns
# =============================================================================
#
# MÉTHODE MINDUS FORGE :
#   - PAS de ProxyFix (Render gère automatiquement)
#   - PAS de Talisman (désactivé dans extensions.py)
#   - PAS de CSRFProtect (désactivé dans extensions.py)
#   - Cookies Flask natifs
#
# CORRECTIONS v3.1.0 :
#   - ⭐ Log explicite de ADMIN_EMAILS au démarrage (via Config.log_admin_emails)
#   - ⭐ Fallback manuel si la méthode n'existe pas dans Config
#   - ⭐ Injection de `is_admin` dans les context processors Jinja2
#     → permet d'utiliser `{{ is_admin }}` dans N'IMPORTE QUEL template
#     → plus besoin de le passer depuis chaque route
#   - ⭐ Log de debug pour vérifier que les configs sont bien chargées
#
# =============================================================================

import logging
import logging.handlers
import os
import sys
from datetime import datetime, timezone

from flask import Flask, jsonify, render_template, request, g
from werkzeug.exceptions import HTTPException

from config import get_config
from extensions import init_extensions, db


logger = logging.getLogger(__name__)


# =============================================================================
# CONFIGURATION DU LOGGING
# =============================================================================

def configure_logging(app: Flask) -> None:
    """Configure le logging de l'application."""

    log_level_name = app.config.get("LOG_LEVEL", "INFO")
    log_level = getattr(logging, log_level_name.upper(), logging.INFO)
    environment = app.config.get("ENVIRONMENT", "production")

    log_format = "[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s"
    date_format = "%Y-%m-%d %H:%M:%S"
    formatter = logging.Formatter(fmt=log_format, datefmt=date_format)

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(log_level)
    console_handler.setFormatter(formatter)

    file_handler = None
    if environment == "development":
        log_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")
        os.makedirs(log_dir, exist_ok=True)
        log_file = os.path.join(log_dir, "indpns_auth.log")
        file_handler = logging.handlers.RotatingFileHandler(
            log_file,
            maxBytes=10 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        )
        file_handler.setLevel(log_level)
        file_handler.setFormatter(formatter)

    root_logger = logging.getLogger()
    root_logger.setLevel(log_level)
    for handler in root_logger.handlers[:]:
        root_logger.removeHandler(handler)
    root_logger.addHandler(console_handler)
    if file_handler:
        root_logger.addHandler(file_handler)

    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)
    logging.getLogger("sqlalchemy.pool").setLevel(logging.WARNING)
    logging.getLogger("werkzeug").setLevel(
        logging.INFO if environment == "development" else logging.WARNING
    )
    logging.getLogger("flask_limiter").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)

    logger.info("=" * 70)
    logger.info(f"Indpns Auth — Démarrage ({environment})")
    logger.info(f"Niveau de log : {log_level_name}")
    logger.info(f"Handlers : console{' + fichier rotatif' if file_handler else ''}")
    logger.info("=" * 70)


# =============================================================================
# ⭐ LOG DE ADMIN_EMAILS — Vérification au démarrage
# =============================================================================
# Cette fonction log la valeur de ADMIN_EMAILS au démarrage.
# Très utile pour vérifier que la config est bien chargée.
# =============================================================================

def log_admin_emails_at_startup(app: Flask) -> None:
    """
    Log la liste des administrateurs au démarrage.

    Vérifie aussi que `user.is_admin()` peut être calculé.

    Args:
        app: L'instance Flask.
    """
    try:
        admin_emails = app.config.get("ADMIN_EMAILS", [])

        logger.info("-" * 70)
        logger.info("👑 VÉRIFICATION DES ADMINISTRATEURS")
        logger.info("-" * 70)

        if not admin_emails:
            logger.warning(
                "⚠️  ADMIN_EMAILS est VIDE ou NON DÉFINI.\n"
                "    → Aucun utilisateur ne sera détecté comme admin.\n"
                "    → Définissez la variable d'env ADMIN_EMAILS sur Render."
            )
        elif isinstance(admin_emails, str):
            logger.warning(
                f"⚠️  ADMIN_EMAILS est une STRING : {admin_emails!r}\n"
                f"    → Devrait être une LISTE.\n"
                f"    → Vérifie que config.py utilise bien `_parse_admin_emails()`."
            )
        else:
            logger.info(
                f"✅ ADMIN_EMAILS chargés ({len(admin_emails)} entrée(s)) :"
            )
            for i, email in enumerate(admin_emails, 1):
                logger.info(f"    [{i}] {email}")

        logger.info("-" * 70)

    except Exception as e:
        logger.exception(f"❌ Erreur log_admin_emails_at_startup : {e}")


# =============================================================================
# ENREGISTREMENT DES ERROR HANDLERS
# =============================================================================

def register_error_handlers(app: Flask) -> None:
    """Enregistre les error handlers personnalisés."""

    def wants_json_response() -> bool:
        if request.is_json:
            return True
        if request.path.startswith(("/oauth/", "/internal/", "/.well-known/")):
            return True
        accept = request.headers.get("Accept", "")
        if "application/json" in accept and "text/html" not in accept:
            return True
        return False

    def render_error(code: int, message: str, description: str = ""):
        if wants_json_response():
            return jsonify({
                "error": message,
                "error_description": description,
                "status": code,
            }), code
        return render_template(
            "error.html",
            error_code=code,
            error_message=message,
            error_description=description,
        ), code

    @app.errorhandler(400)
    def bad_request(error):
        logger.warning(f"400 Bad Request : {request.path} — {error}")
        return render_error(400, "Requête invalide",
            "Les paramètres de la requête sont incorrects ou manquants.")

    @app.errorhandler(401)
    def unauthorized(error):
        logger.warning(f"401 Unauthorized : {request.path}")
        return render_error(401, "Non authentifié",
            "Vous devez être connecté pour accéder à cette ressource.")

    @app.errorhandler(403)
    def forbidden(error):
        logger.warning(f"403 Forbidden : {request.path}")
        return render_error(403, "Accès interdit",
            "Vous n'avez pas la permission d'accéder à cette ressource.")

    @app.errorhandler(404)
    def not_found(error):
        logger.info(f"404 Not Found : {request.path}")
        # ⭐ v3.2.0 : un navigateur ne voit plus de page 404 — redirection
        # vers l'accueil (ou la console Cloud pour les chemins /cloud/*).
        if _should_redirect_404():
            from flask import redirect
            target = "/cloud/" if request.path.startswith("/cloud") else "/"
            return redirect(target, code=302)
        return render_error(404, "Page introuvable",
            "La page ou la ressource demandée n'existe pas.")

    @app.errorhandler(405)
    def method_not_allowed(error):
        logger.warning(f"405 Method Not Allowed : {request.method} {request.path}")
        return render_error(405, "Méthode non autorisée",
            f"La méthode {request.method} n'est pas autorisée sur cette URL.")

    @app.errorhandler(429)
    def too_many_requests(error):
        logger.warning(f"429 Too Many Requests : {request.path}")
        retry_after = getattr(error, "retry_after", 60)
        response = render_error(429, "Trop de requêtes",
            "Vous avez effectué trop de requêtes. Réessayez plus tard.")
        if isinstance(response, tuple):
            resp, code = response
            resp.headers["Retry-After"] = str(retry_after)
            return resp, code
        return response

    @app.errorhandler(500)
    def internal_server_error(error):
        logger.exception(f"500 Internal Server Error : {request.path}")
        return render_error(500, "Erreur interne",
            "Une erreur inattendue est survenue. Nos équipes ont été notifiées.")

    @app.errorhandler(503)
    def service_unavailable(error):
        logger.error(f"503 Service Unavailable : {request.path}")
        return render_error(503, "Service indisponible",
            "Le service est temporairement indisponible.")

    @app.errorhandler(HTTPException)
    def handle_http_exception(error):
        logger.warning(f"{error.code} {error.name} : {request.path}")
        return render_error(
            error.code or 500,
            error.name or "Erreur",
            error.description or "",
        )

    @app.errorhandler(Exception)
    def handle_generic_exception(error):
        if isinstance(error, HTTPException):
            return handle_http_exception(error)
        logger.exception(f"Exception non gérée : {request.path} — {error}")
        if app.config.get("DEBUG"):
            raise error
        return render_error(500, "Erreur interne",
            "Une erreur inattendue est survenue.")

    logger.debug("Error handlers enregistrés.")


# =============================================================================
# SECURITY HEADERS COMPLÉMENTAIRES
# =============================================================================

def register_security_headers(app: Flask) -> None:
    """Ajoute des security headers complémentaires."""

    @app.after_request
    def add_security_headers(response):
        if request.path.startswith(("/oauth/", "/internal/", "/admin/")):
            response.headers["Cache-Control"] = (
                "no-store, no-cache, must-revalidate, max-age=0"
            )
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"

        if not response.headers.get("X-Request-ID"):
            request_id = getattr(g, "request_id", None)
            if request_id:
                response.headers["X-Request-ID"] = request_id

        response.headers["Server"] = "Indpns Auth"
        return response

    logger.debug("Security headers complémentaires enregistrés.")


# =============================================================================
# REQUEST HOOKS
# =============================================================================

def register_request_hooks(app: Flask) -> None:
    """Enregistre les hooks before_request et after_request."""

    import time
    import uuid

    @app.before_request
    def before_request_hook():
        g.request_id = str(uuid.uuid4())
        g.request_start_time = time.time()

    @app.after_request
    def after_request_hook(response):
        if request.path != "/internal/health":
            duration_ms = 0
            if hasattr(g, "request_start_time"):
                duration_ms = int((time.time() - g.request_start_time) * 1000)

            real_ip = request.remote_addr or "unknown"

            log_message = (
                f"{request.method} {request.path} → {response.status_code} "
                f"({duration_ms}ms) — IP {real_ip}"
            )

            if response.status_code >= 500:
                logger.error(log_message)
            elif response.status_code >= 400:
                logger.warning(log_message)
            else:
                logger.info(log_message)
        return response

    @app.teardown_request
    def teardown_request_hook(exception=None):
        if exception is not None:
            try:
                db.session.rollback()
            except Exception as e:
                logger.error(f"Erreur lors du rollback DB : {e}")

    logger.debug("Request hooks enregistrés.")


# =============================================================================
# CONTEXT PROCESSORS JINJA2
# =============================================================================
# ⭐ v3.1.0 : injecte `is_admin` dans TOUS les templates automatiquement
# =============================================================================

def register_context_processors(app: Flask) -> None:
    """Enregistre les context processors Jinja2."""

    @app.context_processor
    def inject_globals():
        """
        Injecte des variables globales dans tous les templates.

        ⭐ v3.1.0 : calcule `is_admin` automatiquement depuis la session.
        Comme ça, `{{ is_admin }}` est disponible PARTOUT sans devoir
        le passer depuis chaque route.
        """
        # Calcule current_user / is_admin / is_super_admin depuis la session courante
        # (utilisés par le layout commun templates/app_base.html)
        is_admin_global = False
        is_super_admin_global = False
        current_user = None
        is_ai_owner_global = False
        try:
            from handlers_auth import get_current_user_from_session
            current_user = get_current_user_from_session()
            if current_user:
                try:
                    from ai_center.security import is_ai_owner
                    is_ai_owner_global = is_ai_owner(current_user)
                except Exception as e:
                    logger.debug(f"Erreur is_ai_owner : {e}")
                try:
                    is_admin_global = bool(current_user.is_admin())
                    is_super_admin_global = (
                        is_admin_global and current_user.get_admin_role() == "super_admin"
                    )
                except Exception as e:
                    logger.debug(f"Erreur is_admin dans context processor : {e}")
                    is_admin_global = False
                    is_super_admin_global = False
        except Exception as e:
            logger.debug(f"Erreur get_current_user_from_session : {e}")

        return {
            "config": app.config,
            "app_name": app.config.get("APP_NAME", "Indpns Auth"),
            "current_year": datetime.now(timezone.utc).year,
            "environment": app.config.get("ENVIRONMENT", "production"),
            "is_production": app.config.get("ENVIRONMENT") == "production",
            "base_url": app.config.get("BASE_URL", ""),
            # ⭐ v3.1.0 : injecte is_admin globalement
            "is_admin": is_admin_global,
            "is_super_admin": is_super_admin_global,
            "current_user": current_user,
            # AI Center : True uniquement pour le compte propriétaire
            "is_ai_owner": is_ai_owner_global,
        }

    logger.debug("Context processors Jinja2 enregistrés.")


# =============================================================================
# JINJA2 FILTERS CUSTOM
# =============================================================================

def register_jinja_filters(app: Flask) -> None:
    """Enregistre les filtres Jinja2 personnalisés."""

    @app.template_filter("datetime_format")
    def datetime_format(value, format="%d/%m/%Y à %H:%M"):
        if value is None:
            return "—"
        if isinstance(value, str):
            try:
                value = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except (ValueError, AttributeError):
                return value
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.strftime(format)

    @app.template_filter("time_ago")
    def time_ago(value):
        if value is None:
            return "—"
        if isinstance(value, str):
            try:
                value = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except (ValueError, AttributeError):
                return value
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        delta = now - value
        seconds = int(delta.total_seconds())
        if seconds < 60:
            return "à l'instant"
        elif seconds < 3600:
            minutes = seconds // 60
            return f"il y a {minutes} minute{'s' if minutes > 1 else ''}"
        elif seconds < 86400:
            hours = seconds // 3600
            return f"il y a {hours} heure{'s' if hours > 1 else ''}"
        elif seconds < 2592000:
            days = seconds // 86400
            return f"il y a {days} jour{'s' if days > 1 else ''}"
        elif seconds < 31536000:
            months = seconds // 2592000
            return f"il y a {months} mois"
        else:
            years = seconds // 31536000
            return f"il y a {years} an{'s' if years > 1 else ''}"

    @app.template_filter("truncate_token")
    def truncate_token(value, visible=8):
        if not value:
            return "—"
        if len(value) <= visible * 2:
            return value
        return f"{value[:visible]}...{value[-visible:]}"

    @app.template_filter("mask_email")
    def mask_email(value):
        if not value or "@" not in value:
            return value
        local, domain = value.split("@", 1)
        if len(local) <= 2:
            masked_local = local[0] + "*"
        else:
            masked_local = local[0] + "*" * (len(local) - 2) + local[-1]
        return f"{masked_local}@{domain}"

    logger.debug("Jinja2 filters enregistrés.")


# =============================================================================
# INITIALISATION DES MODÈLES SQLALCHEMY
# =============================================================================

def init_models_if_needed(app: Flask) -> None:
    """Force l'import de tous les modèles SQLAlchemy."""
    try:
        with app.app_context():
            try:
                from models_init import init_models
                init_models()
                logger.info("✓ Modèles SQLAlchemy initialisés via models_init.py")
                return
            except ImportError:
                logger.warning("models_init.py non trouvé, fallback direct.")

            import models_core  # noqa: F401
            import models_oauth  # noqa: F401
            import models_session  # noqa: F401
            import models_audit  # noqa: F401
            import models_admin  # noqa: F401

            from sqlalchemy.orm import configure_mappers
            configure_mappers()

            logger.info("✓ Modèles SQLAlchemy initialisés (fallback direct)")

    except Exception as e:
        logger.exception(f"✗ Erreur initialisation modèles : {e}")


# =============================================================================
# AUTO-INITIALISATION DE LA BASE DE DONNÉES (ROBUSTE)
# =============================================================================

def auto_init_database(app: Flask) -> None:
    """Crée automatiquement les tables manquantes et la SigningKey."""
    with app.app_context():
        try:
            logger.info("🔄 Initialisation de la base de données...")

            from sqlalchemy import text

            try:
                with db.engine.connect() as conn:
                    conn.execute(text("SELECT 1"))
                logger.info("✅ Connexion à PostgreSQL réussie !")
            except Exception as ping_err:
                logger.error(f"❌ Impossible de se connecter à PostgreSQL : {ping_err}")
                return

            try:
                import models  # noqa: F401
                logger.debug("✓ Modèles importés via models.py")
            except ImportError:
                logger.warning("models.py non trouvé, fallback direct.")
                import models_core  # noqa: F401
                import models_oauth  # noqa: F401
                import models_session  # noqa: F401
                import models_audit  # noqa: F401
                import models_admin  # noqa: F401

            try:
                from db_init import ensure_all_tables, create_tables_with_raw_sql

                logger.info("🔍 Vérification des tables...")
                result = ensure_all_tables(app)

                if result["success"]:
                    logger.info(
                        f"✅ Toutes les tables sont présentes "
                        f"({result['existing_before']} avant, "
                        f"{result['created']} créées)"
                    )
                else:
                    logger.warning(
                        f"⚠️ Tables manquantes après création : "
                        f"{result['missing_after']}"
                    )
                    logger.info("🔨 Tentative de fallback SQL brut...")
                    fallback_result = create_tables_with_raw_sql(app)

                    if fallback_result["success"]:
                        logger.info(
                            f"✅ Fallback SQL réussi : "
                            f"{fallback_result['created']} table(s) créée(s)"
                        )
                    else:
                        logger.error(
                            f"❌ Fallback SQL échoué : {fallback_result['errors']}"
                        )

            except ImportError as ie:
                logger.error(f"❌ db_init.py introuvable : {ie}")
                logger.info("   Fallback : db.create_all() classique...")
                try:
                    db.create_all()
                    logger.info("✅ db.create_all() terminé (fallback)")
                except Exception as e:
                    logger.error(f"❌ db.create_all() échoué : {e}")

            except Exception as e:
                logger.exception(f"❌ Erreur vérification tables : {e}")
                try:
                    db.create_all()
                    logger.info("✅ db.create_all() terminé (fallback exception)")
                except Exception as e2:
                    logger.error(f"❌ db.create_all() échoué aussi : {e2}")

            try:
                from sqlalchemy import inspect
                inspector = inspect(db.engine)
                final_tables = sorted(inspector.get_table_names())
                logger.info(f"📊 Tables présentes : {len(final_tables)}")
            except Exception as e:
                logger.warning(f"⚠️ Impossible de lister les tables : {e}")

            logger.info("🔑 Vérification de la SigningKey...")
            try:
                from models_admin import SigningKey
                from sqlalchemy import inspect
                inspector = inspect(db.engine)
                if "signing_keys" not in inspector.get_table_names():
                    logger.warning("⚠️ Table 'signing_keys' absente.")
                else:
                    active_key = SigningKey.get_active()
                    if active_key:
                        logger.info(f"✅ SigningKey active présente : kid={active_key.kid}")
                    else:
                        logger.info("   Aucune SigningKey active. Création...")
                        new_key = SigningKey.rotate(
                            algorithm=app.config.get("SIGNING_KEY_ALGORITHM", "RS256"),
                            key_size=app.config.get("SIGNING_KEY_SIZE", 2048),
                        )
                        logger.info(f"✅ SigningKey créée : kid={new_key.kid}")
            except Exception as sk_err:
                logger.error(f"⚠️ Erreur SigningKey : {sk_err}")

            logger.info("✅ Auto-initialisation de la DB terminée.")

        except Exception as e:
            logger.exception(f"❌ Erreur globale auto-init DB : {e}")


# =============================================================================
# ROUTES DE SECOURS (v3.2.0) — jamais de 404 sur l'accueil
# =============================================================================

_EMERGENCY_HTML = """<!doctype html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>INDPNS Cloud</title>
<style>body{margin:0;font-family:'Google Sans',Roboto,Arial,sans-serif;background:#f8f9fa;color:#202124;
display:grid;place-items:center;min-height:100vh}main{background:#fff;border:1px solid #dadce0;border-radius:8px;
padding:40px;max-width:480px;text-align:center}h1{font-weight:400;font-size:24px;margin:0 0 8px}
p{color:#5f6368;line-height:1.5}a{display:inline-block;margin-top:16px;background:#1a73e8;color:#fff;
padding:10px 20px;border-radius:4px;text-decoration:none;font-weight:500}</style></head><body><main>
<h1>INDPNS Cloud</h1><p>Le service démarre en mode dégradé. Réessayez dans un instant.</p>
<a href="/">Actualiser</a></main></body></html>"""


def _register_emergency_routes(app: Flask, error: Exception) -> None:
    """Enregistre un accueil + /healthz minimal si les blueprints ont échoué."""
    from flask import Response

    if "emergency_index" in app.view_functions:
        return

    def emergency_index():
        return Response(_EMERGENCY_HTML, status=200, mimetype="text/html")

    def emergency_health():
        return jsonify({"status": "degraded", "error": str(error)[:200]}), 200

    app.add_url_rule("/", "emergency_index", emergency_index)
    app.add_url_rule("/healthz", "emergency_healthz", emergency_health)


def _should_redirect_404() -> bool:
    """True si ce 404 doit être transformé en redirection (navigateur, GET)."""
    if request.method not in ("GET", "HEAD"):
        return False
    path = request.path or "/"
    if path == "/" or path.startswith(("/static/", "/api/", "/oauth/", "/internal/",
                                       "/.well-known/", "/auth/", "/cloud/api/")):
        return False
    accept = request.headers.get("Accept", "")
    if "application/json" in accept and "text/html" not in accept:
        return False
    return app_config_flag("NOT_FOUND_REDIRECT")


def app_config_flag(name: str, default: bool = True) -> bool:
    from flask import current_app
    return bool(current_app.config.get(name, default))


# =============================================================================
# FACTORY — create_app()
# =============================================================================

def create_app(config_name: str = None) -> Flask:
    """Factory de l'application Flask (MÉTHODE MINDUS FORGE)."""

    # -------------------------------------------------------------------------
    # 1. Création de l'instance Flask
    # -------------------------------------------------------------------------

    base_dir = os.path.dirname(os.path.abspath(__file__))
    templates_dir = os.path.join(base_dir, "templates")
    static_dir = os.path.join(base_dir, "static")

    app = Flask(
        import_name=__name__,
        template_folder=templates_dir,
        static_folder=static_dir,
        static_url_path="/static",
    )

    # ⚠️ MÉTHODE MINDUS FORGE : PAS de ProxyFix
    # Render gère automatiquement les headers proxy.
    # ProxyFix causait des problèmes avec les cookies.

    logger.info(f"Instance Flask créée (templates={templates_dir}).")
    logger.info("ℹ️ Mode Mindus Forge : pas de ProxyFix, pas de Talisman, pas de CSRF")

    # -------------------------------------------------------------------------
    # 2. Chargement de la configuration
    # -------------------------------------------------------------------------

    config_class = get_config(config_name)
    app.config.from_object(config_class)

    if app.config.get("ENVIRONMENT") == "production":
        try:
            config_class.validate()
        except ValueError as e:
            logger.critical(f"Configuration invalide : {e}")
            raise

    logger.info(
        f"Configuration chargée : {config_class.__name__} "
        f"(environment={app.config.get('ENVIRONMENT')})."
    )

    # -------------------------------------------------------------------------
    # 2.5. ⭐ LOG ADMIN_EMAILS AU DÉMARRAGE (v3.1.0)
    # -------------------------------------------------------------------------

    # Méthode 1 : utiliser la méthode de la classe Config
    try:
        if hasattr(config_class, "log_admin_emails"):
            config_class.log_admin_emails()
        else:
            # Méthode 2 : fallback manuel
            log_admin_emails_at_startup(app)
    except Exception as e:
        logger.warning(f"Erreur lors du log des admins : {e}")
        log_admin_emails_at_startup(app)

    # -------------------------------------------------------------------------
    # 3. Configuration du logging
    # -------------------------------------------------------------------------

    configure_logging(app)

    # -------------------------------------------------------------------------
    # 4. Initialisation des extensions
    # -------------------------------------------------------------------------

    init_extensions(app)

    # -------------------------------------------------------------------------
    # 4.5. Initialisation des modèles SQLAlchemy
    # -------------------------------------------------------------------------

    init_models_if_needed(app)

    # -------------------------------------------------------------------------
    # 4.6. Auto-initialisation de la base de données
    # -------------------------------------------------------------------------

    auto_init_database(app)

    # -------------------------------------------------------------------------
    # 5. Enregistrement des blueprints
    # -------------------------------------------------------------------------

    # ⭐ v3.2.0 : plus de démarrage "silencieux" sans routes (cause des 404
    # sur TOUTES les pages). Si l'enregistrement échoue, l'erreur est loguée
    # en CRITICAL avec la trace complète et un blueprint de secours sert
    # l'accueil, /healthz et /cloud/ pour que l'utilisateur ne voie jamais de 404.
    try:
        from routes import init_routes
        init_routes(app)
        logger.info("Blueprints enregistrés.")
    except Exception as e:  # ImportError, RuntimeError, etc.
        logger.critical(f"❌ ÉCHEC enregistrement des routes : {e}", exc_info=True)
        _register_emergency_routes(app, e)

    # -------------------------------------------------------------------------
    # 6. Error handlers
    # -------------------------------------------------------------------------

    register_error_handlers(app)

    # -------------------------------------------------------------------------
    # 7. Security headers
    # -------------------------------------------------------------------------

    register_security_headers(app)

    # -------------------------------------------------------------------------
    # 8. Request hooks
    # -------------------------------------------------------------------------

    register_request_hooks(app)

    # -------------------------------------------------------------------------
    # 9. Context processors + Jinja2 filters
    # -------------------------------------------------------------------------

    register_context_processors(app)
    register_jinja_filters(app)

    # -------------------------------------------------------------------------
    # 10. Log de fin
    # -------------------------------------------------------------------------

    logger.info("=" * 70)
    logger.info(f"Indpns Auth — Application prête ({app.config.get('ENVIRONMENT')})")
    logger.info(f"BASE_URL : {app.config.get('BASE_URL')}")
    logger.info(f"ISSUER   : {app.config.get('ISSUER')}")
    logger.info(f"Mode     : MÉTHODE MINDUS FORGE")
    logger.info(f"  ⚠️ Talisman   : DÉSACTIVÉ")
    logger.info(f"  ⚠️ CSRF       : DÉSACTIVÉ")
    logger.info(f"  ⚠️ ProxyFix   : DÉSACTIVÉ")
    logger.info(f"  ✅ Session    : Flask natif")
    logger.info(f"  ✅ is_admin   : injecté globalement dans les templates")
    logger.info("=" * 70)

    return app


# =============================================================================
# POINT D'ENTRÉE DIRECT
# =============================================================================

if __name__ == "__main__":
    app = create_app()
    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", "5000")),
        debug=app.config.get("DEBUG", False),
        use_reloader=app.config.get("DEBUG", False),
    )
