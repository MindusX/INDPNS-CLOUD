# =============================================================================
# INDPNS AUTH — EXTENSIONS FLASK (MÉTHODE MINDUS FORGE)
# =============================================================================
# Fichier : extensions.py
# Rôle    : Initialisation des extensions Flask
# Version : 2.0.0 (MÉTHODE MINDUS FORGE)
# Auteur  : MindusX / Indpns
# =============================================================================
#
# MÉTHODE MINDUS FORGE :
#   Retire Talisman et CSRFProtect qui causaient des problèmes de cookies
#   sur Render. Cette version reproduit exactement la stabilité de Mindus
#   Forge en production.
#
# EXTENSIONS ACTIVES :
#   ✅ SQLAlchemy        → ORM
#   ✅ Flask-Migrate     → Migrations DB
#   ✅ Flask-Mail        → Email
#   ✅ Flask-Limiter     → Rate limiting
#   ✅ Flask-CORS        → CORS
#   ✅ Flask-Compress    → gzip
#
# EXTENSIONS RETIRÉES :
#   ❌ Flask-Talisman    → Casse les cookies derrière proxy
#   ❌ Flask-WTF CSRF    → Bloque les POST sur Render
#
# =============================================================================

import logging

from flask import Flask

# -----------------------------------------------------------------------------
# IMPORTS DES EXTENSIONS (MÉTHODE MINDUS FORGE)
# -----------------------------------------------------------------------------

from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from flask_mail import Mail
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_cors import CORS
from flask_compress import Compress

# ⚠️ RETIRÉ : Talisman (casse les cookies sur Render)
# from flask_talisman import Talisman

# ⚠️ RETIRÉ : CSRFProtect (bloque les POST sur Render)
# from flask_wtf.csrf import CSRFProtect


# =============================================================================
# LOGGER
# =============================================================================

logger = logging.getLogger(__name__)


# =============================================================================
# 1. BASE DE DONNÉES — SQLAlchemy
# =============================================================================

db = SQLAlchemy()


# =============================================================================
# 2. MIGRATIONS — Flask-Migrate
# =============================================================================

migrate = Migrate(
    compare_type=True,
    compare_server_default=True,
    render_as_batch=True,
)


# =============================================================================
# 3. EMAIL — Flask-Mail
# =============================================================================

mail = Mail()


# =============================================================================
# 4. RATE LIMITING — Flask-Limiter
# =============================================================================

def _client_ip_key() -> str:
    """IP réelle du client (X-Forwarded-For derrière le proxy), sinon remote_addr.
    Sans ça, tous les visiteurs partagent l'IP du proxy et le quota global."""
    try:
        from flask import request
        fwd = request.headers.get("X-Forwarded-For", "")
        if fwd:
            return fwd.split(",")[0].strip()[:45]
    except Exception:
        pass
    return get_remote_address()


limiter = Limiter(
    key_func=_client_ip_key,
    key_prefix="indpns_auth:",
    default_limits=["100 per minute"],
    headers_enabled=True,
    strategy="fixed-window",
    storage_uri="memory://",
    in_memory_fallback_enabled=True,
    retry_after="delta-seconds",
    swallow_errors=False,
)


# =============================================================================
# 5. CORS — Flask-CORS
# =============================================================================

cors = CORS()


# =============================================================================
# 6. COMPRESSION — Flask-Compress
# =============================================================================

compress = Compress()


# =============================================================================
# ⚠️ 7. CSRF — RETIRÉ (STUB NO-OP)
# =============================================================================
# Mindus Forge n'utilise PAS CSRFProtect.
# Un stub no-op est fourni pour compatibilité avec les imports existants.
# =============================================================================

class _CSRFStub:
    """Stub no-op pour compatibilité (méthode Mindus Forge)."""
    
    def init_app(self, app):
        logger.info("⚠️ CSRF désactivé (méthode Mindus Forge)")
    
    def exempt(self, f):
        """No-op decorator — retourne la fonction inchangée."""
        return f
    
    def protect(self):
        """No-op decorator."""
        def decorator(f):
            return f
        return decorator
    
    def error_handler(self, f):
        """No-op decorator."""
        return f


csrf = _CSRFStub()


# =============================================================================
# ⚠️ 8. TALISMAN — RETIRÉ (STUB NO-OP)
# =============================================================================
# Mindus Forge n'utilise PAS Talisman.
# Un stub no-op est fourni pour compatibilité avec les imports existants.
# =============================================================================

class _TalismanStub:
    """Stub no-op pour compatibilité (méthode Mindus Forge)."""
    
    def init_app(self, app, **kwargs):
        logger.info("⚠️ Talisman désactivé (méthode Mindus Forge)")
    
    def __call__(self, *args, **kwargs):
        """No-op."""
        pass


talisman = _TalismanStub()


# =============================================================================
# FONCTION D'INITIALISATION GROUPÉE
# =============================================================================

def init_extensions(app: Flask) -> None:
    """
    Initialise toutes les extensions Flask (MÉTHODE MINDUS FORGE).
    
    ⚠️ Cette version RETIRE Talisman et CSRFProtect car ils
    causaient des problèmes avec les cookies sur Render.
    
    Args:
        app: L'instance Flask créée par create_app().
    """
    
    logger.info("=" * 60)
    logger.info("🔧 INITIALISATION DES EXTENSIONS (MÉTHODE MINDUS FORGE)")
    logger.info("=" * 60)
    
    # -------------------------------------------------------------------------
    # 1. Base de données
    # -------------------------------------------------------------------------
    
    db.init_app(app)
    logger.info("   ✅ SQLAlchemy initialisé")
    
    # -------------------------------------------------------------------------
    # 2. Migrations
    # -------------------------------------------------------------------------
    
    migrate.init_app(app, db)
    logger.info("   ✅ Flask-Migrate initialisé")
    
    # -------------------------------------------------------------------------
    # 3. Email
    # -------------------------------------------------------------------------
    
    mail.init_app(app)
    logger.info("   ✅ Flask-Mail initialisé")
    
    # -------------------------------------------------------------------------
    # 4. Rate limiting
    # -------------------------------------------------------------------------
    
    limiter.storage_uri = app.config.get("RATELIMIT_STORAGE_URL", "memory://")
    limiter.strategy = app.config.get("RATELIMIT_STRATEGY", "fixed-window")
    limiter.headers_enabled = app.config.get("RATELIMIT_HEADERS_ENABLED", True)
    
    limiter.init_app(app)
    logger.info(
        f"   ✅ Flask-Limiter initialisé "
        f"(storage={limiter.storage_uri}, strategy={limiter.strategy})"
    )
    
    # -------------------------------------------------------------------------
    # 5. CORS
    # -------------------------------------------------------------------------
    
    cors_origins = app.config.get("CORS_ORIGINS", [])
    cors_headers = app.config.get(
        "CORS_ALLOW_HEADERS",
        ["Content-Type", "Authorization", "X-CSRF-Token", "X-Internal-Token"],
    )
    cors_methods = app.config.get(
        "CORS_METHODS",
        ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    )
    
    cors.init_app(
        app,
        resources={
            r"/oauth/*": {
                "origins": cors_origins,
                "methods": cors_methods,
                "allow_headers": cors_headers,
                "supports_credentials": True,
                "max_age": 600,
            },
            r"/internal/*": {
                "origins": cors_origins,
                "methods": cors_methods,
                "allow_headers": cors_headers,
                "supports_credentials": False,
                "max_age": 600,
            },
            r"/.well-known/*": {
                "origins": "*",
                "methods": ["GET", "OPTIONS"],
                "allow_headers": ["Content-Type"],
                "supports_credentials": False,
                "max_age": 3600,
            },
        },
    )
    logger.info(f"   ✅ Flask-CORS initialisé ({len(cors_origins)} origines)")
    
    # -------------------------------------------------------------------------
    # 6. Compression
    # -------------------------------------------------------------------------
    
    compress.init_app(app)
    logger.info("   ✅ Flask-Compress initialisé")
    
    # -------------------------------------------------------------------------
    # 7. ⚠️ SKIP : CSRF (MÉTHODE MINDUS FORGE)
    # -------------------------------------------------------------------------
    
    logger.info("   ⚠️ CSRF DÉSACTIVÉ (méthode Mindus Forge)")
    
    # -------------------------------------------------------------------------
    # 8. ⚠️ SKIP : Talisman (MÉTHODE MINDUS FORGE)
    # -------------------------------------------------------------------------
    
    logger.info("   ⚠️ Talisman DÉSACTIVÉ (méthode Mindus Forge)")
    
    # -------------------------------------------------------------------------
    # Log final
    # -------------------------------------------------------------------------
    
    logger.info("=" * 60)
    logger.info(f"✅ Extensions initialisées (env: {app.config.get('ENVIRONMENT')})")
    logger.info("   ⚠️ MODE MINDUS FORGE — CSRF et Talisman désactivés")
    logger.info("=" * 60)


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    "db",
    "migrate",
    "mail",
    "limiter",
    "csrf",       # Stub no-op
    "cors",
    "compress",
    "talisman",   # Stub no-op
    "init_extensions",
]
