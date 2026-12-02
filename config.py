# =============================================================================
# INDPNS AUTH — CONFIGURATION CENTRALISÉE (MÉTHODE MINDUS FORGE)
# =============================================================================
# Fichier : config.py
# Rôle    : Configuration Flask (sessions, DB, OAuth, admin, etc.)
# Version : 2.1.0 (ADMIN_EMAILS robuste + logs de debug)
# Auteur  : MindusX / Indpns
# =============================================================================
#
# CORRECTIONS v2.1.0 :
#   - ⭐ ADMIN_EMAILS est maintenant chargé de manière ROBUSTE :
#     → Supporte virgules, espaces, retours à la ligne, points-virgules
#     → Toujours normalisé en liste lowercase
#     → Log au démarrage pour vérifier le chargement
#   - ⭐ Ajout d'une méthode `validate_admin_emails()` pour debug
#
# =============================================================================

import os
import logging
from datetime import timedelta
from dotenv import load_dotenv

# Charge le fichier .env s'il existe (dev local uniquement)
load_dotenv()

logger = logging.getLogger(__name__)


# =============================================================================
# HELPER : Parsing ROBUSTE de ADMIN_EMAILS
# =============================================================================
# Accepte tous les formats :
#   "a@x.com"
#   "a@x.com,b@y.com"
#   "a@x.com, b@y.com"
#   "a@x.com;b@y.com"
#   "a@x.com\nb@y.com"
#   "  a@x.com  ,  b@y.com  "
# =============================================================================

def _parse_admin_emails(raw_value: str) -> list:
    """
    Parse la variable ADMIN_EMAILS en liste propre de lowercase.

    Args:
        raw_value: Valeur brute (string depuis os.getenv).

    Returns:
        Liste de strings lowercase, sans doublons, sans vides.
    """
    if not raw_value:
        return []

    if isinstance(raw_value, (list, tuple, set)):
        candidates = list(raw_value)
    else:
        # Remplace tous les séparateurs possibles par des virgules
        normalized = str(raw_value)
        for sep in [";", "\n", "\r", "\t", "|"]:
            normalized = normalized.replace(sep, ",")
        candidates = normalized.split(",")

    # Nettoie + lowercase + dédoublonne
    seen = set()
    result = []
    for item in candidates:
        email = str(item).strip().lower()
        if email and email not in seen:
            seen.add(email)
            result.append(email)

    return result


# =============================================================================
# CLASSE DE BASE — Config
# =============================================================================

class Config:
    """Configuration de base partagée par tous les environnements."""

    # -------------------------------------------------------------------------
    # 1. APPLICATION FLASK
    # -------------------------------------------------------------------------

    APP_NAME = os.getenv("APP_NAME", "INDPNS Cloud")
    SUPPORT_EMAIL = os.getenv("SUPPORT_EMAIL", "")      # affiché sur /support
    ASSET_VERSION = os.getenv("ASSET_VERSION", "5")     # cache-busting CSS/JS
    ENVIRONMENT = os.getenv("FLASK_ENV", "production")
    NOT_FOUND_REDIRECT = os.getenv("NOT_FOUND_REDIRECT", "true").lower() == "true"  # 404 navigateur → accueil
    DEBUG = False
    TESTING = False
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
    DEFAULT_LOCALE = os.getenv("DEFAULT_LOCALE", "fr")
    DEFAULT_TIMEZONE = os.getenv("DEFAULT_TIMEZONE", "UTC")

    # -------------------------------------------------------------------------
    # 2. SÉCURITÉ — CLÉS SECRÈTES
    # -------------------------------------------------------------------------

    SECRET_KEY = os.getenv("SECRET_KEY", "dev-key-change-in-production")
    JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY")
    JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "RS256")
    INTERNAL_API_TOKEN = os.getenv("INTERNAL_API_TOKEN")
    FERNET_KEY = os.getenv("FERNET_KEY")

    # INDPNS AI Center — accès = admins (ADMIN_EMAILS). Optionnel : restreindre à UN seul email
    AI_CENTER_OWNER_EMAIL = os.getenv("AI_CENTER_OWNER_EMAIL", "")
    AI_CENTER_ALLOW_PRIVATE_URLS = os.getenv("AI_CENTER_ALLOW_PRIVATE_URLS", "0") == "1"  # dev uniquement

    # -------------------------------------------------------------------------
    # 3. ⭐ ADMIN_EMAILS — Détection administrateurs (v2.1.0)
    # -------------------------------------------------------------------------
    # Liste des emails ayant les droits admin.
    # Chargé de manière ROBUSTE depuis la variable d'environnement.
    # Toujours normalisé en liste lowercase.
    # -------------------------------------------------------------------------

    ADMIN_EMAILS = _parse_admin_emails(os.getenv("ADMIN_EMAILS", ""))

    # -------------------------------------------------------------------------
    # 4. SESSIONS & COOKIES — ⭐ MÉTHODE MINDUS FORGE ⭐
    # -------------------------------------------------------------------------

    SESSION_COOKIE_NAME = "session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = timedelta(days=7)

    # -------------------------------------------------------------------------
    # 5. SÉCURITÉ — HACHAGE MOTS DE PASSE
    # -------------------------------------------------------------------------

    BCRYPT_COST = int(os.getenv("BCRYPT_COST", "12"))
    PASSWORD_MIN_LENGTH = int(os.getenv("PASSWORD_MIN_LENGTH", "8"))
    PASSWORD_MAX_LENGTH = int(os.getenv("PASSWORD_MAX_LENGTH", "128"))
    PASSWORD_REQUIRE_UPPERCASE = os.getenv("PASSWORD_REQUIRE_UPPERCASE", "true").lower() == "true"
    PASSWORD_REQUIRE_LOWERCASE = os.getenv("PASSWORD_REQUIRE_LOWERCASE", "true").lower() == "true"
    PASSWORD_REQUIRE_DIGIT = os.getenv("PASSWORD_REQUIRE_DIGIT", "true").lower() == "true"
    PASSWORD_REQUIRE_SPECIAL = os.getenv("PASSWORD_REQUIRE_SPECIAL", "false").lower() == "true"

    # -------------------------------------------------------------------------
    # 6. DURÉES DE VIE (TTL) — SECONDES
    # -------------------------------------------------------------------------

    ACCESS_TOKEN_TTL = int(os.getenv("ACCESS_TOKEN_TTL", str(1 * 60 * 60)))
    REFRESH_TOKEN_TTL = int(os.getenv("REFRESH_TOKEN_TTL", str(90 * 24 * 60 * 60)))
    ID_TOKEN_TTL = int(os.getenv("ID_TOKEN_TTL", str(1 * 60 * 60)))
    SESSION_TTL = int(os.getenv("SESSION_TTL", str(7 * 24 * 60 * 60)))
    AUTHORIZATION_CODE_TTL = int(os.getenv("AUTHORIZATION_CODE_TTL", str(5 * 60)))
    EMAIL_VERIFY_TTL = int(os.getenv("EMAIL_VERIFY_TTL", str(24 * 60 * 60)))
    PASSWORD_RESET_TTL = int(os.getenv("PASSWORD_RESET_TTL", str(1 * 60 * 60)))
    OAUTH_STATE_TTL = int(os.getenv("OAUTH_STATE_TTL", str(10 * 60)))
    AUDIT_LOG_RETENTION_DAYS = int(os.getenv("AUDIT_LOG_RETENTION_DAYS", "90"))

    # -------------------------------------------------------------------------
    # 7. SÉCURITÉ — VERROUILLAGE DE COMPTE
    # -------------------------------------------------------------------------

    MAX_FAILED_LOGIN_ATTEMPTS = int(os.getenv("MAX_FAILED_LOGIN_ATTEMPTS", "5"))
    ACCOUNT_LOCKOUT_DURATION = int(os.getenv("ACCOUNT_LOCKOUT_DURATION", str(15 * 60)))

    # -------------------------------------------------------------------------
    # 8. BASE DE DONNÉES
    # -------------------------------------------------------------------------

    SQLALCHEMY_DATABASE_URI = os.getenv("DATABASE_URL", "").replace(
        "postgresql://", "postgresql+psycopg2://", 1
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_size": int(os.getenv("DB_POOL_SIZE", "5")),
        "max_overflow": int(os.getenv("DB_MAX_OVERFLOW", "10")),
        "pool_pre_ping": True,
        "pool_recycle": 300,
    }

    # -------------------------------------------------------------------------
    # 9. EMAIL (SendGrid)
    # -------------------------------------------------------------------------

    MAIL_SERVER = os.getenv("MAIL_SERVER", "smtp.sendgrid.net")
    MAIL_PORT = int(os.getenv("MAIL_PORT", "587"))
    MAIL_USE_TLS = os.getenv("MAIL_USE_TLS", "true").lower() == "true"
    MAIL_USE_SSL = os.getenv("MAIL_USE_SSL", "false").lower() == "true"
    MAIL_USERNAME = os.getenv("MAIL_USERNAME", "apikey")
    MAIL_PASSWORD = os.getenv("MAIL_PASSWORD")
    MAIL_DEFAULT_SENDER = os.getenv("MAIL_DEFAULT_SENDER", "noreply@indpns.com")
    MAIL_DEFAULT_SENDER_NAME = os.getenv("MAIL_DEFAULT_SENDER_NAME", "Indpns Auth")
    MAIL_SUPPRESS_SEND = False

    # -------------------------------------------------------------------------
    # 10. OAUTH PROVIDERS EXTERNES
    # -------------------------------------------------------------------------

    GITHUB_CLIENT_ID = os.getenv("GITHUB_CLIENT_ID")
    GITHUB_CLIENT_SECRET = os.getenv("GITHUB_CLIENT_SECRET")
    GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
    GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
    GITHUB_USERINFO_URL = "https://api.github.com/user"
    GITHUB_EMAILS_URL = "https://api.github.com/user/emails"

    GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID")
    GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET")
    GOOGLE_AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
    GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
    GOOGLE_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"

    GITLAB_CLIENT_ID = os.getenv("GITLAB_CLIENT_ID")
    GITLAB_CLIENT_SECRET = os.getenv("GITLAB_CLIENT_SECRET")
    GITLAB_AUTHORIZE_URL = "https://gitlab.com/oauth/authorize"
    GITLAB_TOKEN_URL = "https://gitlab.com/oauth/token"
    GITLAB_USERINFO_URL = "https://gitlab.com/api/v4/user"

    BITBUCKET_CLIENT_ID = os.getenv("BITBUCKET_CLIENT_ID")
    BITBUCKET_CLIENT_SECRET = os.getenv("BITBUCKET_CLIENT_SECRET")
    BITBUCKET_AUTHORIZE_URL = "https://bitbucket.org/site/oauth2/authorize"
    BITBUCKET_TOKEN_URL = "https://bitbucket.org/site/oauth2/access_token"
    BITBUCKET_USERINFO_URL = "https://api.bitbucket.org/2.0/user"

    # -------------------------------------------------------------------------
    # 11. URLS PUBLIQUES ET IDENTITÉ DU SERVICE
    # -------------------------------------------------------------------------

    BASE_URL = os.getenv("BASE_URL", "https://cloud.indpns.com").rstrip("/")
    ISSUER = os.getenv("ISSUER", "https://cloud.indpns.com").rstrip("/")
    OAUTH_AUTHORIZE_URL = f"{BASE_URL}/oauth/authorize"
    OAUTH_TOKEN_URL = f"{BASE_URL}/oauth/token"
    OAUTH_USERINFO_URL = f"{BASE_URL}/oauth/userinfo"
    OIDC_DISCOVERY_URL = f"{BASE_URL}/.well-known/openid-configuration"
    JWKS_URL = f"{BASE_URL}/.well-known/jwks.json"

    # -------------------------------------------------------------------------
    # 12. REDIRECTS AUTORISÉS
    # -------------------------------------------------------------------------

    ALLOWED_REDIRECT_HOSTS = [
        h.strip()
        for h in os.getenv(
            "ALLOWED_REDIRECT_HOSTS",
            "forge.indpns.com,data.indpns.com,learn.indpns.com,"
            "studio.indpns.com,market.indpns.com,cloud.indpns.com,indpns.com,mindusx.com"
        ).split(",")
        if h.strip()
    ]

    # -------------------------------------------------------------------------
    # 13. CORS
    # -------------------------------------------------------------------------

    CORS_ORIGINS = [
        o.strip()
        for o in os.getenv(
            "CORS_ORIGINS",
            "https://forge.indpns.com,https://data.indpns.com,"
            "https://learn.indpns.com,https://studio.indpns.com,https://market.indpns.com,https://cloud.indpns.com"
        ).split(",")
        if o.strip()
    ]
    CORS_ALLOW_HEADERS = ["Content-Type", "Authorization", "X-CSRF-Token", "X-Internal-Token"]
    CORS_METHODS = ["GET", "POST", "PUT", "DELETE", "OPTIONS"]

    # -------------------------------------------------------------------------
    # 14. RATE LIMITING
    # -------------------------------------------------------------------------

    RATELIMIT_STORAGE_URL = os.getenv("RATELIMIT_STORAGE_URL", "memory://")
    RATELIMIT_STRATEGY = os.getenv("RATELIMIT_STRATEGY", "fixed-window")
    RATELIMIT_HEADERS_ENABLED = True

    RATELIMIT_SIGNIN = os.getenv("RATELIMIT_SIGNIN", "5 per 15 minutes")
    SIGNUP_RATELIMIT_ENABLED = os.getenv("SIGNUP_RATELIMIT_ENABLED", "false").lower() == "true"  # inscriptions illimitées par défaut
    RATELIMIT_SIGNUP = os.getenv("RATELIMIT_SIGNUP", "10 per 1 hour")  # utilisé seulement si activé
    RATELIMIT_FORGOT_PASSWORD = os.getenv("RATELIMIT_FORGOT_PASSWORD", "3 per 1 hour")
    RATELIMIT_OAUTH_TOKEN = os.getenv("RATELIMIT_OAUTH_TOKEN", "30 per 1 minute")
    RATELIMIT_OAUTH_AUTHORIZE = os.getenv("RATELIMIT_OAUTH_AUTHORIZE", "60 per 1 minute")
    RATELIMIT_API_DEFAULT = os.getenv("RATELIMIT_API_DEFAULT", "100 per 1 minute")

    # -------------------------------------------------------------------------
    # 15. SCOPES OAUTH
    # -------------------------------------------------------------------------

    SUPPORTED_SCOPES = {
        "openid": "Accès à votre identité Indpns",
        "profile": "Accès à votre nom, avatar et username",
        "email": "Accès à votre adresse email",
        "profile.full": "Accès complet à votre profil (téléphone, locale, timezone)",
        "offline_access": "Permet de rafraîchir l'accès sans reconnexion",
    }
    DEFAULT_SCOPES = ["openid", "profile", "email"]

    # -------------------------------------------------------------------------
    # 16. SIGNING KEYS (JWT)
    # -------------------------------------------------------------------------

    SIGNING_KEY_ALGORITHM = os.getenv("SIGNING_KEY_ALGORITHM", "RS256")
    SIGNING_KEY_SIZE = int(os.getenv("SIGNING_KEY_SIZE", "2048"))
    SIGNING_KEY_ROTATION_DAYS = int(os.getenv("SIGNING_KEY_ROTATION_DAYS", "90"))

    # -------------------------------------------------------------------------
    # 17. LIMITES AVATAR / UPLOAD
    # -------------------------------------------------------------------------

    MAX_AVATAR_SIZE = int(os.getenv("MAX_AVATAR_SIZE", str(2 * 1024 * 1024)))
    ALLOWED_AVATAR_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "gif"}

    # -------------------------------------------------------------------------
    # 18. DIVERS
    # -------------------------------------------------------------------------

    ADMIN_PAGE_SIZE = int(os.getenv("ADMIN_PAGE_SIZE", "25"))
    WEBHOOKS_ENABLED = os.getenv("WEBHOOKS_ENABLED", "false").lower() == "true"
    TWO_FACTOR_ENABLED = os.getenv("TWO_FACTOR_ENABLED", "false").lower() == "true"
    SIGNUP_ENABLED = os.getenv("SIGNUP_ENABLED", "true").lower() == "true"
    REQUIRE_EMAIL_VERIFICATION = os.getenv("REQUIRE_EMAIL_VERIFICATION", "false").lower() == "true"

    # -------------------------------------------------------------------------
    # 19. MÉTHODES DE VALIDATION / DEBUG
    # -------------------------------------------------------------------------

    @classmethod
    def log_admin_emails(cls):
        """
        Log la liste des admins au démarrage.
        Utile pour vérifier que la config est bien chargée.
        """
        if cls.ADMIN_EMAILS:
            logger.info(
                f"👑 ADMIN_EMAILS chargés ({len(cls.ADMIN_EMAILS)}) : "
                f"{', '.join(cls.ADMIN_EMAILS)}"
            )
        else:
            logger.warning(
                "⚠️  ADMIN_EMAILS est VIDE → aucun administrateur ne sera détecté. "
                "Définissez la variable d'environnement ADMIN_EMAILS."
            )


# =============================================================================
# CLASSE — DevelopmentConfig
# =============================================================================

class DevelopmentConfig(Config):
    """Configuration pour le développement local."""

    DEBUG = True
    TESTING = False
    ENVIRONMENT = "development"
    LOG_LEVEL = os.getenv("LOG_LEVEL", "DEBUG")

    SESSION_COOKIE_SECURE = False
    SESSION_COOKIE_SAMESITE = "Lax"

    MAIL_SUPPRESS_SEND = True
    RATELIMIT_STORAGE_URL = os.getenv("RATELIMIT_STORAGE_URL", "memory://")
    CORS_ORIGINS = ["*"]

    BASE_URL = os.getenv("BASE_URL", "http://localhost:5000").rstrip("/")
    ISSUER = os.getenv("ISSUER", "http://localhost:5000").rstrip("/")
    OAUTH_AUTHORIZE_URL = f"{BASE_URL}/oauth/authorize"
    OAUTH_TOKEN_URL = f"{BASE_URL}/oauth/token"
    OAUTH_USERINFO_URL = f"{BASE_URL}/oauth/userinfo"
    OIDC_DISCOVERY_URL = f"{BASE_URL}/.well-known/openid-configuration"
    JWKS_URL = f"{BASE_URL}/.well-known/jwks.json"

    REQUIRE_EMAIL_VERIFICATION = False


# =============================================================================
# CLASSE — ProductionConfig
# =============================================================================

class ProductionConfig(Config):
    """Configuration pour la production (Render)."""

    DEBUG = False
    TESTING = False
    ENVIRONMENT = "production"
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")

    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"

    MAIL_SUPPRESS_SEND = False

    RATELIMIT_STORAGE_URL = os.getenv(
        "RATELIMIT_STORAGE_URL",
        os.getenv("REDIS_URL", "memory://")
    )

    CORS_ORIGINS = [
        o.strip()
        for o in os.getenv(
            "CORS_ORIGINS",
            "https://forge.indpns.com,https://data.indpns.com,"
            "https://learn.indpns.com,https://studio.indpns.com,https://market.indpns.com,https://cloud.indpns.com"
        ).split(",")
        if o.strip()
    ]

    REQUIRE_EMAIL_VERIFICATION = os.getenv("REQUIRE_EMAIL_VERIFICATION", "false").lower() == "true"

    @classmethod
    def validate(cls):
        """Vérifie que les variables critiques sont définies."""
        required = [
            "SECRET_KEY",
            "INTERNAL_API_TOKEN",
            "FERNET_KEY",
            "SQLALCHEMY_DATABASE_URI",
        ]
        if cls.JWT_ALGORITHM == "HS256":
            required.append("JWT_SECRET_KEY")

        missing = [var for var in required if not getattr(cls, var, None)]
        if missing:
            raise ValueError(
                f"Variables d'environnement manquantes en production : {', '.join(missing)}"
            )

        if not cls.MAIL_PASSWORD:
            logger.warning("⚠️ MAIL_PASSWORD non défini → envoi d'emails DÉSACTIVÉ.")

        if not cls.ADMIN_EMAILS:
            logger.warning(
                "⚠️ ADMIN_EMAILS est VIDE en production → aucun admin ne sera détecté."
            )

        cls.log_admin_emails()
        return True


# =============================================================================
# CLASSE — TestingConfig
# =============================================================================

class TestingConfig(Config):
    """Configuration pour les tests."""

    DEBUG = False
    TESTING = True
    ENVIRONMENT = "testing"
    LOG_LEVEL = "WARNING"

    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_ENGINE_OPTIONS = {}

    MAIL_SUPPRESS_SEND = True
    RATELIMIT_ENABLED = False
    RATELIMIT_STORAGE_URL = "memory://"

    SESSION_COOKIE_SECURE = False

    SECRET_KEY = "test-secret-key-not-for-production"
    JWT_SECRET_KEY = "test-jwt-secret-key-not-for-production"
    INTERNAL_API_TOKEN = "test-internal-token"
    FERNET_KEY = "Zq3f8Y9xK2mN5pQ7rT1vW4yB6cD8eF0gH2jK4lM6nO8="

    CORS_ORIGINS = ["*"]
    REQUIRE_EMAIL_VERIFICATION = False

    ADMIN_EMAILS = ["admin@test.local"]


# =============================================================================
# DICTIONNAIRE DE SÉLECTION
# =============================================================================

config_by_name = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
    "default": ProductionConfig,
}


def get_config(config_name: str = None) -> type:
    """Retourne la classe de configuration."""
    if config_name is None:
        config_name = os.getenv("FLASK_ENV", "production")

    config_class = config_by_name.get(config_name)
    if config_class is None:
        raise ValueError(
            f"Configuration inconnue : '{config_name}'. "
            f"Valeurs valides : {', '.join(config_by_name.keys())}"
        )
    return config_class


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    "Config",
    "DevelopmentConfig",
    "ProductionConfig",
    "TestingConfig",
    "config_by_name",
    "get_config",
]
