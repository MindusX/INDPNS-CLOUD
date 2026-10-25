# =============================================================================
# INDPNS AUTH — CONSTANTES MÉTIER
# =============================================================================
# Fichier : utils_constants.py
# Rôle    : Toutes les constantes métier (scopes, events, messages, codes)
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# DÉCISION : Les constantes MÉTIER vivent ici.
#            Les constantes TECHNIQUES (TTL, config) vivent dans config.py.
#
# Ce fichier fournit :
#   - Scopes OAuth avec descriptions
#   - Types d'événements d'audit
#   - Codes d'erreur OAuth (RFC 6749)
#   - Messages d'erreur utilisateur
#   - Providers OAuth supportés
#   - Statuts de session/token
#   - Rôles admin
#
# =============================================================================


# =============================================================================
# 1. SCOPES OAUTH
# =============================================================================

# Tous les scopes supportés avec leur description (affichée sur /consent)
SUPPORTED_SCOPES = {
    "openid": {
        "description": "Vérifier votre identité Indpns",
        "required": True,  # Toujours inclus
    },
    "profile": {
        "description": "Accéder à votre nom, avatar et username",
        "required": False,
    },
    "email": {
        "description": "Accéder à votre adresse email",
        "required": False,
    },
    "profile.full": {
        "description": "Accéder à votre profil complet (téléphone, locale, timezone)",
        "required": False,
    },
    "offline_access": {
        "description": "Rester connecté même lorsque vous n'utilisez pas l'application",
        "required": False,
    },
}

# Scopes par défaut si le client n'en demande aucun
DEFAULT_SCOPES = ["openid", "profile", "email"]

# Scope obligatoire pour OIDC
REQUIRED_SCOPE = "openid"


# =============================================================================
# 2. TYPES D'ÉVÉNEMENTS D'AUDIT
# =============================================================================

class AuditEvent:
    """Types d'événements enregistrés dans audit_logs."""

    # Authentification
    SIGNUP = "signup"
    SIGNIN_SUCCESS = "signin_success"
    SIGNIN_FAILED = "signin_failed"
    SIGNOUT = "signout"
    SIGNOUT_ALL = "signout_all"

    # Mot de passe
    PASSWORD_CHANGED = "password_changed"
    PASSWORD_RESET_REQUESTED = "password_reset_requested"
    PASSWORD_RESET_COMPLETED = "password_reset_completed"

    # Email
    EMAIL_VERIFICATION_SENT = "email_verification_sent"
    EMAIL_VERIFIED = "email_verified"

    # OAuth
    OAUTH_AUTHORIZE = "oauth_authorize"
    OAUTH_CONSENT_GRANTED = "oauth_consent_granted"
    OAUTH_CONSENT_REVOKED = "oauth_consent_revoked"
    OAUTH_TOKEN_ISSUED = "oauth_token_issued"
    OAUTH_TOKEN_REFRESHED = "oauth_token_refreshed"
    OAUTH_TOKEN_REVOKED = "oauth_token_revoked"
    OAUTH_TOKEN_REUSE_DETECTED = "oauth_token_reuse_detected"

    # Providers externes
    PROVIDER_LINKED = "provider_linked"
    PROVIDER_UNLINKED = "provider_unlinked"
    PROVIDER_LOGIN = "provider_login"

    # Sessions
    SESSION_CREATED = "session_created"
    SESSION_REVOKED = "session_revoked"
    SESSION_EXPIRED = "session_expired"

    # Compte
    ACCOUNT_LOCKED = "account_locked"
    ACCOUNT_UNLOCKED = "account_unlocked"
    ACCOUNT_DELETED = "account_deleted"
    PROFILE_UPDATED = "profile_updated"

    # Admin
    ADMIN_CLIENT_CREATED = "admin_client_created"
    ADMIN_CLIENT_UPDATED = "admin_client_updated"
    ADMIN_CLIENT_DELETED = "admin_client_deleted"
    ADMIN_CLIENT_SECRET_ROTATED = "admin_client_secret_rotated"
    ADMIN_USER_UPDATED = "admin_user_updated"
    ADMIN_USER_DELETED = "admin_user_deleted"
    ADMIN_GRANTED = "admin_granted"
    ADMIN_REVOKED = "admin_revoked"


# =============================================================================
# 3. CODES D'ERREUR OAUTH 2.0 (RFC 6749)
# =============================================================================

class OAuthError:
    """Codes d'erreur OAuth 2.0 (RFC 6749 §5.2)."""

    # Erreurs d'autorisation
    INVALID_REQUEST = "invalid_request"
    UNAUTHORIZED_CLIENT = "unauthorized_client"
    ACCESS_DENIED = "access_denied"
    UNSUPPORTED_RESPONSE_TYPE = "unsupported_response_type"
    INVALID_SCOPE = "invalid_scope"
    SERVER_ERROR = "server_error"
    TEMPORARILY_UNAVAILABLE = "temporarily_unavailable"

    # Erreurs de token
    INVALID_CLIENT = "invalid_client"
    INVALID_GRANT = "invalid_grant"
    UNAUTHORIZED_GRANT = "unauthorized_client"
    UNSUPPORTED_GRANT_TYPE = "unsupported_grant_type"

    # Erreurs OIDC
    INTERACTION_REQUIRED = "interaction_required"
    LOGIN_REQUIRED = "login_required"
    CONSENT_REQUIRED = "consent_required"


# =============================================================================
# 4. MESSAGES D'ERREUR UTILISATEUR (FRANÇAIS)
# =============================================================================

class ErrorMessages:
    """Messages d'erreur affichés à l'utilisateur (FR)."""

    # Authentification
    INVALID_CREDENTIALS = "Email ou mot de passe incorrect."
    ACCOUNT_LOCKED = "Votre compte est temporairement verrouillé. Réessayez plus tard."
    ACCOUNT_DISABLED = "Votre compte a été désactivé. Contactez le support."
    EMAIL_NOT_VERIFIED = "Veuillez vérifier votre email avant de vous connecter."

    # Inscription
    EMAIL_ALREADY_EXISTS = "Un compte existe déjà avec cet email."
    USERNAME_ALREADY_EXISTS = "Ce nom d'utilisateur est déjà pris."
    WEAK_PASSWORD = "Le mot de passe est trop faible."
    INVALID_EMAIL = "L'adresse email est invalide."

    # Tokens
    INVALID_TOKEN = "Token invalide ou expiré."
    TOKEN_EXPIRED = "Votre session a expiré. Veuillez vous reconnecter."
    INVALID_CODE = "Code d'autorisation invalide ou expiré."
    INVALID_STATE = "État OAuth invalide. Veuillez réessayer."
    INVALID_PKCE = "Vérification PKCE échouée."

    # OAuth
    INVALID_CLIENT = "Client OAuth inconnu."
    INVALID_REDIRECT_URI = "URI de redirection non autorisée."
    INVALID_SCOPE = "Scope demandé non autorisé."
    CONSENT_REQUIRED = "Vous devez autoriser l'accès pour continuer."

    # Rate limiting
    TOO_MANY_REQUESTS = "Trop de requêtes. Réessayez dans quelques minutes."

    # Générique
    INTERNAL_ERROR = "Une erreur interne est survenue. Réessayez plus tard."
    NOT_FOUND = "La ressource demandée n'existe pas."
    FORBIDDEN = "Vous n'avez pas la permission d'accéder à cette ressource."


# =============================================================================
# 5. PROVIDERS OAUTH SUPPORTÉS
# =============================================================================

class OAuthProvider:
    """Providers OAuth externes supportés."""

    GITHUB = "github"
    GOOGLE = "google"
    GITLAB = "gitlab"
    BITBUCKET = "bitbucket"

    ALL = [GITHUB, GOOGLE, GITLAB, BITBUCKET]

    # Noms affichés dans l'UI
    DISPLAY_NAMES = {
        GITHUB: "GitHub",
        GOOGLE: "Google",
        GITLAB: "GitLab",
        BITBUCKET: "Bitbucket",
    }


# =============================================================================
# 6. STATUTS
# =============================================================================

class UserStatus:
    """Statuts possibles d'un utilisateur."""
    ACTIVE = "active"
    LOCKED = "locked"
    DISABLED = "disabled"
    PENDING_VERIFICATION = "pending_verification"


class SessionStatus:
    """Statuts possibles d'une session."""
    ACTIVE = "active"
    REVOKED = "revoked"
    EXPIRED = "expired"


class TokenStatus:
    """Statuts possibles d'un token."""
    ACTIVE = "active"
    REVOKED = "revoked"
    EXPIRED = "expired"
    ROTATED = "rotated"


# =============================================================================
# 7. RÔLES ADMIN
# =============================================================================

class AdminRole:
    """Rôles disponibles pour les administrateurs."""
    ADMIN = "admin"
    SUPER_ADMIN = "super_admin"

    ALL = [ADMIN, SUPER_ADMIN]

    HIERARCHY = {
        ADMIN: 1,
        SUPER_ADMIN: 2,
    }


# =============================================================================
# 8. GRANT TYPES OAUTH
# =============================================================================

class GrantType:
    """Types de grant OAuth 2.0 supportés."""
    AUTHORIZATION_CODE = "authorization_code"
    REFRESH_TOKEN = "refresh_token"
    CLIENT_CREDENTIALS = "client_credentials"  # V2

    ALL = [AUTHORIZATION_CODE, REFRESH_TOKEN]


class ResponseType:
    """Types de réponse OAuth 2.0 supportés."""
    CODE = "code"
    # TOKEN = "token"  # Non supporté (implicit flow déprécié)


class TokenTypeHint:
    """Types de token pour /oauth/introspect et /oauth/revoke."""
    ACCESS_TOKEN = "access_token"
    REFRESH_TOKEN = "refresh_token"


# =============================================================================
# 9. CODES HTTP
# =============================================================================

class HTTPStatus:
    """Codes HTTP utilisés dans l'application."""
    OK = 200
    CREATED = 201
    NO_CONTENT = 204
    BAD_REQUEST = 400
    UNAUTHORIZED = 401
    FORBIDDEN = 403
    NOT_FOUND = 404
    METHOD_NOT_ALLOWED = 405
    CONFLICT = 409
    UNPROCESSABLE_ENTITY = 422
    TOO_MANY_REQUESTS = 429
    INTERNAL_SERVER_ERROR = 500
    SERVICE_UNAVAILABLE = 503


# =============================================================================
# 10. COOKIES & HEADERS
# =============================================================================

class CookieName:
    """Noms des cookies utilisés."""
    SESSION = "indpns_session"
    CSRF = "indpns_csrf"
    OAUTH_STATE = "indpns_oauth_state"
    OAUTH_NONCE = "indpns_oauth_nonce"
    OAUTH_PKCE = "indpns_oauth_pkce"


class HeaderName:
    """Noms des headers custom."""
    INTERNAL_TOKEN = "X-Internal-Token"
    CSRF_TOKEN = "X-CSRF-Token"
    REQUEST_ID = "X-Request-ID"
    RATE_LIMIT_LIMIT = "X-RateLimit-Limit"
    RATE_LIMIT_REMAINING = "X-RateLimit-Remaining"
    RATE_LIMIT_RESET = "X-RateLimit-Reset"


# =============================================================================
# 11. LIMITES & VALIDATION
# =============================================================================

class Limits:
    """Limites diverses."""
    EMAIL_MAX_LENGTH = 254
    USERNAME_MIN_LENGTH = 3
    USERNAME_MAX_LENGTH = 32
    DISPLAY_NAME_MAX_LENGTH = 255
    PASSWORD_MIN_LENGTH = 8
    PASSWORD_MAX_LENGTH = 128
    AVATAR_MAX_SIZE = 2 * 1024 * 1024  # 2 Mo
    CLIENT_NAME_MAX_LENGTH = 255
    CLIENT_ID_MAX_LENGTH = 100
    CODE_CHALLENGE_MIN_LENGTH = 43
    CODE_CHALLENGE_MAX_LENGTH = 128


# =============================================================================
# 12. PAGES UI
# =============================================================================

class UIPage:
    """Noms des pages UI (pour redirects)."""
    INDEX = "ui.index"
    SIGNIN = "ui.signin_page"
    SIGNUP = "ui.signup_page"
    FORGOT_PASSWORD = "ui.forgot_password_page"
    RESET_PASSWORD = "ui.reset_password_page"
    VERIFY_EMAIL = "ui.verify_email"
    CONSENT = "ui.consent_page"
    PROFILE = "account.profile_page"
    SECURITY = "account.security_page"
    SESSIONS = "account.sessions_page"
    ADMIN_DASHBOARD = "admin.dashboard"


# =============================================================================
# 13. ENDPOINTS OAUTH
# =============================================================================

class Endpoint:
    """Endpoints OAuth/OIDC."""
    AUTHORIZE = "/oauth/authorize"
    TOKEN = "/oauth/token"
    USERINFO = "/oauth/userinfo"
    REVOKE = "/oauth/revoke"
    INTROSPECT = "/oauth/introspect"
    JWKS = "/.well-known/jwks.json"
    DISCOVERY = "/.well-known/openid-configuration"


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    # Scopes
    "SUPPORTED_SCOPES",
    "DEFAULT_SCOPES",
    "REQUIRED_SCOPE",
    # Events
    "AuditEvent",
    # OAuth errors
    "OAuthError",
    # Messages
    "ErrorMessages",
    # Providers
    "OAuthProvider",
    # Statuses
    "UserStatus",
    "SessionStatus",
    "TokenStatus",
    # Admin
    "AdminRole",
    # OAuth grants
    "GrantType",
    "ResponseType",
    "TokenTypeHint",
    # HTTP
    "HTTPStatus",
    # Cookies & headers
    "CookieName",
    "HeaderName",
    # Limits
    "Limits",
    # UI
    "UIPage",
    # Endpoints
    "Endpoint",
]
