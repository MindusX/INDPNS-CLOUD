# =============================================================================
# INDPNS AUTH — POINT D'ENTRÉE UTILITAIRES
# =============================================================================
# Fichier : utils.py
# Rôle    : Point d'entrée unique pour tous les utilitaires
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier permet d'importer tous les utilitaires en une seule ligne :
#   from utils import hash_password, is_valid_email, utcnow, ...
#
# Sans ce fichier, il faudrait faire :
#   from utils_crypto import hash_password
#   from utils_validators import is_valid_email
#   from utils_time import utcnow
#   ...
#
# =============================================================================

# -----------------------------------------------------------------------------
# Crypto
# -----------------------------------------------------------------------------

from utils_crypto import (
    hash_password,
    verify_password,
    hash_token,
    verify_token_hash,
    encrypt,
    decrypt,
    generate_fernet_key,
    generate_secure_token,
    generate_hex_token,
    generate_numeric_code,
    generate_alphanumeric_code,
    constant_time_compare,
)

# -----------------------------------------------------------------------------
# Validators
# -----------------------------------------------------------------------------

from utils_validators import (
    is_valid_email,
    normalize_email,
    is_valid_url,
    is_valid_redirect_url,
    is_valid_redirect_uri,
    is_valid_scope,
    validate_scopes,
    parse_scope_string,
    validate_password_strength,
    is_valid_username,
    generate_username_from_email,
    sanitize_html,
    strip_tags,
    is_valid_code_challenge,
    is_valid_code_verifier,
)

# -----------------------------------------------------------------------------
# Tokens
# -----------------------------------------------------------------------------

from utils_tokens import (
    generate_session_token,
    generate_email_verification_token,
    generate_password_reset_token,
    generate_authorization_code,
    generate_refresh_token,
    generate_state_token,
    verify_state_token,
    generate_pkce_pair,
    verify_pkce,
    generate_client_id,
    generate_client_secret,
    generate_nonce,
    generate_invitation_token,
    generate_api_key,
    is_valid_api_key_format,
)

# -----------------------------------------------------------------------------
# Time
# -----------------------------------------------------------------------------

from utils_time import (
    utcnow,
    utcnow_aware,
    to_iso,
    from_iso,
    is_expired,
    is_not_expired,
    seconds_until,
    seconds_since,
    add_seconds,
    add_minutes,
    add_hours,
    add_days,
    now_plus_seconds,
    now_plus_minutes,
    now_plus_hours,
    now_plus_days,
    format_duration,
    format_datetime_local,
)

# -----------------------------------------------------------------------------
# URL
# -----------------------------------------------------------------------------

from utils_url import (
    is_safe_redirect,
    normalize_redirect_url,
    get_host_from_url,
    get_path_from_url,
    build_redirect,
    add_query_params,
    strip_query_params,
    join_url,
    build_oauth_error_redirect,
    build_oauth_success_redirect,
)

# -----------------------------------------------------------------------------
# Constants
# -----------------------------------------------------------------------------

from utils_constants import (
    SUPPORTED_SCOPES,
    DEFAULT_SCOPES,
    REQUIRED_SCOPE,
    AuditEvent,
    OAuthError,
    ErrorMessages,
    OAuthProvider,
    UserStatus,
    SessionStatus,
    TokenStatus,
    AdminRole,
    GrantType,
    ResponseType,
    TokenTypeHint,
    HTTPStatus,
    CookieName,
    HeaderName,
    Limits,
    UIPage,
    Endpoint,
)


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================
# Ce __all__ est volontairement exhaustif : il liste TOUS les symboles
# exportés par les 6 modules utils_*.py.
# =============================================================================

__all__ = [
    # --- Crypto ---
    "hash_password", "verify_password",
    "hash_token", "verify_token_hash",
    "encrypt", "decrypt", "generate_fernet_key",
    "generate_secure_token", "generate_hex_token",
    "generate_numeric_code", "generate_alphanumeric_code",
    "constant_time_compare",

    # --- Validators ---
    "is_valid_email", "normalize_email",
    "is_valid_url", "is_valid_redirect_url", "is_valid_redirect_uri",
    "is_valid_scope", "validate_scopes", "parse_scope_string",
    "validate_password_strength",
    "is_valid_username", "generate_username_from_email",
    "sanitize_html", "strip_tags",
    "is_valid_code_challenge", "is_valid_code_verifier",

    # --- Tokens ---
    "generate_session_token", "generate_email_verification_token",
    "generate_password_reset_token", "generate_authorization_code",
    "generate_refresh_token",
    "generate_state_token", "verify_state_token",
    "generate_pkce_pair", "verify_pkce",
    "generate_client_id", "generate_client_secret",
    "generate_nonce", "generate_invitation_token",
    "generate_api_key", "is_valid_api_key_format",

    # --- Time ---
    "utcnow", "utcnow_aware",
    "to_iso", "from_iso",
    "is_expired", "is_not_expired",
    "seconds_until", "seconds_since",
    "add_seconds", "add_minutes", "add_hours", "add_days",
    "now_plus_seconds", "now_plus_minutes", "now_plus_hours", "now_plus_days",
    "format_duration", "format_datetime_local",

    # --- URL ---
    "is_safe_redirect", "normalize_redirect_url",
    "get_host_from_url", "get_path_from_url",
    "build_redirect", "add_query_params", "strip_query_params",
    "join_url",
    "build_oauth_error_redirect", "build_oauth_success_redirect",

    # --- Constants ---
    "SUPPORTED_SCOPES", "DEFAULT_SCOPES", "REQUIRED_SCOPE",
    "AuditEvent", "OAuthError", "ErrorMessages", "OAuthProvider",
    "UserStatus", "SessionStatus", "TokenStatus",
    "AdminRole",
    "GrantType", "ResponseType", "TokenTypeHint",
    "HTTPStatus",
    "CookieName", "HeaderName",
    "Limits",
    "UIPage", "Endpoint",
]
