# =============================================================================
# INDPNS AUTH — UTILITAIRES DE GÉNÉRATION DE TOKENS
# =============================================================================
# Fichier : utils_tokens.py
# Rôle    : Génération de tokens OAuth, state, PKCE, client_id/secret
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier fournit les fonctions spécialisées de génération de tokens :
#   - Token de session (cookie navigateur)
#   - Token de vérification email
#   - Token de reset password
#   - State OAuth (anti-CSRF)
#   - PKCE (code_verifier + code_challenge)
#   - client_id / client_secret pour les clients OAuth
#   - Nonce OIDC
#
# =============================================================================

import base64
import hashlib
import re
import secrets
import string
from typing import Tuple

from utils_crypto import generate_secure_token


# =============================================================================
# 1. TOKENS DE SESSION ET VÉRIFICATION
# =============================================================================

def generate_session_token() -> str:
    """
    Génère un token de session navigateur.

    Returns:
        Token URL-safe (86 caractères).
    """
    return generate_secure_token(64)


def generate_email_verification_token() -> str:
    """
    Génère un token de vérification email.

    Returns:
        Token URL-safe (64 caractères).
    """
    return generate_secure_token(48)


def generate_password_reset_token() -> str:
    """
    Génère un token de reset password.

    Returns:
        Token URL-safe (64 caractères).
    """
    return generate_secure_token(48)


def generate_authorization_code() -> str:
    """
    Génère un authorization_code OAuth 2.0.

    Returns:
        Code URL-safe (64 caractères).
    """
    return generate_secure_token(48)


def generate_refresh_token() -> str:
    """
    Génère un refresh_token OAuth 2.0.

    Returns:
        Token URL-safe (128 caractères).
    """
    return generate_secure_token(96)


# =============================================================================
# 2. STATE OAUTH (anti-CSRF)
# =============================================================================

def generate_state_token() -> str:
    """
    Génère un state OAuth (anti-CSRF).

    Returns:
        State URL-safe (32 caractères).
    """
    return generate_secure_token(24)


def verify_state_token(received_state: str, stored_state: str) -> bool:
    """
    Vérifie qu'un state OAuth correspond au state stocké en session.

    Comparaison en temps constant (anti-timing attack).

    Args:
        received_state: State reçu du provider.
        stored_state: State stocké en session avant la redirection.

    Returns:
        True si identiques, False sinon.
    """
    from utils_crypto import constant_time_compare
    return constant_time_compare(received_state, stored_state)


# =============================================================================
# 3. PKCE (Proof Key for Code Exchange)
# =============================================================================

def generate_pkce_pair() -> Tuple[str, str]:
    """
    Génère une paire PKCE (code_verifier, code_challenge).

    Méthode S256 (SHA256 puis base64url sans padding).

    Returns:
        Tuple (code_verifier, code_challenge).
    """
    # code_verifier : 43-128 caractères URL-safe
    code_verifier = generate_secure_token(64)

    # code_challenge = base64url(SHA256(code_verifier)) sans padding
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

    return code_verifier, code_challenge


def verify_pkce(
    code_verifier: str,
    code_challenge: str,
    method: str = "S256",
) -> bool:
    """
    Vérifie qu'un code_verifier correspond à un code_challenge.

    Args:
        code_verifier: Le code_verifier fourni par le client.
        code_challenge: Le code_challenge stocké avec l'authorization_code.
        method: "S256" (défaut) ou "plain".

    Returns:
        True si valide, False sinon.
    """
    if not code_verifier or not code_challenge:
        return False

    if method == "plain":
        from utils_crypto import constant_time_compare
        return constant_time_compare(code_verifier, code_challenge)

    if method == "S256":
        digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
        computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        from utils_crypto import constant_time_compare
        return constant_time_compare(computed, code_challenge)

    return False


# =============================================================================
# 4. CLIENT_ID ET CLIENT_SECRET
# =============================================================================

def generate_client_id(name: str) -> str:
    """
    Génère un client_id lisible à partir du nom du client.

    Exemple : "Mindus Data" → "mindus-data-a1b2c3d4"

    Args:
        name: Nom du client OAuth.

    Returns:
        client_id unique.
    """
    # Slug du nom
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    slug = slug[:32] or "client"

    # Suffixe aléatoire (8 caractères hex)
    suffix = secrets.token_hex(4)

    return f"{slug}-{suffix}"


def generate_client_secret() -> str:
    """
    Génère un client_secret OAuth 2.0.

    Returns:
        Secret URL-safe (64 caractères).
    """
    return generate_secure_token(48)


# =============================================================================
# 5. NONCE OIDC
# =============================================================================

def generate_nonce() -> str:
    """
    Génère un nonce OIDC (anti-replay pour id_token).

    Returns:
        Nonce URL-safe (32 caractères).
    """
    return generate_secure_token(24)


# =============================================================================
# 6. TOKENS D'INVITATION (V1+)
# =============================================================================

def generate_invitation_token() -> str:
    """
    Génère un token d'invitation (pour organisations en V2).

    Returns:
        Token URL-safe (48 caractères).
    """
    return generate_secure_token(36)


# =============================================================================
# 7. API KEYS (V2+)
# =============================================================================

API_KEY_PREFIX = "indpns_"


def generate_api_key() -> str:
    """
    Génère une API key pour les développeurs externes (V2).

    Format : "indpns_" + 48 caractères URL-safe.

    Returns:
        API key.
    """
    return f"{API_KEY_PREFIX}{generate_secure_token(36)}"


def is_valid_api_key_format(api_key: str) -> bool:
    """
    Vérifie le format d'une API key.

    Args:
        api_key: API key à valider.

    Returns:
        True si le format est valide, False sinon.
    """
    if not api_key or not isinstance(api_key, str):
        return False
    if not api_key.startswith(API_KEY_PREFIX):
        return False
    if len(api_key) < len(API_KEY_PREFIX) + 40:
        return False
    return bool(re.match(r"^indpns_[A-Za-z0-9_-]+$", api_key))


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    # Session & verification
    "generate_session_token",
    "generate_email_verification_token",
    "generate_password_reset_token",
    "generate_authorization_code",
    "generate_refresh_token",
    # State OAuth
    "generate_state_token",
    "verify_state_token",
    # PKCE
    "generate_pkce_pair",
    "verify_pkce",
    # Client credentials
    "generate_client_id",
    "generate_client_secret",
    # OIDC
    "generate_nonce",
    # Invitations
    "generate_invitation_token",
    # API keys
    "generate_api_key",
    "is_valid_api_key_format",
]
