# =============================================================================
# INDPNS AUTH — UTILITAIRES CRYPTOGRAPHIQUES
# =============================================================================
# Fichier : utils_crypto.py
# Rôle    : Hachage, chiffrement, génération de tokens
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier fournit toutes les primitives cryptographiques de l'application :
#   - Hachage de mots de passe (bcrypt cost 12)
#   - Hachage de tokens (SHA256 + pepper)
#   - Chiffrement symétrique (Fernet)
#   - Génération de tokens aléatoires sécurisés
#   - Comparaison en temps constant (anti-timing attack)
#
# DÉCISIONS APPLIQUÉES :
#   - hash_token = SHA256(token + SECRET_KEY) — pepper via SECRET_KEY
#   - generate_secure_token = secrets.token_urlsafe(64) — URL-safe
#
# =============================================================================

import hashlib
import hmac
import secrets
import string

import bcrypt
from cryptography.fernet import Fernet, InvalidToken
from flask import current_app


# =============================================================================
# 1. HACHAGE DE MOTS DE PASSE (bcrypt)
# =============================================================================

def hash_password(password: str) -> str:
    """
    Hache un mot de passe avec bcrypt.

    Args:
        password: Mot de passe en clair.

    Returns:
        Hash bcrypt sous forme de string (60 caractères).

    Raises:
        ValueError: Si le mot de passe est vide.
    """
    if not password:
        raise ValueError("Le mot de passe ne peut pas être vide.")

    # Récupère le coût depuis la config (défaut 12)
    cost = current_app.config.get("BCRYPT_COST", 12) if current_app else 12

    # Encode en bytes
    password_bytes = password.encode("utf-8")

    # Génère le sel + hash
    salt = bcrypt.gensalt(rounds=cost)
    hashed = bcrypt.hashpw(password_bytes, salt)

    return hashed.decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    """
    Vérifie qu'un mot de passe correspond à un hash bcrypt.

    Args:
        password: Mot de passe en clair.
        password_hash: Hash bcrypt stocké en DB.

    Returns:
        True si le mot de passe correspond, False sinon.
    """
    if not password or not password_hash:
        return False

    try:
        password_bytes = password.encode("utf-8")
        hash_bytes = password_hash.encode("utf-8")
        return bcrypt.checkpw(password_bytes, hash_bytes)
    except (ValueError, TypeError):
        return False


# =============================================================================
# 2. HACHAGE DE TOKENS (SHA256 + pepper)
# =============================================================================

def hash_token(token: str) -> str:
    """
    Hache un token avec SHA256 + pepper (SECRET_KEY).

    POURQUOI UN PEPPER ?
        Sans pepper, un attaquant qui obtient la DB peut rejouer les tokens
        (les hash SHA256 des tokens OAuth sont déterministes).
        Avec pepper, il lui faut AUSSI le SECRET_KEY pour rejouer.

    Args:
        token: Token en clair (access, refresh, session, code, etc.).

    Returns:
        Hash SHA256 hexadécimal (64 caractères).

    Raises:
        ValueError: Si le token est vide.
    """
    if not token:
        raise ValueError("Le token ne peut pas être vide.")

    # Récupère le pepper (SECRET_KEY)
    pepper = ""
    if current_app:
        pepper = current_app.config.get("SECRET_KEY", "") or ""

    # SHA256(token + pepper)
    data = (token + pepper).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def verify_token_hash(token: str, token_hash: str) -> bool:
    """
    Vérifie qu'un token correspond à un hash.

    Comparaison en temps constant (anti-timing attack).

    Args:
        token: Token en clair.
        token_hash: Hash stocké en DB.

    Returns:
        True si le token correspond, False sinon.
    """
    if not token or not token_hash:
        return False

    try:
        computed = hash_token(token)
        return hmac.compare_digest(computed, token_hash)
    except (ValueError, TypeError):
        return False


# =============================================================================
# 3. CHIFFREMENT SYMÉTRIQUE (Fernet)
# =============================================================================

def _get_fernet() -> Fernet:
    """
    Récupère une instance Fernet configurée avec FERNET_KEY.

    Returns:
        Instance Fernet prête à chiffrer/déchiffrer.

    Raises:
        ValueError: Si FERNET_KEY n'est pas définie.
    """
    key = current_app.config.get("FERNET_KEY") if current_app else None
    if not key:
        raise ValueError(
            "FERNET_KEY n'est pas définie. "
            "Générez-la avec : python -c \"from cryptography.fernet import Fernet; "
            "print(Fernet.generate_key().decode())\""
        )
    return Fernet(key.encode("utf-8") if isinstance(key, str) else key)


def encrypt(plaintext: str) -> str:
    """
    Chiffre une chaîne avec Fernet (AES-128 en CBC + HMAC).

    Args:
        plaintext: Chaîne en clair.

    Returns:
        Chaîne chiffrée encodée en base64 URL-safe.

    Raises:
        ValueError: Si FERNET_KEY n'est pas définie.
    """
    if plaintext is None:
        return None
    fernet = _get_fernet()
    return fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt(ciphertext: str) -> str:
    """
    Déchiffre une chaîne chiffrée avec Fernet.

    Args:
        ciphertext: Chaîne chiffrée (base64 URL-safe).

    Returns:
        Chaîne en clair.

    Raises:
        ValueError: Si le ciphertext est invalide ou si FERNET_KEY est absente.
    """
    if ciphertext is None:
        return None
    try:
        fernet = _get_fernet()
        return fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        raise ValueError("Token de chiffrement invalide ou corrompu.")
    except Exception as e:
        raise ValueError(f"Erreur de déchiffrement : {e}")


def generate_fernet_key() -> str:
    """
    Génère une nouvelle clé Fernet (à coller dans .env).

    Returns:
        Clé Fernet encodée en base64 (44 caractères).
    """
    return Fernet.generate_key().decode("utf-8")


# =============================================================================
# 4. GÉNÉRATION DE TOKENS ALÉATOIRES
# =============================================================================

def generate_secure_token(length: int = 64) -> str:
    """
    Génère un token aléatoire cryptographiquement sûr (URL-safe).

    Utilise secrets.token_urlsafe() qui produit une chaîne URL-safe
    (caractères A-Z, a-z, 0-9, -, _) — compatible avec les query params OAuth.

    Args:
        length: Nombre d'octets d'entropie (défaut 64 → ~86 caractères).

    Returns:
        Token URL-safe.
    """
    return secrets.token_urlsafe(length)


def generate_hex_token(length: int = 32) -> str:
    """
    Génère un token aléatoire en hexadécimal.

    Args:
        length: Nombre d'octets (défaut 32 → 64 caractères hex).

    Returns:
        Token hexadécimal.
    """
    return secrets.token_hex(length)


def generate_numeric_code(length: int = 6) -> str:
    """
    Génère un code numérique (pour 2FA, vérification SMS, etc.).

    Args:
        length: Nombre de chiffres.

    Returns:
        Code numérique sous forme de string (zéros initiaux conservés).
    """
    return "".join(secrets.choice(string.digits) for _ in range(length))


def generate_alphanumeric_code(length: int = 8) -> str:
    """
    Génère un code alphanumérique (pour codes de secours, etc.).

    Args:
        length: Nombre de caractères.

    Returns:
        Code alphanumérique en majuscules.
    """
    alphabet = string.ascii_uppercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


# =============================================================================
# 5. COMPARAISON EN TEMPS CONSTANT
# =============================================================================

def constant_time_compare(a: str, b: str) -> bool:
    """
    Compare deux chaînes en temps constant (anti-timing attack).

    Args:
        a: Première chaîne.
        b: Deuxième chaîne.

    Returns:
        True si égales, False sinon.
    """
    if a is None or b is None:
        return False
    return hmac.compare_digest(str(a), str(b))


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    # Passwords
    "hash_password",
    "verify_password",
    # Tokens hashing
    "hash_token",
    "verify_token_hash",
    # Encryption
    "encrypt",
    "decrypt",
    "generate_fernet_key",
    # Token generation
    "generate_secure_token",
    "generate_hex_token",
    "generate_numeric_code",
    "generate_alphanumeric_code",
    # Comparison
    "constant_time_compare",
]
