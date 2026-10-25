# =============================================================================
# INDPNS AUTH — UTILITAIRES TOTP (2FA)
# =============================================================================
# Fichier : utils_totp.py
# Rôle    : Génération et vérification de codes TOTP (RFC 6238 / RFC 4226)
# Version : 1.0.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce module n'a AUCUNE dépendance externe (bibliothèque standard uniquement).
# Il est compatible avec Google Authenticator, Microsoft Authenticator, Authy,
# 1Password, Bitwarden, Aegis, etc.
#
# PARAMÈTRES (ceux que TOUTES les applications supportent) :
#   - Algorithme : SHA-1
#   - Chiffres   : 6
#   - Période    : 30 secondes
#
# SÉCURITÉ :
#   - Comparaison en temps constant (hmac.compare_digest)
#   - Fenêtre de tolérance ±1 pas (dérive d'horloge du téléphone)
#   - Anti-rejeu : un code déjà utilisé (ou plus ancien) est refusé grâce à
#     `last_used_step` (stocké en base par handlers_2fa.py)
#
# =============================================================================

import base64
import hashlib
import hmac
import secrets
import struct
import time
from typing import Optional
from urllib.parse import quote, urlencode


# =============================================================================
# CONSTANTES
# =============================================================================

TOTP_DIGITS = 6
TOTP_PERIOD = 30
TOTP_SECRET_BYTES = 20          # 160 bits (recommandation RFC 4226)
TOTP_DEFAULT_WINDOW = 1         # ±1 pas = ±30 secondes


# =============================================================================
# SECRET
# =============================================================================

def generate_secret() -> str:
    """
    Génère un secret TOTP aléatoire (base32, sans padding).

    Returns:
        Chaîne base32 de 32 caractères (A-Z, 2-7).
    """
    raw = secrets.token_bytes(TOTP_SECRET_BYTES)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def _decode_secret(secret: str) -> bytes:
    """Décode un secret base32 (tolère espaces, tirets, minuscules, padding absent)."""
    cleaned = "".join(ch for ch in (secret or "").upper() if ch.isalnum())
    if not cleaned:
        raise ValueError("Secret TOTP vide.")
    padding = "=" * ((8 - len(cleaned) % 8) % 8)
    return base64.b32decode(cleaned + padding)


def format_secret(secret: str, group: int = 4) -> str:
    """Formate un secret par blocs (ex: ABCD EFGH IJKL ...) pour la saisie manuelle."""
    cleaned = "".join(ch for ch in (secret or "").upper() if ch.isalnum())
    return " ".join(cleaned[i:i + group] for i in range(0, len(cleaned), group))


# =============================================================================
# CALCUL DES CODES
# =============================================================================

def hotp(secret: str, counter: int, digits: int = TOTP_DIGITS) -> str:
    """
    Calcule un code HOTP (RFC 4226).

    Args:
        secret: Secret base32.
        counter: Compteur (pour TOTP : nombre de pas depuis l'epoch).
        digits: Nombre de chiffres du code.

    Returns:
        Code sous forme de string (zéros initiaux conservés).
    """
    key = _decode_secret(secret)
    message = struct.pack(">Q", counter)
    digest = hmac.new(key, message, hashlib.sha1).digest()

    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF

    return str(binary % (10 ** digits)).zfill(digits)


def current_step(for_time: Optional[float] = None, period: int = TOTP_PERIOD) -> int:
    """Retourne le numéro du pas TOTP courant."""
    if for_time is None:
        for_time = time.time()
    return int(for_time // period)


def totp_at(
    secret: str,
    for_time: Optional[float] = None,
    period: int = TOTP_PERIOD,
    digits: int = TOTP_DIGITS,
) -> str:
    """Calcule le code TOTP pour un instant donné (défaut : maintenant)."""
    return hotp(secret, current_step(for_time, period), digits)


# =============================================================================
# VÉRIFICATION
# =============================================================================

def normalize_code(code: str) -> str:
    """Garde uniquement les chiffres (tolère « 123 456 » ou « 123-456 »)."""
    return "".join(ch for ch in (code or "") if ch.isdigit())


def verify_totp(
    secret: str,
    code: str,
    window: int = TOTP_DEFAULT_WINDOW,
    last_used_step: Optional[int] = None,
    for_time: Optional[float] = None,
    period: int = TOTP_PERIOD,
    digits: int = TOTP_DIGITS,
) -> Optional[int]:
    """
    Vérifie un code TOTP.

    Args:
        secret: Secret base32.
        code: Code saisi par l'utilisateur.
        window: Nombre de pas de tolérance avant/après le pas courant.
        last_used_step: Dernier pas déjà accepté (anti-rejeu). Un code dont le
            pas est <= à cette valeur est refusé.
        for_time: Instant de référence (tests). Défaut : maintenant.

    Returns:
        Le numéro du pas qui correspond (à stocker dans `last_used_step`),
        ou None si le code est invalide / déjà utilisé.
    """
    code = normalize_code(code)
    if len(code) != digits:
        return None

    try:
        now_step = current_step(for_time, period)
        matched_step = None

        # On parcourt TOUTES les positions de la fenêtre (pas de sortie
        # anticipée) pour garder un temps de réponse constant.
        for offset in range(-window, window + 1):
            step = now_step + offset
            if step < 0:
                continue
            expected = hotp(secret, step, digits)
            if hmac.compare_digest(expected, code) and matched_step is None:
                matched_step = step
    except (ValueError, TypeError):
        return None

    if matched_step is None:
        return None

    # Anti-rejeu
    if last_used_step is not None and matched_step <= last_used_step:
        return None

    return matched_step


# =============================================================================
# URI DE PROVISIONNEMENT (QR code / lien « otpauth:// »)
# =============================================================================

def provisioning_uri(
    secret: str,
    account_name: str,
    issuer: str = "Indpns Auth",
) -> str:
    """
    Construit l'URI `otpauth://` lue par les applications d'authentification.

    Args:
        secret: Secret base32.
        account_name: Identifiant affiché dans l'appli (l'email de l'utilisateur).
        issuer: Nom du service affiché dans l'appli.

    Returns:
        URI du type otpauth://totp/Issuer:email?secret=...&issuer=...
    """
    clean_secret = "".join(ch for ch in secret.upper() if ch.isalnum())
    label = f"{quote(issuer, safe='')}:{quote(account_name, safe='@')}"
    query = urlencode(
        {
            "secret": clean_secret,
            "issuer": issuer,
            "algorithm": "SHA1",
            "digits": TOTP_DIGITS,
            "period": TOTP_PERIOD,
        },
        quote_via=quote,
    )
    return f"otpauth://totp/{label}?{query}"


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    "TOTP_DIGITS",
    "TOTP_PERIOD",
    "generate_secret",
    "format_secret",
    "hotp",
    "totp_at",
    "current_step",
    "normalize_code",
    "verify_totp",
    "provisioning_uri",
]
