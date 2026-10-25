# =============================================================================
# INDPNS AUTH — HANDLERS 2FA (TOTP)
# =============================================================================
# Fichier : handlers_2fa.py
# Rôle    : Logique métier de la double authentification (activation,
#           vérification des codes, codes de secours, connexion « en attente »)
# Version : 1.0.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# FLUX DE CONNEXION AVEC 2FA :
#
#   1. L'utilisateur saisit email + mot de passe (ou revient d'un provider
#      OAuth : GitHub, Google, ...).
#   2. Si le compte a le 2FA actif → on NE connecte PAS encore : on stocke un
#      état « en attente » dans la session Flask (`tfa_pending`, 10 min) et on
#      redirige vers /signin/2fa.
#   3. L'utilisateur saisit son code (6 chiffres) ou un code de secours.
#   4. Si valide → la connexion est finalisée (routes_2fa.py).
#
# PROTECTION CONTRE LE BRUTE-FORCE :
#   Chaque code faux incrémente `user.failed_login_count` (le MÊME compteur
#   que les mots de passe faux). Au-delà de MAX_FAILED_LOGIN_ATTEMPTS, le
#   compte est verrouillé ACCOUNT_LOCKOUT_DURATION secondes — mécanisme déjà
#   présent dans le projet, réutilisé tel quel.
#
# =============================================================================

import logging
import re
import secrets
import time
from typing import List, Optional, Tuple

from flask import current_app, session

from extensions import db
from models_2fa import UserTotp
from utils_crypto import hash_token, verify_token_hash
from utils_time import utcnow
from utils_totp import (
    format_secret,
    generate_secret,
    normalize_code,
    provisioning_uri,
    verify_totp,
)


logger = logging.getLogger(__name__)


# =============================================================================
# CONSTANTES
# =============================================================================

# Clé de session : connexion en attente de validation 2FA
SESSION_KEY_PENDING = "tfa_pending"

# Durée de validité de l'étape 2FA après le mot de passe (secondes)
DEFAULT_PENDING_TTL = 600

# Codes de secours
RECOVERY_CODES_COUNT = 10
RECOVERY_CODE_LENGTH = 10                                   # sans le tiret
RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"      # sans I, O, 0, 1

# Types d'événements d'audit (texte libre, < 50 caractères)
AUDIT_2FA_ENABLED = "two_factor_enabled"
AUDIT_2FA_DISABLED = "two_factor_disabled"
AUDIT_2FA_VERIFIED = "two_factor_verified"
AUDIT_2FA_FAILED = "two_factor_failed"
AUDIT_2FA_RECOVERY_USED = "two_factor_recovery_used"
AUDIT_2FA_CODES_REGENERATED = "two_factor_codes_regenerated"


# =============================================================================
# 1. ÉTAT 2FA D'UN UTILISATEUR
# =============================================================================

def get_two_factor(user_id: int) -> Optional[UserTotp]:
    """Retourne l'enregistrement 2FA d'un utilisateur (actif ou en cours de configuration)."""
    if not user_id:
        return None
    return UserTotp.query.filter_by(user_id=user_id).first()


def user_requires_two_factor(user) -> bool:
    """True si l'utilisateur a activé le 2FA (et doit donc fournir un code à la connexion)."""
    if not user:
        return False
    record = get_two_factor(user.id)
    return bool(record and record.is_enabled)


# =============================================================================
# 2. ACTIVATION (configuration)
# =============================================================================

def begin_setup(user) -> Optional[UserTotp]:
    """
    Démarre (ou reprend) la configuration du 2FA.

    Le secret est créé une seule fois et réutilisé tant que l'activation n'est
    pas confirmée : rafraîchir la page ne change pas le QR code.

    Returns:
        L'enregistrement en cours de configuration, ou None si le 2FA est
        déjà actif.
    """
    record = get_two_factor(user.id)

    if record and record.is_enabled:
        return None

    if record is None:
        record = UserTotp(user_id=user.id, is_enabled=False)
        record.set_secret(generate_secret())
        db.session.add(record)
        db.session.commit()

    return record


def build_setup_payload(record: UserTotp, user) -> dict:
    """
    Prépare les données affichées à l'étape « scanner le QR code ».

    Returns:
        dict {secret_display, otpauth_uri, qr_svg}.
        `qr_svg` vaut None si la bibliothèque `segno` n'est pas installée :
        la page affiche alors uniquement la clé de configuration manuelle.
    """
    secret = record.get_secret()
    issuer = current_app.config.get("TWO_FACTOR_ISSUER", "Indpns Auth")
    uri = provisioning_uri(secret, user.primary_email, issuer)

    return {
        "secret_display": format_secret(secret),
        "otpauth_uri": uri,
        "qr_svg": render_qr_svg(uri),
    }


def render_qr_svg(data: str) -> Optional[str]:
    """
    Génère un QR code SVG (inline) pour `data`.

    Utilise `segno` (Python pur, sans dépendance). Si la bibliothèque est
    absente ou échoue, retourne None : le 2FA reste utilisable par saisie
    manuelle de la clé.
    """
    try:
        import segno
    except ImportError:
        logger.warning("segno non installé : QR code indisponible (saisie manuelle uniquement).")
        return None

    try:
        qr = segno.make_qr(data, error="m")      # make_qr : jamais de « Micro QR »
        colors = {"dark": "#000000", "light": "#ffffff"}

        try:
            # Sans width/height → le SVG se redimensionne via son viewBox (CSS)
            svg = qr.svg_inline(scale=1, border=2, omitsize=True, **colors)
        except TypeError:
            svg = qr.svg_inline(scale=8, border=2, **colors)

        return _ensure_svg_viewbox(svg)

    except Exception as e:
        logger.warning(f"Génération du QR code impossible : {e}")
        return None


def _ensure_svg_viewbox(svg: str) -> str:
    """
    Garantit que la balise <svg> a un viewBox (sinon le QR ne se redimensionne
    pas) : le déduit de width/height si besoin, puis retire ces deux attributs.
    """
    match = re.search(r"<svg\b[^>]*>", svg)
    if not match:
        raise ValueError("SVG invalide")

    tag = match.group(0)
    if "viewBox" in tag:
        return svg

    width = re.search(r'\bwidth="([\d.]+)"', tag)
    height = re.search(r'\bheight="([\d.]+)"', tag)
    if not (width and height):
        raise ValueError("SVG sans viewBox ni dimensions")

    new_tag = re.sub(r'\s(width|height)="[\d.]+"', "", tag)
    new_tag = new_tag.replace("<svg", f'<svg viewBox="0 0 {width.group(1)} {height.group(1)}"', 1)
    return svg.replace(tag, new_tag, 1)


def confirm_setup(user, code: str) -> Tuple[bool, Optional[List[str]]]:
    """
    Confirme l'activation du 2FA en vérifiant le premier code saisi.

    Si le code est bon : active le 2FA et génère les codes de secours.

    Returns:
        Tuple (succès, codes_de_secours_en_clair).
    """
    record = get_two_factor(user.id)
    if not record or record.is_enabled:
        return False, None

    step = verify_totp(record.get_secret(), code, last_used_step=record.last_used_step)
    if step is None:
        return False, None

    plain_codes, hashes = _generate_recovery_codes()

    record.is_enabled = True
    record.enabled_at = utcnow()
    record.last_used_step = step
    record.set_recovery_hashes(hashes)
    db.session.commit()

    return True, plain_codes


def disable_two_factor(user) -> bool:
    """Désactive le 2FA (supprime le secret et les codes de secours)."""
    record = get_two_factor(user.id)
    if not record:
        return False
    db.session.delete(record)
    db.session.commit()
    return True


# =============================================================================
# 3. CODES DE SECOURS
# =============================================================================

def _generate_recovery_codes() -> Tuple[List[str], List[str]]:
    """
    Génère un lot de codes de secours.

    Returns:
        Tuple (codes_en_clair_formatés, hash_à_stocker).
        Format affiché : XXXXX-XXXXX
    """
    plain: List[str] = []
    hashes: List[str] = []

    for _ in range(RECOVERY_CODES_COUNT):
        raw = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(RECOVERY_CODE_LENGTH))
        half = RECOVERY_CODE_LENGTH // 2
        plain.append(f"{raw[:half]}-{raw[half:]}")
        hashes.append(hash_token(raw))

    return plain, hashes


def _normalize_recovery_code(code: str) -> str:
    """Garde uniquement lettres/chiffres, en majuscules (tolère tirets et espaces)."""
    return "".join(ch for ch in (code or "").upper() if ch.isalnum())


def regenerate_recovery_codes(user) -> Optional[List[str]]:
    """Remplace tous les codes de secours par un nouveau lot. Retourne les codes en clair."""
    record = get_two_factor(user.id)
    if not record or not record.is_enabled:
        return None

    plain_codes, hashes = _generate_recovery_codes()
    record.set_recovery_hashes(hashes)
    db.session.commit()
    return plain_codes


# =============================================================================
# 4. VÉRIFICATION D'UN CODE (connexion + actions sensibles)
# =============================================================================

def verify_second_factor(user, code: str) -> Tuple[bool, str]:
    """
    Vérifie un code 2FA : code TOTP (6 chiffres) OU code de secours.

    Gère le verrouillage : un code faux incrémente le compteur d'échecs du
    compte ; au-delà du seuil, le compte est verrouillé.

    Returns:
        Tuple (ok, détail) où détail vaut :
          - "totp"          : code TOTP valide
          - "recovery"      : code de secours valide (consommé)
          - "invalid"       : code incorrect
          - "locked"        : compte verrouillé
          - "not_enabled"   : 2FA non actif pour ce compte
    """
    record = get_two_factor(user.id)
    if not record or not record.is_enabled:
        return False, "not_enabled"

    if user.is_account_locked():
        db.session.commit()  # is_account_locked() peut avoir déverrouillé un compte expiré
        return False, "locked"

    raw = (code or "").strip()
    digits = normalize_code(raw)

    # Un code TOTP = 6 chiffres (espaces / tirets tolérés). Tout le reste est
    # traité comme un code de secours.
    looks_like_totp = (
        len(digits) == 6
        and raw.replace(" ", "").replace("-", "") == digits
    )

    if looks_like_totp:
        # --- 1. Code TOTP (6 chiffres) ---
        step = verify_totp(record.get_secret(), digits, last_used_step=record.last_used_step)
        if step is not None:
            record.last_used_step = step
            user.failed_login_count = 0
            db.session.commit()
            return True, "totp"
    else:
        # --- 2. Code de secours (10 caractères alphanumériques) ---
        candidate = _normalize_recovery_code(raw)
        if len(candidate) == RECOVERY_CODE_LENGTH:
            hashes = record.get_recovery_hashes()
            matched = None
            for stored in hashes:                       # pas de sortie anticipée
                if verify_token_hash(candidate, stored) and matched is None:
                    matched = stored
            if matched is not None:
                hashes.remove(matched)
                record.set_recovery_hashes(hashes)
                user.failed_login_count = 0
                db.session.commit()
                return True, "recovery"

    # --- 3. Échec ---
    max_attempts = current_app.config.get("MAX_FAILED_LOGIN_ATTEMPTS", 5)
    lockout = current_app.config.get("ACCOUNT_LOCKOUT_DURATION", 900)
    was_locked = user.record_failed_login(max_attempts=max_attempts, lockout_seconds=lockout)
    db.session.commit()

    return False, ("locked" if was_locked else "invalid")


# =============================================================================
# 5. CONNEXION « EN ATTENTE » (entre le mot de passe et le code 2FA)
# =============================================================================

def begin_two_factor_challenge(
    user,
    provider: str = "email",
    next_url: Optional[str] = None,
    is_new_user: bool = False,
) -> None:
    """
    Mémorise (dans la session Flask) qu'un utilisateur a réussi la 1re étape
    et doit maintenant fournir son code 2FA. L'utilisateur N'EST PAS connecté.

    Args:
        user: L'utilisateur dont le mot de passe / le provider a été validé.
        provider: "email", "github", "google", "gitlab", "bitbucket".
        next_url: URL de reprise après connexion (chemin relatif sûr).
        is_new_user: Pour l'audit des connexions via provider.
    """
    from handlers_security import is_safe_redirect_url

    safe_next = next_url if (next_url and is_safe_redirect_url(next_url)) else None

    session[SESSION_KEY_PENDING] = {
        "uid": user.id,
        "provider": provider,
        "next": safe_next,
        "new": bool(is_new_user),
        "ts": int(time.time()),
    }


def get_pending_challenge() -> Optional[dict]:
    """
    Retourne l'état de connexion en attente, ou None s'il est absent / expiré.
    Un état expiré est supprimé de la session.
    """
    pending = session.get(SESSION_KEY_PENDING)
    if not isinstance(pending, dict) or not pending.get("uid"):
        return None

    ttl = current_app.config.get("TWO_FACTOR_PENDING_TTL", DEFAULT_PENDING_TTL)
    try:
        age = time.time() - int(pending.get("ts", 0))
    except (TypeError, ValueError):
        age = ttl + 1

    if age < 0 or age > ttl:
        session.pop(SESSION_KEY_PENDING, None)
        return None

    return pending


def clear_pending_challenge() -> None:
    """Supprime l'état de connexion en attente."""
    session.pop(SESSION_KEY_PENDING, None)


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    "SESSION_KEY_PENDING",
    "AUDIT_2FA_ENABLED",
    "AUDIT_2FA_DISABLED",
    "AUDIT_2FA_VERIFIED",
    "AUDIT_2FA_FAILED",
    "AUDIT_2FA_RECOVERY_USED",
    "AUDIT_2FA_CODES_REGENERATED",
    "get_two_factor",
    "user_requires_two_factor",
    "begin_setup",
    "build_setup_payload",
    "render_qr_svg",
    "confirm_setup",
    "disable_two_factor",
    "regenerate_recovery_codes",
    "verify_second_factor",
    "begin_two_factor_challenge",
    "get_pending_challenge",
    "clear_pending_challenge",
]
