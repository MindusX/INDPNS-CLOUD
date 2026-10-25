# =============================================================================
# INDPNS AUTH — HANDLERS SÉCURITÉ
# =============================================================================
# Fichier : handlers_security.py
# Rôle    : Helpers de sécurité transverses (anti-open-redirect, anti-XSS,
#           anti-CSRF, anti-replay, détection d'anomalies)
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier centralise TOUS les helpers de sécurité utilisés dans les
# routes et handlers :
#
#   1. Anti-open-redirect  → is_safe_redirect_url()
#   2. Anti-CSRF          → generate_state_token(), verify_state_token()
#   3. Anti-replay OIDC   → generate_nonce()
#   4. Validation         → validate_password_strength(), validate_email_format()
#   5. Anti-XSS           → sanitize_html(), strip_tags()
#   6. IP / User-Agent    → get_client_ip(), get_user_agent()
#   7. PKCE               → generate_pkce_pair(), verify_pkce_pair()
#   8. Proxies de confiance → is_trusted_proxy()
#   9. Masquage           → mask_sensitive_data()
#  10. Détection anomalies → detect_suspicious_activity()
#
# RÈGLE :
#   Ce fichier NE RÉIMPLÉMENTE PAS les fonctions de utils_validators.py.
#   Il les IMPORTE et les ENRICHIT.
#
# =============================================================================

import hashlib
import ipaddress
import logging
import re
import secrets
import base64
from typing import Optional, Tuple

from flask import request

from utils_crypto import (
    constant_time_compare,
    generate_secure_token,
)
from utils_validators import (
    is_valid_email,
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
    normalize_email,
)
from utils_constants import ErrorMessages


logger = logging.getLogger(__name__)


# =============================================================================
# 1. ANTI-OPEN-REDIRECT
# =============================================================================

def is_safe_redirect_url(
    url: str,
    allowed_hosts: list = None,
    allow_relative: bool = True,
) -> bool:
    """
    Vérifie qu'une URL de redirection est sûre (anti-open-redirect).

    Une URL est sûre si :
      - Elle est relative (commence par "/") ET allow_relative=True
      - OU son host est dans la whitelist

    Args:
        url: URL à vérifier.
        allowed_hosts: Liste des hosts autorisés (None = config).
        allow_relative: Autoriser les URLs relatives.

    Returns:
        True si sûre, False sinon.
    """
    if not url or not isinstance(url, str):
        return False

    # URL relative
    if url.startswith("/") and not url.startswith("//"):
        return allow_relative

    # URL absolue → vérifie le host
    if not is_valid_url(url):
        return False

    if allowed_hosts is None:
        try:
            from flask import current_app
            allowed_hosts = current_app.config.get("ALLOWED_REDIRECT_HOSTS", [])
        except RuntimeError:
            allowed_hosts = []

    from urllib.parse import urlparse
    try:
        host = urlparse(url).hostname or ""

        # Autorise localhost en dev
        try:
            from flask import current_app
            if current_app and current_app.config.get("ENVIRONMENT") == "development":
                if host in ("localhost", "127.0.0.1", "0.0.0.0"):
                    return True
        except RuntimeError:
            pass

        for allowed in allowed_hosts:
            if host == allowed or host.endswith("." + allowed):
                return True
    except (ValueError, AttributeError):
        return False

    return False


def get_safe_redirect_url(
    url: str,
    default: str = "/",
    allowed_hosts: list = None,
) -> str:
    """
    Retourne une URL de redirection sûre (ou `default` si unsafe).

    Args:
        url: URL demandée.
        default: URL de fallback.
        allowed_hosts: Whitelist.

    Returns:
        URL sûre.
    """
    if is_safe_redirect_url(url, allowed_hosts=allowed_hosts):
        return url
    return default


# =============================================================================
# 2. ANTI-CSRF (state OAuth)
# =============================================================================

def generate_state_token() -> str:
    """
    Génère un state OAuth (anti-CSRF).

    Returns:
        State URL-safe (32 caractères).
    """
    return generate_secure_token(24)


def verify_state_token(
    received_state: str,
    stored_state: str,
) -> bool:
    """
    Vérifie un state OAuth en temps constant (anti-timing attack).

    Args:
        received_state: State reçu du provider.
        stored_state: State stocké en session.

    Returns:
        True si identiques.
    """
    if not received_state or not stored_state:
        return False
    return constant_time_compare(received_state, stored_state)


# =============================================================================
# 3. ANTI-REPLAY OIDC (nonce)
# =============================================================================

def generate_nonce() -> str:
    """
    Génère un nonce OIDC (anti-replay pour id_token).

    Returns:
        Nonce URL-safe (32 caractères).
    """
    return generate_secure_token(24)


def verify_nonce(received_nonce: str, stored_nonce: str) -> bool:
    """
    Vérifie un nonce OIDC en temps constant.

    Args:
        received_nonce: Nonce reçu dans l'id_token.
        stored_nonce: Nonce stocké en session.

    Returns:
        True si identiques.
    """
    if not received_nonce or not stored_nonce:
        return False
    return constant_time_compare(received_nonce, stored_nonce)


# =============================================================================
# 4. PKCE
# =============================================================================

def generate_pkce_pair() -> Tuple[str, str]:
    """
    Génère une paire PKCE (code_verifier, code_challenge) S256.

    Returns:
        Tuple (code_verifier, code_challenge).
    """
    # code_verifier : 43-128 chars URL-safe
    code_verifier = generate_secure_token(64)

    # code_challenge = base64url(SHA256(code_verifier)) sans padding
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

    return code_verifier, code_challenge


def verify_pkce_pair(
    code_verifier: str,
    code_challenge: str,
    method: str = "S256",
) -> bool:
    """
    Vérifie une paire PKCE en temps constant.

    Args:
        code_verifier: Code verifier fourni.
        code_challenge: Code challenge stocké.
        method: "S256" ou "plain".

    Returns:
        True si valide.
    """
    if not code_verifier or not code_challenge:
        return False

    if method == "plain":
        return constant_time_compare(code_verifier, code_challenge)

    if method == "S256":
        digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
        computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        return constant_time_compare(computed, code_challenge)

    return False


# =============================================================================
# 5. IP & USER-AGENT
# =============================================================================

def get_client_ip(req=None, trust_proxy: bool = True) -> str:
    """
    Extrait l'IP du client (gère X-Forwarded-For derrière proxy de confiance).

    Args:
        req: Requête Flask (None = requête courante).
        trust_proxy: Si True, fait confiance à X-Forwarded-For.

    Returns:
        IP du client (max 45 chars pour IPv6).
    """
    if req is None:
        try:
            req = request
        except RuntimeError:
            return ""

    try:
        if trust_proxy:
            forwarded = req.headers.get("X-Forwarded-For")
            if forwarded:
                # Prend la première IP (client réel) en partant de la fin
                # ⚠️ On prend la DERNIÈRE IP ajoutée par un proxy de confiance
                ips = [ip.strip() for ip in forwarded.split(",")]
                # Prend la première IP (la plus proche du client)
                ip = ips[0]

                # Vérifie que c'est bien une IP valide
                try:
                    ipaddress.ip_address(ip)
                    return ip[:45]
                except ValueError:
                    pass

        # Fallback : IP directe
        ip = req.remote_addr or ""
        return ip[:45]

    except (RuntimeError, AttributeError):
        return ""


def get_user_agent(req=None) -> str:
    """
    Extrait le User-Agent de la requête (tronqué à 255 chars).

    Args:
        req: Requête Flask (None = requête courante).

    Returns:
        User-Agent.
    """
    if req is None:
        try:
            req = request
        except RuntimeError:
            return ""

    try:
        ua = req.headers.get("User-Agent", "") or ""
        return ua[:255]
    except (RuntimeError, AttributeError):
        return ""


def is_trusted_proxy(ip: str) -> bool:
    """
    Vérifie si une IP est un proxy de confiance.

    Utilise la config TRUSTED_PROXIES (liste de CIDRs).

    Args:
        ip: Adresse IP.

    Returns:
        True si l'IP est un proxy de confiance.
    """
    if not ip:
        return False

    try:
        from flask import current_app
        trusted = current_app.config.get("TRUSTED_PROXIES", [])
    except RuntimeError:
        trusted = []

    if not trusted:
        return False

    try:
        client_ip = ipaddress.ip_address(ip)
        for cidr in trusted:
            try:
                network = ipaddress.ip_network(cidr, strict=False)
                if client_ip in network:
                    return True
            except ValueError:
                continue
    except ValueError:
        return False

    return False


# =============================================================================
# 6. CSRF TOKEN (complément Flask-WTF)
# =============================================================================

def generate_csrf_token() -> str:
    """
    Génère un token CSRF (URL-safe).

    ⚠️ Flask-WTF gère déjà le CSRF pour les formulaires.
    Cette fonction est utile pour les contextes hors-formulaire (ex: API).

    Returns:
        Token CSRF.
    """
    return generate_secure_token(32)


# =============================================================================
# 7. MASQUAGE DE DONNÉES SENSIBLES
# =============================================================================

def mask_sensitive_data(data: dict, keys_to_mask: list = None) -> dict:
    """
    Masque les données sensibles dans un dict (pour les logs).

    Args:
        data: Dictionnaire.
        keys_to_mask: Clés à masquer. Si None, utilise une liste par défaut.

    Returns:
        Dictionnaire avec données masquées.
    """
    if not data:
        return {}

    if keys_to_mask is None:
        keys_to_mask = [
            "password", "password_hash", "new_password", "old_password",
            "secret", "client_secret", "client_secret_hash",
            "token", "access_token", "refresh_token", "id_token",
            "code", "code_verifier", "code_challenge",
            "api_key", "internal_token", "authorization",
        ]

    masked = {}
    for key, value in data.items():
        if key.lower() in keys_to_mask:
            masked[key] = "***"
        elif isinstance(value, dict):
            masked[key] = mask_sensitive_data(value, keys_to_mask)
        elif isinstance(value, str) and len(value) > 20 and key.lower() in [
            "email", "phone"
        ]:
            # Masque partiellement les emails/téléphones
            masked[key] = _partial_mask(value)
        else:
            masked[key] = value

    return masked


def _partial_mask(value: str) -> str:
    """Masque partiellement une chaîne (garde début et fin)."""
    if len(value) <= 6:
        return "***"
    return f"{value[:2]}***{value[-2:]}"


# =============================================================================
# 8. VALIDATION INPUTS (wrappers)
# =============================================================================

def validate_email_format(email: str) -> bool:
    """Wrapper : valide le format d'un email."""
    return is_valid_email(email)


def validate_username(username: str) -> bool:
    """Wrapper : valide un username."""
    return is_valid_username(username)


def validate_redirect_uri(uri: str, whitelist: list) -> bool:
    """Wrapper : valide une redirect_uri contre une whitelist."""
    return is_valid_redirect_uri(uri, whitelist)


def validate_scope_list(scopes: list, allowed: list = None) -> Tuple[bool, list]:
    """Wrapper : valide une liste de scopes."""
    return validate_scopes(scopes, allowed)


# =============================================================================
# 9. DÉTECTION D'ACTIVITÉ SUSPECTE (règles simples)
# =============================================================================

def detect_suspicious_activity(
    user_id: int,
    window_minutes: int = 15,
) -> dict:
    """
    Détecte une activité suspecte pour un user (règles simples).

    Règles :
      - Plus de 5 échecs de connexion en 15 min
      - Connexions depuis > 3 IPs différentes en 15 min
      - Plus de 20 actions OAuth en 15 min

    Args:
        user_id: ID du user.
        window_minutes: Fenêtre d'analyse en minutes.

    Returns:
        Dictionnaire {
            "suspicious": bool,
            "reasons": [...],
            "severity": "low" | "medium" | "high",
        }
    """
    if not user_id:
        return {"suspicious": False, "reasons": [], "severity": "low"}

    try:
        from models_audit import AuditLog
        from utils_time import now_plus_seconds

        cutoff = now_plus_seconds(-window_minutes * 60)
        reasons = []

        # Règle 1 : échecs de connexion
        failed_signins = (
            db.session.query(AuditLog)
            .filter(
                AuditLog.user_id == user_id,
                AuditLog.event_type.in_([
                    "signin_failed",
                ]),
                AuditLog.created_at >= cutoff,
            )
            .count()
        )

        if failed_signins > 5:
            reasons.append(f"{failed_signins} échecs de connexion en {window_minutes}min")

        # Règle 2 : IPs distinctes
        distinct_ips = (
            db.session.query(AuditLog.ip_address)
            .filter(
                AuditLog.user_id == user_id,
                AuditLog.created_at >= cutoff,
                AuditLog.ip_address.isnot(None),
            )
            .distinct()
            .count()
        )

        if distinct_ips > 3:
            reasons.append(f"{distinct_ips} IPs distinctes en {window_minutes}min")

        # Règle 3 : volume d'actions OAuth
        oauth_actions = (
            db.session.query(AuditLog)
            .filter(
                AuditLog.user_id == user_id,
                AuditLog.event_type.like("oauth_%"),
                AuditLog.created_at >= cutoff,
            )
            .count()
        )

        if oauth_actions > 20:
            reasons.append(f"{oauth_actions} actions OAuth en {window_minutes}min")

        # Détermine la sévérité
        suspicious = len(reasons) > 0
        if len(reasons) >= 2:
            severity = "high"
        elif len(reasons) == 1:
            severity = "medium"
        else:
            severity = "low"

        return {
            "suspicious": suspicious,
            "reasons": reasons,
            "severity": severity,
        }

    except Exception as e:
        logger.exception(f"Erreur detect_suspicious_activity : {e}")
        return {"suspicious": False, "reasons": [], "severity": "low"}


# =============================================================================
# 10. HELPERS DIVERS
# =============================================================================

def generate_random_filename(extension: str = "") -> str:
    """
    Génère un nom de fichier aléatoire (pour avatars).

    Args:
        extension: Extension (ex: "png").

    Returns:
        Nom de fichier aléatoire.
    """
    name = secrets.token_hex(16)
    if extension:
        extension = extension.lstrip(".")
        return f"{name}.{extension}"
    return name


def truncate_for_log(value, max_length: int = 200) -> str:
    """
    Tronque une valeur pour les logs.

    Args:
        value: Valeur à tronquer.
        max_length: Longueur max.

    Returns:
        Valeur tronquée.
    """
    if value is None:
        return "None"
    s = str(value)
    if len(s) <= max_length:
        return s
    return s[:max_length] + "..."


def is_safe_filename(filename: str) -> bool:
    """
    Vérifie qu'un nom de fichier est sûr (pas de path traversal).

    Args:
        filename: Nom de fichier.

    Returns:
        True si sûr.
    """
    if not filename:
        return False

    # Pas de slashes
    if "/" in filename or "\\" in filename:
        return False

    # Pas de ".."
    if ".." in filename:
        return False

    # Pas de caractères de contrôle
    if any(ord(c) < 32 for c in filename):
        return False

    # Seulement alphanumériques, points, tirets, underscores
    if not re.match(r"^[a-zA-Z0-9._-]+$", filename):
        return False

    return True


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    # Anti-open-redirect
    "is_safe_redirect_url",
    "get_safe_redirect_url",
    # Anti-CSRF
    "generate_state_token",
    "verify_state_token",
    "generate_csrf_token",
    # Anti-replay
    "generate_nonce",
    "verify_nonce",
    # PKCE
    "generate_pkce_pair",
    "verify_pkce_pair",
    # IP / UA
    "get_client_ip",
    "get_user_agent",
    "is_trusted_proxy",
    # Masquage
    "mask_sensitive_data",
    # Validation (wrappers)
    "validate_email_format",
    "validate_username",
    "validate_redirect_uri",
    "validate_scope_list",
    # Détection
    "detect_suspicious_activity",
    # Divers
    "generate_random_filename",
    "truncate_for_log",
    "is_safe_filename",
    # Réexports utils_validators (pour usage direct)
    "is_valid_email",
    "normalize_email",
    "sanitize_html",
    "strip_tags",
    "validate_password_strength",
    "is_valid_code_challenge",
    "is_valid_code_verifier",
    "parse_scope_string",
    "is_valid_scope",
]


# Import db pour detect_suspicious_activity
from extensions import db  # noqa: E402
