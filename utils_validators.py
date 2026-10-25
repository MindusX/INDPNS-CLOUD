# =============================================================================
# INDPNS AUTH — UTILITAIRES DE VALIDATION
# =============================================================================
# Fichier : utils_validators.py
# Rôle    : Validation des entrées utilisateur (email, URL, password, scopes)
# Version : 2.0.1 (PRODUCTION — Fix import is_valid_redirect_uri + sécurité)
# Auteur  : MindusX / Indpns
# =============================================================================
#
# CORRECTIONS v2.0.1 :
#   - ⭐ CRITIQUE : Ajout de l'ALIAS `is_valid_redirect_uri`
#     → Évite le crash `cannot import name 'is_valid_redirect_uri'`
#     → Rétablit l'enregistrement des blueprints dans routes.py
#     → Compatible avec handlers_oauth.py, routes_oauth.py, etc.
#
# CORRECTIONS v2.0.0 :
#   - ⭐ SUPPRESSION TOTALE du support localhost / 127.0.0.1
#     (site en production, ne doit JAMAIS accepter localhost)
#   - ⭐ Blocage des IPs privées (RFC 1918)
#   - ⭐ Blocage des schémas dangereux (javascript:, data:, file:, etc.)
#   - ⭐ Nouvelle fonction `is_valid_redirect_uri_for_client()`
#   - ⭐ Nouvelle fonction `is_valid_https_or_custom_scheme()`
#   - ⭐ Force HTTPS en production
#   - ⭐ Meilleure validation des hostnames (RFC 1123)
#
# Ce fichier fournit toutes les fonctions de validation :
#   - Validation d'email (format RFC 5322 simplifié)
#   - Validation d'URL (http/https + custom schemes)
#   - Validation de redirect_uri (whitelist par client)
#   - Validation de scopes OAuth
#   - Validation de force de mot de passe
#   - Validation de username
#   - Sanitisation HTML (anti-XSS)
#
# =============================================================================

import html
import ipaddress
import re
from typing import List, Tuple
from urllib.parse import urlparse

from flask import current_app


# =============================================================================
# CONSTANTES
# =============================================================================

# Schémas autorisés pour les URLs web
ALLOWED_WEB_SCHEMES = {"http", "https"}

# Schémas INTERDITS (dangereux)
FORBIDDEN_SCHEMES = {
    "javascript", "data", "file", "vbscript", "about",
    "blob", "filesystem", "ws", "wss", "ftp", "ftps",
    "telnet", "ssh", "gopher", "dict", "ldap",
}

# Hosts INTERDITS (localhost + IPs loopback + link-local)
FORBIDDEN_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "127.0.0.1",
    "::1",
    "0.0.0.0",
    "169.254.169.254",  # AWS metadata
    "metadata.google.internal",  # GCP metadata
    "metadata",  # Azure metadata
}


# =============================================================================
# 1. VALIDATION D'EMAIL
# =============================================================================

# Regex RFC 5322 simplifiée (couvre 99% des cas réels)
EMAIL_REGEX = re.compile(
    r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+"
    r"@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)


def is_valid_email(email: str) -> bool:
    """
    Vérifie qu'un email est valide (format RFC 5322 simplifié).

    Args:
        email: Adresse email à valider.

    Returns:
        True si valide, False sinon.
    """
    if not email or not isinstance(email, str):
        return False
    if len(email) > 254:  # RFC 5321
        return False
    return bool(EMAIL_REGEX.match(email.strip()))


def normalize_email(email: str) -> str:
    """
    Normalise un email : strip + lowercase.

    Args:
        email: Adresse email.

    Returns:
        Email normalisé.
    """
    if not email:
        return ""
    return email.strip().lower()


# =============================================================================
# 2. VALIDATION D'URL
# =============================================================================

def is_private_or_forbidden_host(hostname: str) -> bool:
    """
    Vérifie si un hostname est privé/interdit (localhost, IP privée, etc.).

    Args:
        hostname: Nom d'hôte ou IP.

    Returns:
        True si interdit, False sinon.
    """
    if not hostname:
        return True

    host_lower = hostname.strip().lower()

    # Vérifie la liste noire (localhost, etc.)
    if host_lower in FORBIDDEN_HOSTS:
        return True

    # Vérifie les sous-domaines de localhost
    if host_lower.endswith(".localhost") or host_lower.endswith(".local"):
        return True

    # Vérifie si c'est une IP privée (RFC 1918, RFC 4193, etc.)
    try:
        ip = ipaddress.ip_address(host_lower)
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
        ):
            return True
    except ValueError:
        # Pas une IP, c'est un hostname normal → OK
        pass

    return False


def is_valid_url(url: str, require_https: bool = False) -> bool:
    """
    Vérifie qu'une URL est valide (http ou https uniquement).

    ⭐ v2.0.0 : Rejette localhost, IPs privées, et schémas dangereux.

    Args:
        url: URL à valider.
        require_https: Si True, exige le schéma https.

    Returns:
        True si valide, False sinon.
    """
    if not url or not isinstance(url, str):
        return False

    url = url.strip()
    if len(url) > 2048:
        return False

    try:
        parsed = urlparse(url)

        # Vérifie le schéma
        scheme = (parsed.scheme or "").lower()
        if not scheme:
            return False

        if scheme in FORBIDDEN_SCHEMES:
            return False

        if scheme not in ALLOWED_WEB_SCHEMES:
            return False

        # HTTPS obligatoire si demandé
        if require_https and scheme != "https":
            return False

        # Vérifie le hostname
        hostname = parsed.hostname
        if not hostname:
            return False

        # ⭐ v2.0.0 : Bloque localhost et IPs privées
        if is_private_or_forbidden_host(hostname):
            return False

        return True

    except (ValueError, AttributeError):
        return False


def is_valid_https_or_custom_scheme(url: str) -> bool:
    """
    Vérifie qu'une URL est soit HTTPS, soit un custom scheme valide.

    Utilisé pour les redirect_uris OAuth :
      - Sites web : https://monapp.com/callback
      - Apps mobiles : myapp://callback, com.example.app://oauth

    ⭐ v2.0.0 : Rejette localhost et les schémas dangereux.

    Args:
        url: URL à valider.

    Returns:
        True si valide, False sinon.
    """
    if not url or not isinstance(url, str):
        return False

    url = url.strip()
    if len(url) > 2048:
        return False

    try:
        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()

        # Schémas interdits
        if not scheme or scheme in FORBIDDEN_SCHEMES:
            return False

        # Cas 1 : https (web)
        if scheme == "https":
            hostname = parsed.hostname
            if not hostname:
                return False
            if is_private_or_forbidden_host(hostname):
                return False
            return True

        # Cas 2 : http → REFUSÉ en production
        if scheme == "http":
            return False

        # Cas 3 : custom scheme (mobile app)
        # Format : myapp://callback ou com.example.app://oauth
        # Le scheme doit être un identifiant valide (lettres, chiffres, points)
        if not re.match(r"^[a-z][a-z0-9+.-]*$", scheme):
            return False

        # Un custom scheme DOIT avoir un "path" ou "netloc" non vide
        if not (parsed.netloc or parsed.path):
            return False

        return True

    except (ValueError, AttributeError):
        return False


def is_valid_redirect_url(url: str, allowed_hosts: List[str] = None) -> bool:
    """
    Vérifie qu'une URL de redirection est valide ET dans la whitelist.

    ⭐ v2.0.0 : Rejette localhost, IPs privées.

    Args:
        url: URL de redirection.
        allowed_hosts: Liste des hosts autorisés. Si None, utilise
                       ALLOWED_REDIRECT_HOSTS de la config.

    Returns:
        True si valide et autorisée, False sinon.
    """
    # Validation de base (rejette localhost, IPs privées, etc.)
    if not is_valid_url(url, require_https=False):
        return False

    if allowed_hosts is None:
        allowed_hosts = (
            current_app.config.get("ALLOWED_REDIRECT_HOSTS", [])
            if current_app
            else []
        )

    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()

        # ⭐ v2.0.0 : Aucun bypass localhost, même en dev
        # (le site est en production, on ne veut AUCUN risque)

        # Vérifie que le host est dans la whitelist
        for allowed in allowed_hosts:
            allowed_lower = allowed.lower()
            if host == allowed_lower or host.endswith("." + allowed_lower):
                return True

        return False

    except (ValueError, AttributeError):
        return False


def is_valid_redirect_uri_for_client(
    uri: str,
    client_redirect_uris: List[str],
) -> bool:
    """
    Vérifie qu'une redirect_uri est EXACTEMENT dans la whitelist du client.

    OAuth 2.0 exige une correspondance EXACTE (pas de wildcard).
    Cette fonction accepte :
      - Les URLs HTTPS
      - Les custom schemes (myapp://callback) pour apps mobiles

    ⭐ v2.0.0 : Nouvelle fonction, plus permissive sur les schemes
                mais toujours stricte sur la correspondance exacte.

    Args:
        uri: redirect_uri fournie dans la requête.
        client_redirect_uris: Liste des URIs autorisées pour ce client.

    Returns:
        True si autorisée, False sinon.
    """
    if not uri or not client_redirect_uris:
        return False

    # Correspondance EXACTE (OAuth 2.0 spec)
    return uri in client_redirect_uris


# ⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐
# ⭐ v2.0.1 : ALIAS RÉTRO-COMPATIBLE — NE PAS SUPPRIMER ⭐
# ⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐
#
# CET ALIAS EST CRITIQUE :
#   - `handlers_oauth.py` importe `is_valid_redirect_uri` (ancien nom)
#   - Si on ne le définit pas ici → ImportError → routes.py plante
#   - Si routes.py plante → AUCUN blueprint n'est enregistré → 404 PARTOUT
#
# On garde donc les DEUX noms :
#   - `is_valid_redirect_uri_for_client` (nouveau nom, sémantique)
#   - `is_valid_redirect_uri` (ancien nom, rétro-compatibilité)
#
# ⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐⭐

def is_valid_redirect_uri(uri: str, client_redirect_uris: List[str]) -> bool:
    """
    ⭐ ALIAS RÉTRO-COMPATIBLE de `is_valid_redirect_uri_for_client`.

    Vérifie qu'une redirect_uri est EXACTEMENT dans la whitelist du client.

    Cette fonction existe pour maintenir la compatibilité avec le code
    qui importe `is_valid_redirect_uri` (nom d'origine).

    Args:
        uri: redirect_uri fournie dans la requête.
        client_redirect_uris: Liste des URIs autorisées pour ce client.

    Returns:
        True si autorisée, False sinon.
    """
    return is_valid_redirect_uri_for_client(uri, client_redirect_uris)


# =============================================================================
# 3. VALIDATION DE SCOPES OAUTH
# =============================================================================

def is_valid_scope(scope: str, allowed_scopes: List[str] = None) -> bool:
    """
    Vérifie qu'un scope est valide (présent dans la liste autorisée).

    Args:
        scope: Scope à valider.
        allowed_scopes: Liste des scopes autorisés. Si None, utilise
                        SUPPORTED_SCOPES de la config.

    Returns:
        True si valide, False sinon.
    """
    if not scope:
        return False

    if allowed_scopes is None:
        allowed_scopes = (
            list(current_app.config.get("SUPPORTED_SCOPES", {}).keys())
            if current_app
            else []
        )

    return scope in allowed_scopes


def validate_scopes(
    requested_scopes: List[str], allowed_scopes: List[str] = None
) -> Tuple[bool, List[str]]:
    """
    Valide une liste de scopes.

    Args:
        requested_scopes: Scopes demandés par le client.
        allowed_scopes: Scopes autorisés globalement.

    Returns:
        Tuple (is_valid, invalid_scopes).
    """
    if not requested_scopes:
        return True, []

    invalid = [
        s for s in requested_scopes
        if not is_valid_scope(s, allowed_scopes)
    ]
    return len(invalid) == 0, invalid


def parse_scope_string(scope_string: str) -> List[str]:
    """
    Parse une chaîne de scopes séparés par des espaces (format OAuth 2.0).

    Args:
        scope_string: "openid profile email"

    Returns:
        Liste de scopes ["openid", "profile", "email"].
    """
    if not scope_string:
        return []
    return [s.strip() for s in scope_string.split() if s.strip()]


# =============================================================================
# 4. VALIDATION DE MOT DE PASSE
# =============================================================================

def validate_password_strength(password: str) -> Tuple[bool, List[str]]:
    """
    Valide la force d'un mot de passe selon la config.

    Args:
        password: Mot de passe à valider.

    Returns:
        Tuple (is_valid, errors).
    """
    errors = []

    if not password:
        return False, ["Le mot de passe est requis."]

    cfg = current_app.config if current_app else {}
    min_length = cfg.get("PASSWORD_MIN_LENGTH", 8)
    max_length = cfg.get("PASSWORD_MAX_LENGTH", 128)

    if len(password) < min_length:
        errors.append(f"Le mot de passe doit contenir au moins {min_length} caractères.")

    if len(password) > max_length:
        errors.append(f"Le mot de passe ne doit pas dépasser {max_length} caractères.")

    if cfg.get("PASSWORD_REQUIRE_UPPERCASE", True) and not re.search(r"[A-Z]", password):
        errors.append("Le mot de passe doit contenir au moins une majuscule.")

    if cfg.get("PASSWORD_REQUIRE_LOWERCASE", True) and not re.search(r"[a-z]", password):
        errors.append("Le mot de passe doit contenir au moins une minuscule.")

    if cfg.get("PASSWORD_REQUIRE_DIGIT", True) and not re.search(r"\d", password):
        errors.append("Le mot de passe doit contenir au moins un chiffre.")

    if cfg.get("PASSWORD_REQUIRE_SPECIAL", False) and not re.search(
        r"[!@#$%^&*(),.?\":{}|<>_\-+=\[\]\\;'/`~]", password
    ):
        errors.append("Le mot de passe doit contenir au moins un caractère spécial.")

    return len(errors) == 0, errors


# =============================================================================
# 5. VALIDATION DE USERNAME
# =============================================================================

USERNAME_REGEX = re.compile(r"^[a-zA-Z0-9_-]{3,32}$")


def is_valid_username(username: str) -> bool:
    """Vérifie qu'un username est valide."""
    if not username or not isinstance(username, str):
        return False
    return bool(USERNAME_REGEX.match(username))


def generate_username_from_email(email: str) -> str:
    """Génère un username à partir d'un email."""
    if not email or "@" not in email:
        return ""
    local = email.split("@", 1)[0]
    username = re.sub(r"[^a-zA-Z0-9_-]", "_", local)
    return username[:32]


# =============================================================================
# 6. SANITISATION HTML (anti-XSS)
# =============================================================================

def sanitize_html(text: str) -> str:
    """Échappe les caractères HTML dangereux (anti-XSS)."""
    if not text:
        return ""
    return html.escape(str(text), quote=True)


def strip_tags(text: str) -> str:
    """Supprime toutes les balises HTML d'un texte."""
    if not text:
        return ""
    return re.sub(r"<[^>]+>", "", str(text))


# =============================================================================
# 7. VALIDATION DE CODE PKCE
# =============================================================================

def is_valid_code_challenge(code_challenge: str) -> bool:
    """Vérifie qu'un code_challenge PKCE est valide (RFC 7636)."""
    if not code_challenge or not isinstance(code_challenge, str):
        return False
    if not (43 <= len(code_challenge) <= 128):
        return False
    return bool(re.match(r"^[A-Za-z0-9\-._~]+$", code_challenge))


def is_valid_code_verifier(code_verifier: str) -> bool:
    """Vérifie qu'un code_verifier PKCE est valide (RFC 7636)."""
    if not code_verifier or not isinstance(code_verifier, str):
        return False
    if not (43 <= len(code_verifier) <= 128):
        return False
    return bool(re.match(r"^[A-Za-z0-9\-._~]+$", code_verifier))


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================
# ⭐ v2.0.1 : On exporte les DEUX noms pour la compatibilité
# =============================================================================

__all__ = [
    # Email
    "is_valid_email",
    "normalize_email",
    # URL
    "is_valid_url",
    "is_valid_https_or_custom_scheme",
    "is_valid_redirect_url",
    "is_valid_redirect_uri",              # ⭐ v2.0.1 : ALIAS rétro-compat
    "is_valid_redirect_uri_for_client",   # ⭐ v2.0.0 : Nouvelle fonction
    "is_private_or_forbidden_host",
    # Scopes
    "is_valid_scope",
    "validate_scopes",
    "parse_scope_string",
    # Password
    "validate_password_strength",
    # Username
    "is_valid_username",
    "generate_username_from_email",
    # Sanitization
    "sanitize_html",
    "strip_tags",
    # PKCE
    "is_valid_code_challenge",
    "is_valid_code_verifier",
]
