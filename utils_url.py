# =============================================================================
# INDPNS AUTH — UTILITAIRES URL
# =============================================================================
# Fichier : utils_url.py
# Rôle    : Manipulation et validation d'URLs, redirections sécurisées
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier fournit :
#   - is_safe_redirect() : vérification anti-open-redirect
#   - normalize_redirect_url() : nettoyage d'URL
#   - build_redirect() : construction avec query params
#   - add_query_params() / strip_query_params()
#   - get_host_from_url() / get_path_from_url()
#
# =============================================================================

from typing import Dict, List, Optional
from urllib.parse import urlencode, urlparse, urlunparse, parse_qs, urljoin

from flask import current_app

from utils_validators import is_valid_url


# =============================================================================
# 1. SÉCURITÉ DES REDIRECTIONS (anti-open-redirect)
# =============================================================================

def is_safe_redirect(url: str, allowed_hosts: Optional[List[str]] = None) -> bool:
    """
    Vérifie qu'une URL de redirection est sûre (anti-open-redirect).

    Une URL est sûre si :
      - Elle est valide (http/https)
      - Son host est dans la whitelist
      - OU c'est une URL relative (commence par "/")

    Args:
        url: URL à vérifier.
        allowed_hosts: Liste des hosts autorisés. Si None, utilise
                       ALLOWED_REDIRECT_HOSTS de la config.

    Returns:
        True si sûre, False sinon.
    """
    if not url or not isinstance(url, str):
        return False

    # URL relative (ex: "/dashboard") → toujours sûre
    if url.startswith("/") and not url.startswith("//"):
        return True

    # URL absolue → vérifier le host
    if not is_valid_url(url):
        return False

    if allowed_hosts is None:
        allowed_hosts = (
            current_app.config.get("ALLOWED_REDIRECT_HOSTS", [])
            if current_app
            else []
        )

    try:
        parsed = urlparse(url)
        host = parsed.hostname or ""

        # Autorise localhost en dev
        if current_app and current_app.config.get("ENVIRONMENT") == "development":
            if host in ("localhost", "127.0.0.1", "0.0.0.0"):
                return True

        # Vérifie la whitelist
        for allowed in allowed_hosts:
            if host == allowed or host.endswith("." + allowed):
                return True

        return False
    except (ValueError, AttributeError):
        return False


# =============================================================================
# 2. NORMALISATION
# =============================================================================

def normalize_redirect_url(url: str) -> str:
    """
    Normalise une URL de redirection :
      - Supprime les espaces
      - Supprime les fragments (#...)
      - Garde les query params

    Args:
        url: URL à normaliser.

    Returns:
        URL normalisée.
    """
    if not url:
        return ""

    url = url.strip()

    try:
        parsed = urlparse(url)
        # Supprime le fragment
        normalized = urlunparse((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            parsed.query,
            "",  # fragment supprimé
        ))
        return normalized
    except (ValueError, AttributeError):
        return url


def get_host_from_url(url: str) -> str:
    """Extrait le host d'une URL."""
    if not url:
        return ""
    try:
        return urlparse(url).hostname or ""
    except (ValueError, AttributeError):
        return ""


def get_path_from_url(url: str) -> str:
    """Extrait le path d'une URL."""
    if not url:
        return ""
    try:
        return urlparse(url).path or ""
    except (ValueError, AttributeError):
        return ""


# =============================================================================
# 3. CONSTRUCTION D'URL
# =============================================================================

def build_redirect(base_url: str, params: Optional[Dict[str, str]] = None) -> str:
    """
    Construit une URL avec query params.

    Args:
        base_url: URL de base.
        params: Dict de query params à ajouter.

    Returns:
        URL complète avec query params.
    """
    if not params:
        return base_url

    # Filtre les valeurs None
    clean_params = {k: v for k, v in params.items() if v is not None}

    if not clean_params:
        return base_url

    separator = "&" if "?" in base_url else "?"
    return f"{base_url}{separator}{urlencode(clean_params)}"


def add_query_params(url: str, params: Dict[str, str]) -> str:
    """
    Ajoute des query params à une URL existante (fusionne avec les existants).

    Args:
        url: URL existante.
        params: Params à ajouter.

    Returns:
        URL avec params fusionnés.
    """
    if not url or not params:
        return url

    try:
        parsed = urlparse(url)
        existing = parse_qs(parsed.query)

        # Fusionne (les nouveaux écrasent les anciens)
        for key, value in params.items():
            if value is not None:
                existing[key] = [value]

        # Reconstruit la query string
        new_query = urlencode(existing, doseq=True)

        return urlunparse((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            new_query,
            parsed.fragment,
        ))
    except (ValueError, AttributeError):
        return url


def strip_query_params(url: str, params_to_remove: List[str]) -> str:
    """
    Supprime des query params d'une URL.

    Args:
        url: URL existante.
        params_to_remove: Liste des clés à supprimer.

    Returns:
        URL sans les params spécifiés.
    """
    if not url or not params_to_remove:
        return url

    try:
        parsed = urlparse(url)
        existing = parse_qs(parsed.query)

        for key in params_to_remove:
            existing.pop(key, None)

        new_query = urlencode(existing, doseq=True)

        return urlunparse((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            new_query,
            parsed.fragment,
        ))
    except (ValueError, AttributeError):
        return url


def join_url(base: str, path: str) -> str:
    """
    Joint une base URL et un path (gère les slashes).

    Args:
        base: URL de base (ex: "https://cloud.indpns.com").
        path: Path à ajouter (ex: "/oauth/authorize").

    Returns:
        URL jointe.
    """
    if not base:
        return path
    if not path:
        return base
    return urljoin(base.rstrip("/") + "/", path.lstrip("/"))


# =============================================================================
# 4. CONSTRUCTION D'URLS OAUTH SPÉCIFIQUES
# =============================================================================

def build_oauth_error_redirect(
    redirect_uri: str,
    error: str,
    error_description: str = "",
    state: str = "",
) -> str:
    """
    Construit une URL de redirection OAuth avec erreur (RFC 6749 §4.1.2.1).

    Args:
        redirect_uri: URI de redirection du client.
        error: Code d'erreur OAuth (ex: "invalid_request").
        error_description: Description lisible.
        state: State OAuth à renvoyer.

    Returns:
        URL complète avec params d'erreur.
    """
    params = {
        "error": error,
        "error_description": error_description or None,
        "state": state or None,
    }
    return build_redirect(redirect_uri, params)


def build_oauth_success_redirect(
    redirect_uri: str,
    code: str,
    state: str = "",
) -> str:
    """
    Construit une URL de redirection OAuth avec authorization_code.

    Args:
        redirect_uri: URI de redirection du client.
        code: Authorization code.
        state: State OAuth à renvoyer.

    Returns:
        URL complète avec code + state.
    """
    params = {
        "code": code,
        "state": state or None,
    }
    return build_redirect(redirect_uri, params)


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    # Security
    "is_safe_redirect",
    # Normalization
    "normalize_redirect_url",
    "get_host_from_url",
    "get_path_from_url",
    # Building
    "build_redirect",
    "add_query_params",
    "strip_query_params",
    "join_url",
    # OAuth specific
    "build_oauth_error_redirect",
    "build_oauth_success_redirect",
]
