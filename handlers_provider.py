# =============================================================================
# INDPNS AUTH — HANDLERS PROVIDERS OAUTH EXTERNES
# =============================================================================
# Fichier : handlers_provider.py
# Rôle    : Intégration des providers OAuth externes (GitHub, Google, GitLab,
#           Bitbucket)
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier gère l'authentification via des providers OAuth EXTERNES :
#
#   1. GITHUB     → OAuth 2.0 + API REST v3
#   2. GOOGLE     → OpenID Connect
#   3. GITLAB     → OAuth 2.0 + API v4
#   4. BITBUCKET  → OAuth 2.0 + API 2.0
#
# POUR CHAQUE PROVIDER :
#   - get_*_auth_url(state)      → Construit l'URL d'autorisation
#   - exchange_*_code(code)      → Échange le code contre un access token
#   - get_*_user_info(token)     → Récupère les infos utilisateur
#
# Les tokens providers sont chiffrés (Fernet) avant stockage en DB
# via UserIdentity.set_provider_tokens().
#
# =============================================================================

import logging
from typing import Optional, Tuple
from urllib.parse import urlencode

import requests

from utils_constants import OAuthProvider


logger = logging.getLogger(__name__)

# Timeout des requêtes HTTP (secondes)
HTTP_TIMEOUT = 10


# =============================================================================
# 1. GITHUB
# =============================================================================

def get_github_auth_url(state: str, scopes: list = None) -> str:
    """
    Construit l'URL d'autorisation GitHub.

    Args:
        state: State OAuth (anti-CSRF).
        scopes: Scopes GitHub (défaut : ["user:email"]).

    Returns:
        URL complète.
    """
    from flask import current_app

    if not state:
        raise ValueError("state est obligatoire.")

    if not scopes:
        scopes = ["user:email"]

    client_id = current_app.config.get("GITHUB_CLIENT_ID", "")
    authorize_url = current_app.config.get(
        "GITHUB_AUTHORIZE_URL", "https://github.com/login/oauth/authorize"
    )
    redirect_uri = f"{current_app.config.get('BASE_URL')}/auth/github/callback"

    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": " ".join(scopes),
        "state": state,
        "allow_signup": "true",
    }

    return f"{authorize_url}?{urlencode(params)}"


def exchange_github_code(code: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Échange un code GitHub contre un access token.

    Args:
        code: Code d'autorisation GitHub.

    Returns:
        Tuple (access_token, error).
    """
    from flask import current_app

    if not code:
        return None, "Code manquant."

    try:
        url = current_app.config.get(
            "GITHUB_TOKEN_URL",
            "https://github.com/login/oauth/access_token",
        )

        response = requests.post(
            url,
            data={
                "client_id": current_app.config.get("GITHUB_CLIENT_ID"),
                "client_secret": current_app.config.get("GITHUB_CLIENT_SECRET"),
                "code": code,
            },
            headers={"Accept": "application/json"},
            timeout=HTTP_TIMEOUT,
        )

        response.raise_for_status()
        data = response.json()

        if "error" in data:
            error_msg = data.get("error_description", data["error"])
            logger.warning(f"GitHub OAuth erreur : {error_msg}")
            return None, error_msg

        access_token = data.get("access_token")
        if not access_token:
            return None, "Access token GitHub absent."

        return access_token, None

    except requests.RequestException as e:
        logger.exception(f"Erreur exchange_github_code : {e}")
        return None, "Erreur de communication avec GitHub."


def get_github_user_info(access_token: str) -> Tuple[Optional[dict], Optional[str]]:
    """
    Récupère les infos utilisateur GitHub.

    Args:
        access_token: Token d'accès GitHub.

    Returns:
        Tuple (user_info, error).
    """
    from flask import current_app

    if not access_token:
        return None, "Access token manquant."

    try:
        url = current_app.config.get(
            "GITHUB_USERINFO_URL", "https://api.github.com/user"
        )

        response = requests.get(
            url,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            timeout=HTTP_TIMEOUT,
        )
        response.raise_for_status()
        user_data = response.json()

        # Récupère l'email principal (peut ne pas être dans /user)
        email = user_data.get("email")

        if not email:
            email, _ = get_github_user_email(access_token)

        if not email:
            return None, "Impossible de récupérer l'email GitHub."

        user_info = {
            "id": user_data.get("id"),
            "login": user_data.get("login"),
            "name": user_data.get("name") or user_data.get("login"),
            "email": email,
            "avatar_url": user_data.get("avatar_url"),
            "bio": user_data.get("bio"),
            "company": user_data.get("company"),
            "location": user_data.get("location"),
            "blog": user_data.get("blog"),
            "html_url": user_data.get("html_url"),
        }

        return user_info, None

    except requests.RequestException as e:
        logger.exception(f"Erreur get_github_user_info : {e}")
        return None, "Erreur lors de la récupération des infos GitHub."


def get_github_user_email(access_token: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Récupère l'email principal GitHub (via /user/emails).

    Args:
        access_token: Token d'accès GitHub.

    Returns:
        Tuple (email, error).
    """
    from flask import current_app

    try:
        url = current_app.config.get(
            "GITHUB_EMAILS_URL", "https://api.github.com/user/emails"
        )

        response = requests.get(
            url,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/vnd.github+json",
            },
            timeout=HTTP_TIMEOUT,
        )
        response.raise_for_status()
        emails = response.json()

        # Cherche l'email primaire et vérifié
        for email_obj in emails:
            if email_obj.get("primary") and email_obj.get("verified"):
                return email_obj.get("email"), None

        # Sinon, premier email vérifié
        for email_obj in emails:
            if email_obj.get("verified"):
                return email_obj.get("email"), None

        return None, "Aucun email vérifié trouvé."

    except requests.RequestException as e:
        logger.exception(f"Erreur get_github_user_email : {e}")
        return None, "Erreur lors de la récupération de l'email GitHub."


# =============================================================================
# 2. GOOGLE
# =============================================================================

def get_google_auth_url(state: str, scopes: list = None, nonce: str = None) -> str:
    """
    Construit l'URL d'autorisation Google (OIDC).

    Args:
        state: State OAuth.
        scopes: Scopes Google (défaut : openid, email, profile).
        nonce: Nonce OIDC (anti-replay).

    Returns:
        URL complète.
    """
    from flask import current_app

    if not state:
        raise ValueError("state est obligatoire.")

    if not scopes:
        scopes = ["openid", "email", "profile"]

    client_id = current_app.config.get("GOOGLE_CLIENT_ID", "")
    authorize_url = current_app.config.get(
        "GOOGLE_AUTHORIZE_URL",
        "https://accounts.google.com/o/oauth2/v2/auth",
    )
    redirect_uri = f"{current_app.config.get('BASE_URL')}/auth/google/callback"

    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": " ".join(scopes),
        "state": state,
        "access_type": "offline",  # Pour obtenir un refresh_token
        "prompt": "consent",
    }

    if nonce:
        params["nonce"] = nonce

    return f"{authorize_url}?{urlencode(params)}"


def exchange_google_code(code: str) -> Tuple[Optional[dict], Optional[str]]:
    """
    Échange un code Google contre des tokens.

    Args:
        code: Code d'autorisation Google.

    Returns:
        Tuple (tokens_dict, error).
    """
    from flask import current_app

    if not code:
        return None, "Code manquant."

    try:
        url = current_app.config.get(
            "GOOGLE_TOKEN_URL", "https://oauth2.googleapis.com/token"
        )

        response = requests.post(
            url,
            data={
                "code": code,
                "client_id": current_app.config.get("GOOGLE_CLIENT_ID"),
                "client_secret": current_app.config.get("GOOGLE_CLIENT_SECRET"),
                "redirect_uri": f"{current_app.config.get('BASE_URL')}/auth/google/callback",
                "grant_type": "authorization_code",
            },
            timeout=HTTP_TIMEOUT,
        )

        response.raise_for_status()
        data = response.json()

        if "error" in data:
            error_msg = data.get("error_description", data["error"])
            return None, error_msg

        return {
            "access_token": data.get("access_token"),
            "refresh_token": data.get("refresh_token"),
            "expires_in": data.get("expires_in"),
            "id_token": data.get("id_token"),
            "scope": data.get("scope"),
        }, None

    except requests.RequestException as e:
        logger.exception(f"Erreur exchange_google_code : {e}")
        return None, "Erreur de communication avec Google."


def get_google_user_info(access_token: str) -> Tuple[Optional[dict], Optional[str]]:
    """
    Récupère les infos utilisateur Google.

    Args:
        access_token: Token d'accès Google.

    Returns:
        Tuple (user_info, error).
    """
    from flask import current_app

    if not access_token:
        return None, "Access token manquant."

    try:
        url = current_app.config.get(
            "GOOGLE_USERINFO_URL",
            "https://openidconnect.googleapis.com/v1/userinfo",
        )

        response = requests.get(
            url,
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=HTTP_TIMEOUT,
        )
        response.raise_for_status()
        data = response.json()

        if not data.get("email"):
            return None, "Email Google absent."

        user_info = {
            "id": data.get("sub"),
            "email": data.get("email"),
            "email_verified": data.get("email_verified", False),
            "name": data.get("name"),
            "given_name": data.get("given_name"),
            "family_name": data.get("family_name"),
            "picture": data.get("picture"),
            "locale": data.get("locale"),
        }

        return user_info, None

    except requests.RequestException as e:
        logger.exception(f"Erreur get_google_user_info : {e}")
        return None, "Erreur lors de la récupération des infos Google."


# =============================================================================
# 3. GITLAB
# =============================================================================

def get_gitlab_auth_url(state: str, scopes: list = None) -> str:
    """
    Construit l'URL d'autorisation GitLab.

    Args:
        state: State OAuth.
        scopes: Scopes GitLab (défaut : ["read_user"]).

    Returns:
        URL complète.
    """
    from flask import current_app

    if not state:
        raise ValueError("state est obligatoire.")

    if not scopes:
        scopes = ["read_user"]

    client_id = current_app.config.get("GITLAB_CLIENT_ID", "")
    authorize_url = current_app.config.get(
        "GITLAB_AUTHORIZE_URL", "https://gitlab.com/oauth/authorize"
    )
    redirect_uri = f"{current_app.config.get('BASE_URL')}/auth/gitlab/callback"

    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": " ".join(scopes),
        "state": state,
    }

    return f"{authorize_url}?{urlencode(params)}"


def exchange_gitlab_code(code: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Échange un code GitLab contre un access token.

    Args:
        code: Code d'autorisation GitLab.

    Returns:
        Tuple (access_token, error).
    """
    from flask import current_app

    if not code:
        return None, "Code manquant."

    try:
        url = current_app.config.get(
            "GITLAB_TOKEN_URL", "https://gitlab.com/oauth/token"
        )

        response = requests.post(
            url,
            data={
                "client_id": current_app.config.get("GITLAB_CLIENT_ID"),
                "client_secret": current_app.config.get("GITLAB_CLIENT_SECRET"),
                "code": code,
                "grant_type": "authorization_code",
                "redirect_uri": f"{current_app.config.get('BASE_URL')}/auth/gitlab/callback",
            },
            timeout=HTTP_TIMEOUT,
        )

        response.raise_for_status()
        data = response.json()

        if "error" in data:
            return None, data.get("error_description", data["error"])

        access_token = data.get("access_token")
        if not access_token:
            return None, "Access token GitLab absent."

        return access_token, None

    except requests.RequestException as e:
        logger.exception(f"Erreur exchange_gitlab_code : {e}")
        return None, "Erreur de communication avec GitLab."


def get_gitlab_user_info(access_token: str) -> Tuple[Optional[dict], Optional[str]]:
    """
    Récupère les infos utilisateur GitLab.

    Args:
        access_token: Token d'accès GitLab.

    Returns:
        Tuple (user_info, error).
    """
    from flask import current_app

    if not access_token:
        return None, "Access token manquant."

    try:
        url = current_app.config.get(
            "GITLAB_USERINFO_URL", "https://gitlab.com/api/v4/user"
        )

        response = requests.get(
            url,
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=HTTP_TIMEOUT,
        )
        response.raise_for_status()
        data = response.json()

        email = data.get("email") or data.get("public_email")
        if not email:
            return None, "Email GitLab absent."

        user_info = {
            "id": data.get("id"),
            "username": data.get("username"),
            "name": data.get("name"),
            "email": email,
            "avatar_url": data.get("avatar_url"),
            "web_url": data.get("web_url"),
            "bio": data.get("bio"),
            "location": data.get("location"),
        }

        return user_info, None

    except requests.RequestException as e:
        logger.exception(f"Erreur get_gitlab_user_info : {e}")
        return None, "Erreur lors de la récupération des infos GitLab."


# =============================================================================
# 4. BITBUCKET
# =============================================================================

def get_bitbucket_auth_url(state: str, scopes: list = None) -> str:
    """
    Construit l'URL d'autorisation Bitbucket.

    Args:
        state: State OAuth.
        scopes: Scopes Bitbucket (défaut : ["account", "email"]).

    Returns:
        URL complète.
    """
    from flask import current_app

    if not state:
        raise ValueError("state est obligatoire.")

    if not scopes:
        scopes = ["account", "email"]

    client_id = current_app.config.get("BITBUCKET_CLIENT_ID", "")
    authorize_url = current_app.config.get(
        "BITBUCKET_AUTHORIZE_URL",
        "https://bitbucket.org/site/oauth2/authorize",
    )

    params = {
        "client_id": client_id,
        "response_type": "code",
        "state": state,
    }

    return f"{authorize_url}?{urlencode(params)}"


def exchange_bitbucket_code(code: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Échange un code Bitbucket contre un access token.

    ⚠️ Bitbucket utilise Basic Auth pour l'échange de code.

    Args:
        code: Code d'autorisation Bitbucket.

    Returns:
        Tuple (access_token, error).
    """
    from flask import current_app
    import base64

    if not code:
        return None, "Code manquant."

    try:
        url = current_app.config.get(
            "BITBUCKET_TOKEN_URL",
            "https://bitbucket.org/site/oauth2/access_token",
        )

        client_id = current_app.config.get("BITBUCKET_CLIENT_ID")
        client_secret = current_app.config.get("BITBUCKET_CLIENT_SECRET")

        # Basic Auth
        credentials = base64.b64encode(
            f"{client_id}:{client_secret}".encode()
        ).decode()

        response = requests.post(
            url,
            data={
                "grant_type": "authorization_code",
                "code": code,
            },
            headers={
                "Authorization": f"Basic {credentials}",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            timeout=HTTP_TIMEOUT,
        )

        response.raise_for_status()
        data = response.json()

        if "error" in data:
            return None, data.get("error_description", data["error"])

        access_token = data.get("access_token")
        if not access_token:
            return None, "Access token Bitbucket absent."

        return access_token, None

    except requests.RequestException as e:
        logger.exception(f"Erreur exchange_bitbucket_code : {e}")
        return None, "Erreur de communication avec Bitbucket."


def get_bitbucket_user_info(access_token: str) -> Tuple[Optional[dict], Optional[str]]:
    """
    Récupère les infos utilisateur Bitbucket.

    Args:
        access_token: Token d'accès Bitbucket.

    Returns:
        Tuple (user_info, error).
    """
    from flask import current_app

    if not access_token:
        return None, "Access token manquant."

    try:
        # 1. Récupère le user
        user_url = current_app.config.get(
            "BITBUCKET_USERINFO_URL", "https://api.bitbucket.org/2.0/user"
        )

        response = requests.get(
            user_url,
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=HTTP_TIMEOUT,
        )
        response.raise_for_status()
        user_data = response.json()

        # 2. Récupère l'email principal
        email_url = f"{user_url}/emails"
        email_response = requests.get(
            email_url,
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=HTTP_TIMEOUT,
        )
        email_response.raise_for_status()
        emails_data = email_response.json()

        email = None
        for email_obj in emails_data.get("values", []):
            if email_obj.get("is_primary") and email_obj.get("is_confirmed"):
                email = email_obj.get("email")
                break
            if email_obj.get("is_confirmed") and not email:
                email = email_obj.get("email")

        if not email:
            return None, "Email Bitbucket absent."

        user_info = {
            "id": user_data.get("account_id") or user_data.get("uuid"),
            "username": user_data.get("username"),
            "name": user_data.get("display_name"),
            "email": email,
            "avatar_url": (
                user_data.get("links", {})
                .get("avatar", {})
                .get("href")
            ),
            "html_url": (
                user_data.get("links", {})
                .get("html", {})
                .get("href")
            ),
        }

        return user_info, None

    except requests.RequestException as e:
        logger.exception(f"Erreur get_bitbucket_user_info : {e}")
        return None, "Erreur lors de la récupération des infos Bitbucket."


# =============================================================================
# 5. DISPATCHER GÉNÉRIQUE
# =============================================================================

def get_provider_auth_url(
    provider: str, state: str, nonce: str = None
) -> Tuple[Optional[str], Optional[str]]:
    """
    Récupère l'URL d'autorisation pour un provider donné.

    Args:
        provider: "github", "google", "gitlab", "bitbucket".
        state: State OAuth.
        nonce: Nonce OIDC (Google uniquement).

    Returns:
        Tuple (url, error).
    """
    try:
        if provider == OAuthProvider.GITHUB:
            return get_github_auth_url(state), None
        elif provider == OAuthProvider.GOOGLE:
            return get_google_auth_url(state, nonce=nonce), None
        elif provider == OAuthProvider.GITLAB:
            return get_gitlab_auth_url(state), None
        elif provider == OAuthProvider.BITBUCKET:
            return get_bitbucket_auth_url(state), None
        else:
            return None, f"Provider inconnu : {provider}"
    except Exception as e:
        logger.exception(f"Erreur get_provider_auth_url ({provider}) : {e}")
        return None, str(e)


def exchange_provider_code(
    provider: str, code: str
) -> Tuple[Optional[dict], Optional[str]]:
    """
    Échange un code contre un token pour un provider donné.

    Normalise la réponse : retourne toujours un dict avec
    {"access_token": ..., "refresh_token": ..., ...}.

    Args:
        provider: Nom du provider.
        code: Code d'autorisation.

    Returns:
        Tuple (tokens_dict, error).
    """
    try:
        if provider == OAuthProvider.GITHUB:
            token, error = exchange_github_code(code)
            if error:
                return None, error
            return {"access_token": token}, None

        elif provider == OAuthProvider.GOOGLE:
            return exchange_google_code(code)

        elif provider == OAuthProvider.GITLAB:
            token, error = exchange_gitlab_code(code)
            if error:
                return None, error
            return {"access_token": token}, None

        elif provider == OAuthProvider.BITBUCKET:
            token, error = exchange_bitbucket_code(code)
            if error:
                return None, error
            return {"access_token": token}, None

        else:
            return None, f"Provider inconnu : {provider}"

    except Exception as e:
        logger.exception(f"Erreur exchange_provider_code ({provider}) : {e}")
        return None, str(e)


def get_provider_user_info(
    provider: str, access_token: str
) -> Tuple[Optional[dict], Optional[str]]:
    """
    Récupère les infos utilisateur d'un provider.

    Args:
        provider: Nom du provider.
        access_token: Token d'accès.

    Returns:
        Tuple (user_info, error).
    """
    try:
        if provider == OAuthProvider.GITHUB:
            return get_github_user_info(access_token)
        elif provider == OAuthProvider.GOOGLE:
            return get_google_user_info(access_token)
        elif provider == OAuthProvider.GITLAB:
            return get_gitlab_user_info(access_token)
        elif provider == OAuthProvider.BITBUCKET:
            return get_bitbucket_user_info(access_token)
        else:
            return None, f"Provider inconnu : {provider}"
    except Exception as e:
        logger.exception(f"Erreur get_provider_user_info ({provider}) : {e}")
        return None, str(e)


def is_provider_configured(provider: str) -> bool:
    """
    Vérifie si un provider est configuré (client_id + secret).

    Args:
        provider: Nom du provider.

    Returns:
        True si configuré, False sinon.
    """
    from flask import current_app

    config_map = {
        OAuthProvider.GITHUB: ("GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET"),
        OAuthProvider.GOOGLE: ("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET"),
        OAuthProvider.GITLAB: ("GITLAB_CLIENT_ID", "GITLAB_CLIENT_SECRET"),
        OAuthProvider.BITBUCKET: ("BITBUCKET_CLIENT_ID", "BITBUCKET_CLIENT_SECRET"),
    }

    if provider not in config_map:
        return False

    client_id_key, client_secret_key = config_map[provider]

    client_id = current_app.config.get(client_id_key)
    client_secret = current_app.config.get(client_secret_key)

    return bool(client_id and client_secret)


def get_configured_providers() -> list:
    """
    Retourne la liste des providers configurés.

    Returns:
        Liste de noms de providers.
    """
    return [
        p for p in OAuthProvider.ALL
        if is_provider_configured(p)
    ]


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    # GitHub
    "get_github_auth_url",
    "exchange_github_code",
    "get_github_user_info",
    "get_github_user_email",
    # Google
    "get_google_auth_url",
    "exchange_google_code",
    "get_google_user_info",
    # GitLab
    "get_gitlab_auth_url",
    "exchange_gitlab_code",
    "get_gitlab_user_info",
    # Bitbucket
    "get_bitbucket_auth_url",
    "exchange_bitbucket_code",
    "get_bitbucket_user_info",
    # Dispatcher
    "get_provider_auth_url",
    "exchange_provider_code",
    "get_provider_user_info",
    "is_provider_configured",
    "get_configured_providers",
]
