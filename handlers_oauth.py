# =============================================================================
# INDPNS AUTH — HANDLERS OAUTH 2.0 / OIDC
# =============================================================================
# Fichier : handlers_oauth.py
# Rôle    : Logique complète du protocole OAuth 2.0 + OpenID Connect
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier est LE CŒUR de l'application : il implémente le protocole
# OAuth 2.0 Authorization Code Flow + PKCE, ainsi que OIDC.
#
# FLUX COMPLET :
#
#   1. GET /oauth/authorize
#      → validate_authorize_request()
#      → Redirect vers /signin (si non connecté)
#      → Redirect vers /consent (si pas de consentement)
#      → create_authorization_code()
#      → Redirect vers redirect_uri?code=XXX&state=YYY
#
#   2. POST /oauth/token (grant_type=authorization_code)
#      → exchange_code_for_tokens()
#      → Retourne {access_token, refresh_token, id_token, ...}
#
#   3. POST /oauth/token (grant_type=refresh_token)
#      → refresh_tokens()
#      → Rotation du refresh + nouveau access
#
#   4. POST /oauth/revoke
#      → revoke_token_endpoint()
#
#   5. POST /oauth/introspect
#      → introspect_token_endpoint()
#      → RFC 7662
#
# DÉCISIONS APPLIQUÉES :
#   - PKCE OBLIGATOIRE pour TOUS les clients (OAuth 2.1)
#   - Code d'autorisation OPAQUE (URL-safe, hashé SHA256+pepper)
#   - /oauth/introspect RÉSERVÉ aux clients confidentiels
#
# =============================================================================

import logging
from typing import Optional, Tuple
from urllib.parse import urlparse

from extensions import db
from utils_crypto import (
    hash_token,
    verify_token_hash,
    constant_time_compare,
)
from utils_time import utcnow, now_plus_seconds, is_expired
from utils_tokens import (
    generate_authorization_code as gen_auth_code_util,
    verify_pkce,
)
from utils_validators import (
    is_valid_code_challenge,
    is_valid_code_verifier,
)
from utils_constants import (
    AuditEvent,
    OAuthError,
    ErrorMessages,
    GrantType,
    ResponseType,
    REQUIRED_SCOPE,
)


logger = logging.getLogger(__name__)


# =============================================================================
# 1. VALIDATION DE LA REQUÊTE /oauth/authorize
# =============================================================================

def validate_authorize_request(
    client_id: str,
    redirect_uri: str,
    response_type: str,
    scopes: list,
    state: str = None,
    code_challenge: str = None,
    code_challenge_method: str = None,
) -> Tuple[Optional["OAuthClient"], Optional[list], Optional[dict]]:
    """
    Valide une requête d'autorisation OAuth 2.0.

    Vérifie :
      - client_id existe et est actif
      - redirect_uri est exactement dans la whitelist du client
      - response_type == "code"
      - scopes sont tous autorisés pour le client
      - PKCE : code_challenge + code_challenge_method fournis
      - state : obligatoire (anti-CSRF)

    Args:
        client_id: Identifiant du client OAuth.
        redirect_uri: URI de redirection demandée.
        response_type: Type de réponse attendu ("code").
        scopes: Liste des scopes demandés.
        state: State OAuth (anti-CSRF).
        code_challenge: Code challenge PKCE.
        code_challenge_method: Méthode PKCE ("S256").

    Returns:
        Tuple (client, scopes_validés, error_dict).
        - Si succès : (client, scopes, None)
        - Si échec  : (None, None, {"error": "...", "error_description": "..."})
    """
    from models_oauth import OAuthClient

    # --- 1. Vérifie le client_id ---
    if not client_id:
        return None, None, _oauth_error(
            OAuthError.INVALID_REQUEST,
            "client_id manquant.",
        )

    client = (
        db.session.query(OAuthClient)
        .filter(OAuthClient.client_id == client_id)
        .first()
    )

    if not client:
        return None, None, _oauth_error(
            OAuthError.INVALID_REQUEST,
            "client_id inconnu.",
        )

    if not client.is_active:
        return None, None, _oauth_error(
            OAuthError.UNAUTHORIZED_CLIENT,
            "Ce client est désactivé.",
        )

    # --- 2. Vérifie redirect_uri ---
    if not redirect_uri:
        return None, None, _oauth_error(
            OAuthError.INVALID_REQUEST,
            "redirect_uri manquant.",
        )

    if not client.is_redirect_uri_allowed(redirect_uri):
        # ⚠️ SÉCURITÉ : on ne redirige PAS en cas de redirect_uri invalide
        # (sinon on permettrait l'open redirect)
        logger.warning(
            f"redirect_uri non autorisée : client_id={client_id} "
            f"uri={redirect_uri}"
        )
        return None, None, _oauth_error(
            OAuthError.INVALID_REQUEST,
            "redirect_uri non autorisée.",
            redirect_safe=False,
        )

    # --- 3. Vérifie response_type ---
    if response_type != ResponseType.CODE:
        return None, None, _oauth_error(
            OAuthError.UNSUPPORTED_RESPONSE_TYPE,
            f"response_type doit être '{ResponseType.CODE}'.",
        )

    # --- 4. Vérifie les scopes ---
    if not scopes:
        scopes = ["openid"]

    # "openid" obligatoire pour OIDC
    if REQUIRED_SCOPE not in scopes:
        scopes = [REQUIRED_SCOPE] + list(scopes)

    is_valid, invalid_scopes = client.validate_scopes(scopes)
    if not is_valid:
        return None, None, _oauth_error(
            OAuthError.INVALID_SCOPE,
            f"Scopes non autorisés : {', '.join(invalid_scopes)}",
        )

    # --- 5. Vérifie state (anti-CSRF) ---
    if not state:
        return None, None, _oauth_error(
            OAuthError.INVALID_REQUEST,
            "state manquant (obligatoire pour la protection CSRF).",
        )

    # --- 6. Vérifie PKCE (obligatoire pour tous les clients) ---
    if not code_challenge:
        return None, None, _oauth_error(
            OAuthError.INVALID_REQUEST,
            "code_challenge manquant (PKCE obligatoire).",
        )

    if not is_valid_code_challenge(code_challenge):
        return None, None, _oauth_error(
            OAuthError.INVALID_REQUEST,
            "code_challenge invalide (43-128 chars, [A-Za-z0-9-._~]).",
        )

    if code_challenge_method not in ("S256", "plain"):
        return None, None, _oauth_error(
            OAuthError.INVALID_REQUEST,
            "code_challenge_method doit être 'S256' ou 'plain'.",
        )

    # Recommandation OAuth 2.1 : S256 uniquement
    if code_challenge_method != "S256":
        return None, None, _oauth_error(
            OAuthError.INVALID_REQUEST,
            "Seule la méthode 'S256' est supportée.",
        )

    # --- Toutes les validations OK ---
    return client, scopes, None


# =============================================================================
# 2. CRÉATION DU CODE D'AUTORISATION
# =============================================================================

def create_authorization_code(
    user_id: int,
    client_id: int,
    redirect_uri: str,
    scopes: list,
    code_challenge: str,
    code_challenge_method: str = "S256",
) -> Tuple[Optional[str], Optional[str]]:
    """
    Crée un authorization_code OAuth 2.0.

    Étapes :
      1. Génère un code URL-safe (opaque)
      2. Hash le code (SHA256 + pepper)
      3. Stocke le hash en DB avec expiration (5 min)
      4. Retourne le code EN CLAIR (pour redirection)

    ⚠️ Le code en clair n'est JAMAIS stocké en DB.

    Args:
        user_id: ID de l'utilisateur.
        client_id: ID du client OAuth.
        redirect_uri: URI de redirection validée.
        scopes: Scopes accordés.
        code_challenge: Code challenge PKCE.
        code_challenge_method: Méthode PKCE ("S256").

    Returns:
        Tuple (code_clear, error).
    """
    from models_oauth import OAuthAuthorizationCode

    if not user_id or not client_id or not redirect_uri:
        return None, "Paramètres manquants."

    try:
        # Nettoie les anciens codes non utilisés pour ce user + client
        db.session.query(OAuthAuthorizationCode).filter(
            OAuthAuthorizationCode.user_id == user_id,
            OAuthAuthorizationCode.client_id == client_id,
            OAuthAuthorizationCode.used.is_(False),
        ).delete(synchronize_session=False)

        # Génère un nouveau code
        code_clear = gen_auth_code_util()
        code_hash_value = hash_token(code_clear)

        # Durée : 5 min
        ttl = 300
        try:
            from flask import current_app
            if current_app:
                ttl = current_app.config.get("AUTHORIZATION_CODE_TTL", ttl)
        except RuntimeError:
            pass

        auth_code = OAuthAuthorizationCode(
            code_hash=code_hash_value,
            user_id=user_id,
            client_id=client_id,
            redirect_uri=redirect_uri,
            scopes=scopes,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            expires_at=now_plus_seconds(ttl),
        )

        db.session.add(auth_code)
        db.session.commit()

        logger.info(
            f"Authorization code créé : user_id={user_id} "
            f"client_id={client_id} expires_in={ttl}s"
        )

        # Audit
        _audit(
            AuditEvent.OAUTH_AUTHORIZE,
            user_id=user_id,
            client_id=client_id,
            success=True,
            scopes=scopes,
        )

        return code_clear, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur create_authorization_code : {e}")
        return None, ErrorMessages.INTERNAL_ERROR


# =============================================================================
# 3. ÉCHANGE CODE → TOKENS
# =============================================================================

def exchange_code_for_tokens(
    code_clear: str,
    redirect_uri: str,
    client_id: str,
    client_secret: str = None,
    code_verifier: str = None,
) -> Tuple[Optional[dict], Optional[dict]]:
    """
    Échange un authorization_code contre des tokens.

    Vérifications :
      1. Le code existe et n'est pas utilisé
      2. Le code n'est pas expiré
      3. Le client_id correspond
      4. Le redirect_uri correspond à celui utilisé pour /authorize
      5. Le client_secret (si client confidentiel)
      6. PKCE : code_verifier correspond au code_challenge

    ⚠️ Si un code déjà utilisé est présenté → RÉVOCATION EN CASCADE.

    Args:
        code_clear: Code d'autorisation en clair.
        redirect_uri: URI de redirection (doit être identique).
        client_id: Identifiant du client.
        client_secret: Secret du client (obligatoire si confidentiel).
        code_verifier: Code verifier PKCE.

    Returns:
        Tuple (token_response_dict, error_dict).
        - Si succès : ({access_token, refresh_token, id_token, ...}, None)
        - Si échec  : (None, {"error": "...", "error_description": "..."})
    """
    from models_oauth import (
        OAuthClient,
        OAuthAuthorizationCode,
        OAuthToken,
    )
    from models_core import User
    from handlers_token import (
        generate_access_token,
        attach_refresh_token,
        generate_id_token,
    )

    # --- 1. Vérifie les paramètres ---
    if not code_clear:
        return None, _oauth_error(
            OAuthError.INVALID_REQUEST,
            "code manquant.",
        )

    if not redirect_uri:
        return None, _oauth_error(
            OAuthError.INVALID_REQUEST,
            "redirect_uri manquant.",
        )

    if not client_id:
        return None, _oauth_error(
            OAuthError.INVALID_REQUEST,
            "client_id manquant.",
        )

    # --- 2. Récupère le client ---
    client = (
        db.session.query(OAuthClient)
        .filter(OAuthClient.client_id == client_id)
        .first()
    )

    if not client:
        return None, _oauth_error(
            OAuthError.INVALID_CLIENT,
            "client_id inconnu.",
        )

    if not client.is_active:
        return None, _oauth_error(
            OAuthError.INVALID_CLIENT,
            "Client désactivé.",
        )

    # --- 3. Authentifie le client ---
    if client.is_confidential:
        if not client_secret:
            return None, _oauth_error(
                OAuthError.INVALID_CLIENT,
                "client_secret requis pour un client confidentiel.",
            )
        if not client.check_secret(client_secret):
            logger.warning(
                f"client_secret invalide : client_id={client_id}"
            )
            return None, _oauth_error(
                OAuthError.INVALID_CLIENT,
                "client_secret invalide.",
            )

    # --- 4. Récupère le code ---
    code_hash_value = hash_token(code_clear)

    auth_code = (
        db.session.query(OAuthAuthorizationCode)
        .filter(OAuthAuthorizationCode.code_hash == code_hash_value)
        .first()
    )

    if not auth_code:
        return None, _oauth_error(
            OAuthError.INVALID_GRANT,
            "Code d'autorisation invalide.",
        )

    # --- 5. DÉTECTION DE REJEU ---
    if auth_code.used:
        logger.warning(
            f"REJEU de code détecté : code_id={auth_code.id} "
            f"user_id={auth_code.user_id} client_id={auth_code.client_id}"
        )

        # Révoque TOUS les tokens de ce user + client
        _revoke_user_client_tokens_cascade(
            user_id=auth_code.user_id,
            client_id=auth_code.client_id,
        )

        _audit(
            AuditEvent.OAUTH_TOKEN_REUSE_DETECTED,
            user_id=auth_code.user_id,
            client_id=auth_code.client_id,
            success=False,
            error_message="Rejeu de code d'autorisation détecté",
        )

        return None, _oauth_error(
            OAuthError.INVALID_GRANT,
            "Code déjà utilisé. Tous les tokens ont été révoqués.",
        )

    # --- 6. Vérifie expiration ---
    if is_expired(auth_code.expires_at):
        return None, _oauth_error(
            OAuthError.INVALID_GRANT,
            "Code expiré.",
        )

    # --- 7. Vérifie client_id ---
    if auth_code.client_id != client.id:
        return None, _oauth_error(
            OAuthError.INVALID_GRANT,
            "Code émis pour un autre client.",
        )

    # --- 8. Vérifie redirect_uri ---
    if auth_code.redirect_uri != redirect_uri:
        return None, _oauth_error(
            OAuthError.INVALID_GRANT,
            "redirect_uri ne correspond pas à celui de l'autorisation.",
        )

    # --- 9. Vérifie PKCE ---
    if auth_code.code_challenge:
        if not code_verifier:
            return None, _oauth_error(
                OAuthError.INVALID_GRANT,
                "code_verifier manquant (PKCE).",
            )

        if not is_valid_code_verifier(code_verifier):
            return None, _oauth_error(
                OAuthError.INVALID_GRANT,
                "code_verifier invalide.",
            )

        if not verify_pkce(
            code_verifier=code_verifier,
            code_challenge=auth_code.code_challenge,
            method=auth_code.code_challenge_method or "S256",
        ):
            logger.warning(
                f"PKCE échoué : code_id={auth_code.id} user_id={auth_code.user_id}"
            )
            return None, _oauth_error(
                OAuthError.INVALID_GRANT,
                "Vérification PKCE échouée.",
            )

    # --- 10. Marque le code comme utilisé ---
    auth_code.use()
    db.session.flush()

    # --- 11. Récupère le user ---
    user = (
        db.session.query(User)
        .filter(User.id == auth_code.user_id)
        .first()
    )

    if not user:
        db.session.rollback()
        return None, _oauth_error(
            OAuthError.INVALID_GRANT,
            "Utilisateur introuvable.",
        )

    if not user.is_active:
        db.session.rollback()
        return None, _oauth_error(
            OAuthError.INVALID_GRANT,
            "Compte utilisateur désactivé.",
        )

    # --- 12. Génère les tokens ---
    scopes = list(auth_code.scopes or [])

    # Access token (JWT)
    access_jwt, oauth_token, error = generate_access_token(
        user=user,
        client=client,
        scopes=scopes,
    )

    if error:
        db.session.rollback()
        return None, _oauth_error(
            OAuthError.SERVER_ERROR,
            error,
        )

    # Refresh token (opaque)
    refresh_clear, error = attach_refresh_token(oauth_token)
    if error:
        db.session.rollback()
        return None, _oauth_error(
            OAuthError.SERVER_ERROR,
            error,
        )

    # ID token (OIDC, si scope openid)
    id_token_jwt = None
    if REQUIRED_SCOPE in scopes:
        id_token_jwt, error = generate_id_token(
            user=user,
            client=client,
            scopes=scopes,
        )
        if error:
            logger.warning(f"Erreur génération id_token : {error}")
            # Non bloquant : on continue sans id_token

    # --- 13. Commit final ---
    db.session.commit()

    logger.info(
        f"Code échangé contre tokens : user_id={user.id} "
        f"client_id={client.id} scopes={scopes}"
    )

    # --- 14. Construit la réponse ---
    ttl = 3600
    try:
        from flask import current_app
        if current_app:
            ttl = current_app.config.get("ACCESS_TOKEN_TTL", ttl)
    except RuntimeError:
        pass

    response = {
        "access_token": access_jwt,
        "token_type": "Bearer",
        "expires_in": ttl,
        "refresh_token": refresh_clear,
        "scope": " ".join(scopes),
    }

    if id_token_jwt:
        response["id_token"] = id_token_jwt

    return response, None


# =============================================================================
# 4. REFRESH TOKEN FLOW
# =============================================================================

def refresh_tokens(
    refresh_token_clear: str,
    client_id: str,
    client_secret: str = None,
) -> Tuple[Optional[dict], Optional[dict]]:
    """
    Rafraîchit un access token à partir d'un refresh token.

    ⚠️ ROTATION : un nouveau refresh token est émis à chaque utilisation.
    ⚠️ DÉTECTION DE REJEU : si un refresh déjà roté est présenté → révocation.

    Args:
        refresh_token_clear: Refresh token en clair.
        client_id: Identifiant du client.
        client_secret: Secret du client (obligatoire si confidentiel).

    Returns:
        Tuple (token_response_dict, error_dict).
    """
    from models_oauth import OAuthClient
    from models_core import User
    from handlers_token import (
        find_token_by_refresh,
        rotate_refresh_token,
        detect_refresh_reuse,
    )

    # --- 1. Vérifie les paramètres ---
    if not refresh_token_clear:
        return None, _oauth_error(
            OAuthError.INVALID_REQUEST,
            "refresh_token manquant.",
        )

    if not client_id:
        return None, _oauth_error(
            OAuthError.INVALID_REQUEST,
            "client_id manquant.",
        )

    # --- 2. Récupère et authentifie le client ---
    client = (
        db.session.query(OAuthClient)
        .filter(OAuthClient.client_id == client_id)
        .first()
    )

    if not client or not client.is_active:
        return None, _oauth_error(
            OAuthError.INVALID_CLIENT,
            "client_id inconnu ou inactif.",
        )

    if client.is_confidential:
        if not client_secret:
            return None, _oauth_error(
                OAuthError.INVALID_CLIENT,
                "client_secret requis.",
            )
        if not client.check_secret(client_secret):
            return None, _oauth_error(
                OAuthError.INVALID_CLIENT,
                "client_secret invalide.",
            )

    # --- 3. Détection de rejeu ---
    is_reuse, reused_token, error = detect_refresh_reuse(refresh_token_clear)
    if is_reuse:
        return None, _oauth_error(
            OAuthError.INVALID_GRANT,
            error or "Rejeu de refresh token détecté.",
        )

    # --- 4. Récupère le token ---
    token = find_token_by_refresh(refresh_token_clear)

    if not token:
        return None, _oauth_error(
            OAuthError.INVALID_GRANT,
            "Refresh token invalide.",
        )

    if not token.is_refresh_valid():
        return None, _oauth_error(
            OAuthError.INVALID_GRANT,
            "Refresh token expiré ou révoqué.",
        )

    if token.client_id != client.id:
        return None, _oauth_error(
            OAuthError.INVALID_GRANT,
            "Refresh token émis pour un autre client.",
        )

    # --- 5. Récupère le user ---
    user = (
        db.session.query(User)
        .filter(User.id == token.user_id)
        .first()
    )

    if not user or not user.is_active:
        return None, _oauth_error(
            OAuthError.INVALID_GRANT,
            "Utilisateur introuvable ou inactif.",
        )

    # --- 6. Rotation ---
    new_access, new_refresh, new_token, error = rotate_refresh_token(
        old_token=token,
        user=user,
        client=client,
    )

    if error:
        return None, _oauth_error(
            OAuthError.SERVER_ERROR,
            error,
        )

    # --- 7. Réponse ---
    ttl = 3600
    try:
        from flask import current_app
        if current_app:
            ttl = current_app.config.get("ACCESS_TOKEN_TTL", ttl)
    except RuntimeError:
        pass

    response = {
        "access_token": new_access,
        "token_type": "Bearer",
        "expires_in": ttl,
        "refresh_token": new_refresh,
        "scope": " ".join(list(new_token.scopes or [])),
    }

    return response, None


# =============================================================================
# 5. REVOKE TOKEN (RFC 7009)
# =============================================================================

def revoke_token_endpoint(
    token_clear: str,
    client_id: str,
    client_secret: str = None,
    token_type_hint: str = None,
) -> Tuple[bool, Optional[dict]]:
    """
    Révoque un token (RFC 7009).

    ⚠️ Retourne TOUJOURS 200 même si le token n'existe pas (anti-énumération).

    Args:
        token_clear: Token à révoquer (access OU refresh).
        client_id: Identifiant du client.
        client_secret: Secret du client.
        token_type_hint: "access_token" ou "refresh_token" (optionnel).

    Returns:
        Tuple (success, error_dict).
    """
    from models_oauth import OAuthClient
    from handlers_token import (
        find_token_by_access,
        find_token_by_refresh,
        revoke_token,
    )

    # --- Vérifie le client (mais retourne 200 même si erreur) ---
    try:
        if not client_id:
            return True, None

        client = (
            db.session.query(OAuthClient)
            .filter(OAuthClient.client_id == client_id)
            .first()
        )

        if not client or not client.is_active:
            return True, None

        if client.is_confidential:
            if not client_secret or not client.check_secret(client_secret):
                return True, None

        # --- Cherche le token ---
        if not token_clear:
            return True, None

        token = None

        # Essaie selon le hint
        if token_type_hint == "refresh_token":
            token = find_token_by_refresh(token_clear)
        elif token_type_hint == "access_token":
            token = find_token_by_access(token_clear)
        else:
            # Essaie les deux
            token = find_token_by_refresh(token_clear)
            if not token:
                token = find_token_by_access(token_clear)

        if not token:
            # Token inconnu → retourne 200 quand même
            return True, None

        # Vérifie que le token appartient bien au client
        if token.client_id != client.id:
            logger.warning(
                f"Tentative de révocation d'un token d'un autre client : "
                f"token_client={token.client_id} request_client={client.id}"
            )
            return True, None

        # Révoque
        revoke_token(token)
        return True, None

    except Exception as e:
        logger.exception(f"Erreur revoke_token_endpoint : {e}")
        # Toujours 200 (RFC 7009)
        return True, None


# =============================================================================
# 6. INTROSPECT TOKEN (RFC 7662)
# =============================================================================

def introspect_token_endpoint(
    token_clear: str,
    client_id: str,
    client_secret: str = None,
    token_type_hint: str = None,
) -> Tuple[Optional[dict], Optional[dict]]:
    """
    Introspecte un token (RFC 7662).

    ⚠️ Réservé aux clients CONFIDENTIELS (le cahier des charges le précise).

    Args:
        token_clear: Token à introspecter.
        client_id: Identifiant du client.
        client_secret: Secret du client (OBLIGATOIRE).
        token_type_hint: Type de token (optionnel).

    Returns:
        Tuple (response_dict, error_dict).
        - Si actif : ({"active": True, "sub": "...", ...}, None)
        - Si inactif : ({"active": False}, None)
    """
    from models_oauth import OAuthClient
    from models_core import User
    from handlers_token import (
        find_token_by_access,
        find_token_by_refresh,
        decode_access_token,
    )

    # --- 1. Authentifie le client ---
    if not client_id:
        return None, _oauth_error(
            OAuthError.INVALID_CLIENT,
            "client_id manquant.",
        )

    client = (
        db.session.query(OAuthClient)
        .filter(OAuthClient.client_id == client_id)
        .first()
    )

    if not client or not client.is_active:
        return None, _oauth_error(
            OAuthError.INVALID_CLIENT,
            "client_id inconnu ou inactif.",
        )

    # ⚠️ Introspection réservée aux clients confidentiels
    if not client.is_confidential:
        return None, _oauth_error(
            OAuthError.UNAUTHORIZED_CLIENT,
            "L'introspection est réservée aux clients confidentiels.",
        )

    if not client_secret or not client.check_secret(client_secret):
        return None, _oauth_error(
            OAuthError.INVALID_CLIENT,
            "client_secret invalide.",
        )

    # --- 2. Vérifie le token ---
    if not token_clear:
        return {"active": False}, None

    # Cherche le token (access ou refresh)
    token = None

    if token_type_hint == "refresh_token":
        token = find_token_by_refresh(token_clear)
    elif token_type_hint == "access_token":
        token = find_token_by_access(token_clear)
    else:
        token = find_token_by_access(token_clear)
        if not token:
            token = find_token_by_refresh(token_clear)

    if not token:
        return {"active": False}, None

    # Vérifie que le token appartient au client
    if token.client_id != client.id:
        return {"active": False}, None

    # Détermine si c'est un access ou refresh
    is_access = (
        token.access_token_hash
        and verify_token_hash(token_clear, token.access_token_hash)
    )
    is_refresh = (
        token.refresh_token_hash
        and verify_token_hash(token_clear, token.refresh_token_hash)
    )

    # Vérifie la validité
    if is_access:
        if not token.is_access_valid():
            return {"active": False}, None
    elif is_refresh:
        if not token.is_refresh_valid():
            return {"active": False}, None
    else:
        return {"active": False}, None

    # --- 3. Construit la réponse ---
    user = (
        db.session.query(User)
        .filter(User.id == token.user_id)
        .first()
    )

    response = {
        "active": True,
        "client_id": client.client_id,
        "token_type": "access_token" if is_access else "refresh_token",
        "scope": " ".join(list(token.scopes or [])),
        "sub": str(token.user_id),
        "exp": (
            int(token.access_expires_at.timestamp())
            if is_access and token.access_expires_at
            else int(token.refresh_expires_at.timestamp())
            if token.refresh_expires_at
            else None
        ),
        "iat": int(token.created_at.timestamp()) if token.created_at else None,
    }

    if user:
        response["username"] = user.username
        response["email"] = user.primary_email

    return response, None


# =============================================================================
# 7. HELPERS INTERNES
# =============================================================================

def _oauth_error(
    error: str,
    description: str,
    redirect_safe: bool = True,
) -> dict:
    """
    Construit un dictionnaire d'erreur OAuth standardisé.

    Args:
        error: Code d'erreur (OAuthError.*).
        description: Description lisible.
        redirect_safe: True si on peut rediriger vers redirect_uri.

    Returns:
        Dictionnaire {"error": ..., "error_description": ..., "redirect_safe": ...}.
    """
    return {
        "error": error,
        "error_description": description,
        "redirect_safe": redirect_safe,
    }


def _revoke_user_client_tokens_cascade(user_id: int, client_id: int) -> None:
    """
    Révoque TOUS les tokens (access + refresh) d'un user pour un client.

    Appelé lors d'un rejeu de code d'autorisation.

    Args:
        user_id: ID du user.
        client_id: ID du client.
    """
    from handlers_token import revoke_user_client_tokens

    try:
        count = revoke_user_client_tokens(user_id, client_id)
        logger.warning(
            f"Révocation cascade suite à rejeu : user_id={user_id} "
            f"client_id={client_id} count={count}"
        )
    except Exception as e:
        logger.exception(f"Erreur _revoke_user_client_tokens_cascade : {e}")


def _audit(event_type: str, user_id: int = None, **kwargs) -> None:
    """Helper interne d'audit (non bloquant)."""
    try:
        from models_audit import AuditLog

        client_id = kwargs.pop("client_id", None)
        ip_address = kwargs.pop("ip_address", None)
        user_agent = kwargs.pop("user_agent", None)
        success = kwargs.pop("success", True)
        error_message = kwargs.pop("error_message", None)

        AuditLog.log(
            event_type=event_type,
            user_id=user_id,
            client_id=client_id,
            ip_address=ip_address,
            user_agent=user_agent,
            success=success,
            error_message=error_message,
            **kwargs,
        )
        db.session.commit()

    except Exception as e:
        logger.exception(f"Erreur _audit (non bloquant) : {e}")
        try:
            db.session.rollback()
        except Exception:
            pass


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    # Authorize
    "validate_authorize_request",
    "create_authorization_code",
    # Token
    "exchange_code_for_tokens",
    "refresh_tokens",
    # Revoke
    "revoke_token_endpoint",
    # Introspect
    "introspect_token_endpoint",
]
