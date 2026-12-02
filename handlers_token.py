# =============================================================================
# INDPNS AUTH — HANDLERS TOKEN (Access, Refresh, ID tokens)
# =============================================================================
# Fichier : handlers_token.py
# Rôle    : Génération, validation et rotation des tokens OAuth 2.0 / OIDC
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier gère TOUS les tokens OAuth 2.0 + OIDC :
#
#   1. ACCESS TOKEN  → JWT signé RS256, durée 1h
#                      Contient : sub, aud, iss, exp, iat, jti, scopes
#                      Stocké hashé (SHA256+pepper) en DB pour révocation
#
#   2. REFRESH TOKEN → Opaque (URL-safe), durée 90j
#                      Stocké hashé (SHA256+pepper) en DB
#                      Rotation à chaque utilisation
#
#   3. ID TOKEN      → JWT signé RS256 (OIDC), durée 1h
#                      Contient les claims user selon les scopes
#                      Inclut nonce si fourni (anti-replay)
#
# SÉCURITÉ :
#   - Access tokens : JWT signés RS256 avec kid
#   - Refresh tokens : opaques, haute entropie, hashés
#   - Rotation refresh : nouveau refresh à chaque utilisation
#   - Détection de rejeu : un refresh déjà roté → révocation en cascade
#   - JWKS : la clé publique est exposée via /.well-known/jwks.json
#
# =============================================================================

import logging
import uuid
from datetime import datetime
from typing import Optional, Tuple

import jwt as pyjwt

from extensions import db
from utils_crypto import hash_token, verify_token_hash
from utils_time import (
    utcnow,
    now_plus_seconds,
    seconds_until,
    is_expired,
)
from utils_tokens import generate_refresh_token as gen_refresh_token_util
from utils_constants import AuditEvent, ErrorMessages


logger = logging.getLogger(__name__)


# =============================================================================
# 1. ACCESS TOKEN (JWT RS256)
# =============================================================================

def generate_access_token(
    user: "User",
    client: "OAuthClient",
    scopes: list,
    signing_key: "SigningKey" = None,
) -> Tuple[Optional[str], Optional["OAuthToken"], Optional[str]]:
    """
    Génère un access token JWT (RS256) et crée l'enregistrement OAuthToken.

    ⚠️ La fonction commit le token en DB.

    Args:
        user: L'utilisateur.
        client: Le client OAuth.
        scopes: Liste des scopes accordés.
        signing_key: Clé de signature (optionnel, utilise l'active).

    Returns:
        Tuple (jwt_token, oauth_token, error).
    """
    from models_oauth import OAuthToken
    from handlers_signing_key import get_or_create_signing_key

    if not user or not client:
        return None, None, "User ou client manquant."

    if not scopes:
        scopes = ["openid"]

    try:
        # Récupère la clé de signature active
        if signing_key is None:
            signing_key = get_or_create_signing_key()

        # Durée de l'access token
        ttl = 3600  # 1h par défaut
        try:
            from flask import current_app
            if current_app:
                ttl = current_app.config.get("ACCESS_TOKEN_TTL", ttl)
        except RuntimeError:
            pass

        # Timestamps
        now = utcnow()
        expires_at = now_plus_seconds(ttl)
        jti = str(uuid.uuid4())  # JWT ID unique

        # Payload JWT
        payload = {
            "sub": str(user.id),              # Subject
            "aud": client.client_id,          # Audience
            "iss": _get_issuer(),             # Issuer
            "exp": int(expires_at.timestamp()),
            "iat": int(now.timestamp()),
            "nbf": int(now.timestamp()),
            "jti": jti,                       # JWT ID
            "scope": " ".join(scopes),        # Scopes OAuth
            "client_id": client.client_id,
        }

        # Signe le JWT
        from handlers_signing_key import get_private_key_pem
        private_pem = get_private_key_pem(signing_key)

        jwt_token = pyjwt.encode(
            payload,
            private_pem,
            algorithm="RS256",
            headers={
                "kid": signing_key.kid,
                "typ": "at+jwt",  # Type : access token JWT (RFC 9068)
            },
        )

        # Hash le JWT complet pour stockage en DB
        access_hash = hash_token(jwt_token)

        # Crée l'enregistrement OAuthToken
        oauth_token = OAuthToken(
            access_token_hash=access_hash,
            user_id=user.id,
            client_id=client.id,
            scopes=scopes,
            access_expires_at=expires_at,
            user_agent=_get_user_agent(),
            ip_address=_get_ip(),
        )

        db.session.add(oauth_token)
        db.session.commit()

        logger.info(
            f"Access token généré : user_id={user.id} client_id={client.id} "
            f"jti={jti} expires_at={expires_at}"
        )

        # Audit
        _audit(
            AuditEvent.OAUTH_TOKEN_ISSUED,
            user_id=user.id,
            client_id=client.id,
            success=True,
            scopes=scopes,
            jti=jti,
        )

        return jwt_token, oauth_token, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur generate_access_token : {e}")
        return None, None, ErrorMessages.INTERNAL_ERROR


# =============================================================================
# 2. REFRESH TOKEN (opaque)
# =============================================================================

def generate_refresh_token() -> str:
    """
    Génère un refresh token opaque (URL-safe).

    Returns:
        Token en clair (à stocker hashé en DB).
    """
    return gen_refresh_token_util()


def attach_refresh_token(
    oauth_token: "OAuthToken",
    refresh_token_clear: str = None,
) -> Tuple[Optional[str], Optional[str]]:
    """
    Attache un refresh token à un OAuthToken existant.

    Args:
        oauth_token: L'OAuthToken à compléter.
        refresh_token_clear: Refresh token en clair (généré si None).

    Returns:
        Tuple (refresh_token_clear, error).
    """
    if not oauth_token:
        return None, "OAuthToken manquant."

    try:
        if refresh_token_clear is None:
            refresh_token_clear = generate_refresh_token()

        # Hash le refresh
        oauth_token.refresh_token_hash = hash_token(refresh_token_clear)

        # Durée : 90 jours
        ttl = 90 * 24 * 3600
        try:
            from flask import current_app
            if current_app:
                ttl = current_app.config.get("REFRESH_TOKEN_TTL", ttl)
        except RuntimeError:
            pass

        oauth_token.refresh_expires_at = now_plus_seconds(ttl)

        db.session.commit()

        logger.info(
            f"Refresh token attaché : oauth_token_id={oauth_token.id}"
        )

        return refresh_token_clear, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur attach_refresh_token : {e}")
        return None, ErrorMessages.INTERNAL_ERROR


# =============================================================================
# 3. ID TOKEN (OIDC)
# =============================================================================

def generate_id_token(
    user: "User",
    client: "OAuthClient",
    scopes: list,
    nonce: str = None,
    signing_key: "SigningKey" = None,
) -> Tuple[Optional[str], Optional[str]]:
    """
    Génère un id_token OIDC (JWT RS256).

    L'id_token contient les claims user selon les scopes demandés.

    Args:
        user: L'utilisateur.
        client: Le client OAuth.
        scopes: Liste des scopes accordés.
        nonce: Nonce OIDC (optionnel, anti-replay).
        signing_key: Clé de signature (optionnel).

    Returns:
        Tuple (jwt_token, error).
    """
    from handlers_signing_key import get_or_create_signing_key

    if not user or not client:
        return None, "User ou client manquant."

    try:
        if signing_key is None:
            signing_key = get_or_create_signing_key()

        # Durée de l'id_token
        ttl = 3600  # 1h par défaut
        try:
            from flask import current_app
            if current_app:
                ttl = current_app.config.get("ID_TOKEN_TTL", ttl)
        except RuntimeError:
            pass

        now = utcnow()
        expires_at = now_plus_seconds(ttl)

        # Claims OIDC standards
        payload = {
            "iss": _get_issuer(),
            "sub": str(user.id),
            "aud": client.client_id,
            "exp": int(expires_at.timestamp()),
            "iat": int(now.timestamp()),
            "auth_time": int(now.timestamp()),
        }

        # Ajoute le nonce si fourni (anti-replay OIDC)
        if nonce:
            payload["nonce"] = nonce

        # Ajoute les claims user selon les scopes
        user_claims = user.to_oidc_claims(scopes=scopes)
        # Retire "sub" (déjà dans payload)
        user_claims.pop("sub", None)
        payload.update(user_claims)

        # Signe le JWT
        from handlers_signing_key import get_private_key_pem
        private_pem = get_private_key_pem(signing_key)

        jwt_token = pyjwt.encode(
            payload,
            private_pem,
            algorithm="RS256",
            headers={
                "kid": signing_key.kid,
                "typ": "JWT",
            },
        )

        logger.info(
            f"ID token généré : user_id={user.id} client_id={client.id}"
        )

        return jwt_token, None

    except Exception as e:
        logger.exception(f"Erreur generate_id_token : {e}")
        return None, ErrorMessages.INTERNAL_ERROR


# =============================================================================
# 4. VALIDATION / DÉCODAGE
# =============================================================================

def decode_access_token(
    token: str,
    verify_signature: bool = True,
) -> Tuple[Optional[dict], Optional[str]]:
    """
    Décode et valide un access token JWT.

    Vérifie :
      - La signature (RS256)
      - L'expiration (exp)
      - L'issuer (iss)
      - Le not-before (nbf)

    Args:
        token: Le JWT.
        verify_signature: True pour vérifier la signature.

    Returns:
        Tuple (payload, error).
    """
    if not token:
        return None, "Token manquant."

    try:
        # Récupère le kid depuis le header (sans vérifier)
        unverified_header = pyjwt.get_unverified_header(token)
        kid = unverified_header.get("kid")

        # Récupère la clé publique correspondante
        from handlers_signing_key import (
            get_signing_key_by_kid,
            get_public_key_pem,
            get_or_create_signing_key,
        )

        signing_key = None
        if kid:
            signing_key = get_signing_key_by_kid(kid)

        if not signing_key:
            # Fallback : utilise la clé active
            logger.warning(f"kid={kid} non trouvé, essai avec clé active")
            signing_key = get_or_create_signing_key()

        public_pem = get_public_key_pem(signing_key)

        # Décode et vérifie
        options = {
            "verify_signature": verify_signature,
            "verify_exp": True,
            "verify_nbf": True,
            "verify_iat": True,
            "verify_aud": False,  # Aud vérifiée manuellement
            "require": ["exp", "iat", "sub"],
        }

        payload = pyjwt.decode(
            token,
            public_pem,
            algorithms=["RS256"],
            issuer=_get_issuer(),
            options=options,
        )

        return payload, None

    except pyjwt.ExpiredSignatureError:
        return None, "Token expiré."
    except pyjwt.InvalidTokenError as e:
        logger.warning(f"JWT invalide : {e}")
        return None, "Token invalide."
    except Exception as e:
        logger.exception(f"Erreur decode_access_token : {e}")
        return None, "Erreur de décodage du token."


def decode_id_token(token: str, verify_signature: bool = True) -> Tuple[Optional[dict], Optional[str]]:
    """
    Décode et valide un id_token OIDC.

    Args:
        token: L'id_token JWT.
        verify_signature: True pour vérifier la signature.

    Returns:
        Tuple (payload, error).
    """
    # Même logique que decode_access_token
    return decode_access_token(token, verify_signature=verify_signature)


# =============================================================================
# 5. RECHERCHE DE TOKENS
# =============================================================================

def find_token_by_access(token_clear: str) -> Optional["OAuthToken"]:
    """
    Recherche un OAuthToken par son access token (clair).

    ⚠️ Ne vérifie PAS l'expiration. Utiliser `is_access_valid()` ensuite.

    Args:
        token_clear: Access token en clair (JWT).

    Returns:
        L'OAuthToken ou None.
    """
    from models_oauth import OAuthToken

    if not token_clear:
        return None

    token_hash = hash_token(token_clear)

    return (
        db.session.query(OAuthToken)
        .filter(OAuthToken.access_token_hash == token_hash)
        .first()
    )


def find_token_by_refresh(token_clear: str) -> Optional["OAuthToken"]:
    """
    Recherche un OAuthToken par son refresh token (clair).

    Args:
        token_clear: Refresh token en clair.

    Returns:
        L'OAuthToken ou None.
    """
    from models_oauth import OAuthToken

    if not token_clear:
        return None

    token_hash = hash_token(token_clear)

    return (
        db.session.query(OAuthToken)
        .filter(OAuthToken.refresh_token_hash == token_hash)
        .first()
    )


# =============================================================================
# 6. ROTATION ET DÉTECTION DE REJEU
# =============================================================================

def rotate_refresh_token(
    old_token: "OAuthToken",
    user: "User",
    client: "OAuthClient",
) -> Tuple[Optional["OAuthToken"], Optional[str], Optional[str]]:
    """
    Effectue une rotation du refresh token.

    Étapes :
      1. Révoque l'ancien token
      2. Crée un nouveau token (access + refresh)
      3. Trace la chaîne via `rotated_from_id`

    ⚠️ La fonction commit en DB.

    Args:
        old_token: L'ancien OAuthToken (à révoquer).
        user: L'utilisateur.
        client: Le client OAuth.

    Returns:
        Tuple (new_access_jwt, new_refresh_clear, new_token, error).
        Note : 3 valeurs + error dans un tuple à 4 éléments.
    """
    from models_oauth import OAuthToken

    if not old_token or not user or not client:
        return None, None, None, "Paramètres manquants."

    try:
        # Étape 1 : révoque l'ancien
        old_token.revoke()
        old_token.last_used_at = utcnow()

        # Étape 2 : crée le nouveau
        new_access_jwt, new_token, error = generate_access_token(
            user=user,
            client=client,
            scopes=list(old_token.scopes or []),
        )

        if error:
            db.session.rollback()
            return None, None, None, error

        # Étape 3 : attache un refresh
        new_refresh_clear, error = attach_refresh_token(new_token)
        if error:
            db.session.rollback()
            return None, None, None, error

        # Étape 4 : trace la chaîne
        new_token.rotated_from_id = old_token.id
        db.session.commit()

        logger.info(
            f"Refresh rotation : old_token_id={old_token.id} "
            f"new_token_id={new_token.id} user_id={user.id}"
        )

        # Audit
        _audit(
            AuditEvent.OAUTH_TOKEN_REFRESHED,
            user_id=user.id,
            client_id=client.id,
            success=True,
            old_token_id=old_token.id,
            new_token_id=new_token.id,
        )

        return new_access_jwt, new_refresh_clear, new_token, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur rotate_refresh_token : {e}")
        return None, None, None, ErrorMessages.INTERNAL_ERROR


def detect_refresh_reuse(refresh_token_clear: str) -> Tuple[bool, Optional["OAuthToken"], Optional[str]]:
    """
    Détecte si un refresh token a déjà été utilisé (rejeu).

    Scénario :
      - Un refresh token valide est présenté
      - Il est trouvé en DB
      - MAIS il est déjà révoqué (a été rotaté)
      → C'est un REJEU

    Conséquence :
      - Révocation en CASCADE de TOUTE la chaîne de tokens du user
      - Le user doit se reconnecter

    Args:
        refresh_token_clear: Refresh token en clair.

    Returns:
        Tuple (is_reuse, token, error).
        - is_reuse: True si rejeu détecté.
        - token: Le token en cause (None si non trouvé).
        - error: Message d'erreur.
    """
    from models_oauth import OAuthToken

    if not refresh_token_clear:
        return False, None, None

    token = find_token_by_refresh(refresh_token_clear)

    if not token:
        return False, None, None

    # Si le token est déjà révoqué MAIS on reçoit son refresh → rejeu
    if token.revoked:
        logger.warning(
            f"REJEU détecté : token_id={token.id} user_id={token.user_id}"
        )

        # Révocation en cascade de TOUS les tokens de ce user pour ce client
        _revoke_cascade(token)

        # Audit critique
        _audit(
            AuditEvent.OAUTH_TOKEN_REUSE_DETECTED,
            user_id=token.user_id,
            client_id=token.client_id,
            success=False,
            error_message="Refresh token rejeu détecté",
            token_id=token.id,
        )

        return True, token, "Rejeu de refresh token détecté. Tous les tokens ont été révoqués."

    return False, token, None


def _revoke_cascade(token: "OAuthToken") -> None:
    """
    Révoque TOUTE la chaîne de tokens (user + client).

    Appelé en cas de rejeu de refresh token.

    Args:
        token: Le token en cause.
    """
    from models_oauth import OAuthToken

    try:
        now = utcnow()

        count = (
            db.session.query(OAuthToken)
            .filter(
                OAuthToken.user_id == token.user_id,
                OAuthToken.client_id == token.client_id,
                OAuthToken.revoked.is_(False),
            )
            .update(
                {"revoked": True, "revoked_at": now},
                synchronize_session=False,
            )
        )

        db.session.commit()

        logger.warning(
            f"Révocation en cascade : user_id={token.user_id} "
            f"client_id={token.client_id} count={count}"
        )

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur _revoke_cascade : {e}")


# =============================================================================
# 7. RÉVOCATION
# =============================================================================

def revoke_token(token: "OAuthToken") -> Tuple[bool, Optional[str]]:
    """
    Révoque un token (access + refresh).

    Args:
        token: L'OAuthToken.

    Returns:
        Tuple (success, error).
    """
    if not token:
        return False, "Token introuvable."

    try:
        token.revoke()
        db.session.commit()

        logger.info(f"Token révoqué : id={token.id}")

        _audit(
            AuditEvent.OAUTH_TOKEN_REVOKED,
            user_id=token.user_id,
            client_id=token.client_id,
            success=True,
            token_id=token.id,
        )

        return True, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur revoke_token : {e}")
        return False, ErrorMessages.INTERNAL_ERROR


def revoke_user_client_tokens(user_id: int, client_id: int) -> int:
    """
    Révoque TOUS les tokens d'un user pour un client donné.

    Args:
        user_id: ID du user.
        client_id: ID du client.

    Returns:
        Nombre de tokens révoqués.
    """
    from models_oauth import OAuthToken

    try:
        now = utcnow()
        count = (
            db.session.query(OAuthToken)
            .filter(
                OAuthToken.user_id == user_id,
                OAuthToken.client_id == client_id,
                OAuthToken.revoked.is_(False),
            )
            .update(
                {"revoked": True, "revoked_at": now},
                synchronize_session=False,
            )
        )
        db.session.commit()

        logger.info(
            f"Tokens révoqués : user_id={user_id} client_id={client_id} "
            f"count={count}"
        )

        return count

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur revoke_user_client_tokens : {e}")
        return 0


def revoke_all_user_tokens(user_id: int) -> int:
    """
    Révoque TOUS les tokens d'un user (tous clients confondus).

    Args:
        user_id: ID du user.

    Returns:
        Nombre de tokens révoqués.
    """
    from models_oauth import OAuthToken

    try:
        now = utcnow()
        count = (
            db.session.query(OAuthToken)
            .filter(
                OAuthToken.user_id == user_id,
                OAuthToken.revoked.is_(False),
            )
            .update(
                {"revoked": True, "revoked_at": now},
                synchronize_session=False,
            )
        )
        db.session.commit()

        logger.info(f"Tous les tokens révoqués : user_id={user_id} count={count}")

        return count

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur revoke_all_user_tokens : {e}")
        return 0


# =============================================================================
# 8. CLEANUP
# =============================================================================

def cleanup_expired_tokens() -> int:
    """
    Supprime les tokens expirés (> 30 jours après expiration).

    Appelé par le cron horaire via /internal/cleanup.

    Returns:
        Nombre de tokens supprimés.
    """
    from models_oauth import OAuthToken
    from utils_time import now_plus_days

    try:
        cutoff = now_plus_days(-30)

        # Supprime les tokens :
        #   - access expiré depuis > 30j ET refresh expiré depuis > 30j
        #   - OU révoqué depuis > 30j
        count = (
            db.session.query(OAuthToken)
            .filter(
                db.or_(
                    db.and_(
                        OAuthToken.access_expires_at < cutoff,
                        OAuthToken.refresh_expires_at < cutoff,
                    ),
                    db.and_(
                        OAuthToken.revoked.is_(True),
                        OAuthToken.revoked_at < cutoff,
                    ),
                )
            )
            .delete(synchronize_session=False)
        )

        db.session.commit()

        if count > 0:
            logger.info(f"Tokens expirés supprimés : {count}")

        return count

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur cleanup_expired_tokens : {e}")
        return 0


# =============================================================================
# 9. HELPERS INTERNES
# =============================================================================

def _get_issuer() -> str:
    """Récupère l'issuer OIDC depuis la config."""
    try:
        from flask import current_app
        if current_app:
            return current_app.config.get("ISSUER", "https://cloud.indpns.com")
    except RuntimeError:
        pass
    return "https://cloud.indpns.com"


def _get_user_agent() -> str:
    """Récupère le User-Agent de la requête courante."""
    try:
        from flask import request
        return (request.headers.get("User-Agent", "") or "")[:255]
    except RuntimeError:
        return ""


def _get_ip() -> str:
    """Récupère l'IP du client (gère X-Forwarded-For)."""
    try:
        from flask import request
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()[:45]
        return (request.remote_addr or "")[:45]
    except RuntimeError:
        return ""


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
    # Access token
    "generate_access_token",
    # Refresh token
    "generate_refresh_token",
    "attach_refresh_token",
    # ID token
    "generate_id_token",
    # Validation
    "decode_access_token",
    "decode_id_token",
    # Recherche
    "find_token_by_access",
    "find_token_by_refresh",
    # Rotation
    "rotate_refresh_token",
    "detect_refresh_reuse",
    # Révocation
    "revoke_token",
    "revoke_user_client_tokens",
    "revoke_all_user_tokens",
    # Cleanup
    "cleanup_expired_tokens",
]
