# =============================================================================
# INDPNS AUTH — HANDLERS SESSION
# =============================================================================
# Fichier : handlers_session.py
# Rôle    : Logique métier des sessions navigateur
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier gère les SESSIONS NAVIGATEUR :
#   - Création de session (login réussi)
#   - Vérification du cookie de session
#   - Récupération du user courant depuis la session
#   - Touch (mise à jour last_activity_at)
#   - Révocation (individuelle ou globale)
#   - Cleanup des sessions expirées
#
# Une session = un cookie HttpOnly, Secure, SameSite=Lax
# Durée de vie : 7 jours (SESSION_TTL dans config.py)
#
# Le token de session est stocké HASHÉ (SHA256 + pepper).
# Le token EN CLAIR n'est JAMAIS stocké en DB.
#
# =============================================================================

import logging
from typing import Optional, Tuple

from flask import request

from extensions import db
from utils_crypto import hash_token, verify_token_hash
from utils_time import utcnow, now_plus_seconds, seconds_since
from utils_tokens import generate_session_token
from utils_constants import AuditEvent, ErrorMessages


logger = logging.getLogger(__name__)


# =============================================================================
# 1. CRÉATION DE SESSION
# =============================================================================

def create_session(
    user: "User",
    ip_address: str = None,
    user_agent: str = None,
) -> Tuple[Optional[str], Optional["Session"], Optional[str]]:
    """
    Crée une nouvelle session navigateur.

    Étapes :
      1. Génère un token de session (URL-safe, 64 octets)
      2. Hash le token (SHA256 + pepper)
      3. Crée la Session en DB
      4. Retourne le token EN CLAIR (pour le cookie)

    Args:
        user: L'utilisateur qui se connecte.
        ip_address: IP du client (optionnel, extrait de request sinon).
        user_agent: User-Agent (optionnel, extrait de request sinon).

    Returns:
        Tuple (session_token_clear, session, error).
        - Si succès : (token, Session, None)
        - Si échec  : (None, None, message_erreur)
    """
    from models_session import Session

    if not user:
        return None, None, "Utilisateur introuvable."

    # Extrait les infos de la requête si non fournies
    if ip_address is None or user_agent is None:
        try:
            if request:
                ip_address = ip_address or _get_client_ip()
                user_agent = user_agent or request.headers.get("User-Agent", "")[:255]
        except RuntimeError:
            # Hors contexte de requête
            pass

    try:
        # Génère le token
        token_clear = generate_session_token()
        token_hash_value = hash_token(token_clear)

        # Durée de vie
        ttl = 7 * 24 * 3600  # 7 jours par défaut
        try:
            from flask import current_app
            if current_app:
                ttl = current_app.config.get("SESSION_TTL", ttl)
        except RuntimeError:
            pass

        # Crée la session
        session = Session(
            session_token_hash=token_hash_value,
            user_id=user.id,
            user_agent=(user_agent or "")[:255] or None,
            ip_address=(ip_address or "")[:45] or None,
            expires_at=now_plus_seconds(ttl),
            last_activity_at=utcnow(),
        )

        db.session.add(session)
        db.session.commit()

        logger.info(
            f"Session créée : user_id={user.id} session_id={session.id} "
            f"ip={ip_address}"
        )

        # Audit
        _audit(
            AuditEvent.SESSION_CREATED,
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            success=True,
        )

        return token_clear, session, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur create_session : {e}")
        return None, None, ErrorMessages.INTERNAL_ERROR


# =============================================================================
# 2. VÉRIFICATION DE SESSION
# =============================================================================

def verify_session_token(token_clear: str) -> Optional["Session"]:
    """
    Vérifie un token de session et retourne la Session associée.

    Vérifie :
      - Que le token existe en DB (via son hash)
      - Que la session n'est pas révoquée
      - Que la session n'est pas expirée

    ⚠️ Ne vérifie PAS le user (utiliser get_current_user_from_session).

    Args:
        token_clear: Token de session en clair (extrait du cookie).

    Returns:
        La Session si valide, None sinon.
    """
    from models_session import Session

    if not token_clear:
        return None

    token_hash_value = hash_token(token_clear)

    session = (
        db.session.query(Session)
        .filter(Session.session_token_hash == token_hash_value)
        .first()
    )

    if not session:
        return None

    if not session.is_valid():
        return None

    return session


def get_current_user_from_session(token_clear: str = None) -> Optional["User"]:
    """
    Récupère le user courant depuis un token de session.

    Args:
        token_clear: Token de session en clair. Si None, tente de le
                     lire depuis le cookie (via current_app.config).

    Returns:
        Le User si la session est valide, None sinon.
    """
    from models_core import User
    from flask import current_app

    if token_clear is None:
        # Lit depuis le cookie
        try:
            cookie_name = "indpns_session"
            if current_app:
                cookie_name = current_app.config.get(
                    "SESSION_COOKIE_NAME", cookie_name
                )
            token_clear = request.cookies.get(cookie_name)
        except RuntimeError:
            return None

    if not token_clear:
        return None

    session = verify_session_token(token_clear)
    if not session:
        return None

    user = db.session.query(User).filter(User.id == session.user_id).first()
    if not user or not user.is_active:
        return None

    # Met à jour last_activity_at (si > 60s depuis la dernière)
    _touch_session_if_needed(session)

    return user


# =============================================================================
# 3. TOUCH (mise à jour d'activité)
# =============================================================================

def _touch_session_if_needed(session: "Session", threshold_seconds: int = 60) -> None:
    """
    Met à jour `last_activity_at` si > threshold secondes écoulées.

    Évite de faire un UPDATE à chaque requête (économie DB).

    Args:
        session: La session à toucher.
        threshold_seconds: Seuil minimum entre 2 updates.
    """
    if not session:
        return

    elapsed = seconds_since(session.last_activity_at)
    if elapsed < threshold_seconds:
        return

    try:
        session.touch()
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        logger.warning(f"Erreur touch session (non bloquant) : {e}")


def touch_session(session: "Session") -> bool:
    """
    Force la mise à jour de `last_activity_at`.

    Args:
        session: La session.

    Returns:
        True si succès, False sinon.
    """
    if not session:
        return False

    try:
        session.touch()
        db.session.commit()
        return True
    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur touch_session : {e}")
        return False


# =============================================================================
# 4. RÉVOCATION
# =============================================================================

def revoke_session(session: "Session") -> Tuple[bool, Optional[str]]:
    """
    Révoque une session individuelle.

    Args:
        session: La session à révoquer.

    Returns:
        Tuple (success, error).
    """
    if not session:
        return False, "Session introuvable."

    try:
        session.revoke()
        db.session.commit()

        logger.info(f"Session révoquée : session_id={session.id}")

        _audit(
            AuditEvent.SESSION_REVOKED,
            user_id=session.user_id,
            success=True,
            session_id=session.id,
        )

        return True, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur revoke_session : {e}")
        return False, ErrorMessages.INTERNAL_ERROR


def revoke_session_by_id(
    session_id: int, user_id: int
) -> Tuple[bool, Optional[str]]:
    """
    Révoque une session par son ID (vérifie qu'elle appartient au user).

    Args:
        session_id: ID de la session.
        user_id: ID du user (vérification de propriété).

    Returns:
        Tuple (success, error).
    """
    from models_session import Session

    session = (
        db.session.query(Session)
        .filter(Session.id == session_id, Session.user_id == user_id)
        .first()
    )

    if not session:
        return False, "Session introuvable."

    return revoke_session(session)


def revoke_all_sessions(
    user_id: int, except_session_id: int = None
) -> int:
    """
    Révoque TOUTES les sessions d'un user.

    Args:
        user_id: ID du user.
        except_session_id: ID de session à NE PAS révoquer (ex: session
                           courante). Optionnel.

    Returns:
        Nombre de sessions révoquées.
    """
    from models_session import Session

    try:
        now = utcnow()

        query = db.session.query(Session).filter(
            Session.user_id == user_id,
            Session.revoked.is_(False),
        )

        if except_session_id:
            query = query.filter(Session.id != except_session_id)

        count = query.update(
            {"revoked": True, "revoked_at": now},
            synchronize_session=False,
        )

        db.session.commit()

        logger.info(
            f"Sessions révoquées en masse : user_id={user_id} "
            f"count={count} (except={except_session_id})"
        )

        _audit(
            AuditEvent.SIGNOUT_ALL,
            user_id=user_id,
            success=True,
            count=count,
        )

        return count

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur revoke_all_sessions : {e}")
        return 0


def revoke_current_session(token_clear: str) -> Tuple[bool, Optional[str]]:
    """
    Révoque la session courante à partir de son token.

    Args:
        token_clear: Token de session en clair.

    Returns:
        Tuple (success, error).
    """
    session = verify_session_token(token_clear)
    if not session:
        return False, "Session introuvable ou déjà expirée."

    return revoke_session(session)


# =============================================================================
# 5. LISTE DES SESSIONS
# =============================================================================

def get_user_sessions(
    user_id: int,
    active_only: bool = True,
    limit: int = 50,
) -> list:
    """
    Récupère les sessions d'un utilisateur.

    Args:
        user_id: ID du user.
        active_only: Si True, ne retourne que les sessions actives.
        limit: Nombre max de sessions retournées.

    Returns:
        Liste de Session (triées par last_activity_at desc).
    """
    from models_session import Session

    query = db.session.query(Session).filter(Session.user_id == user_id)

    if active_only:
        now = utcnow()
        query = query.filter(
            Session.revoked.is_(False),
            Session.expires_at > now,
        )

    return (
        query.order_by(Session.last_activity_at.desc())
        .limit(limit)
        .all()
    )


def count_active_sessions(user_id: int) -> int:
    """
    Compte les sessions actives d'un user.

    Args:
        user_id: ID du user.

    Returns:
        Nombre de sessions actives.
    """
    from models_session import Session

    now = utcnow()
    return (
        db.session.query(Session)
        .filter(
            Session.user_id == user_id,
            Session.revoked.is_(False),
            Session.expires_at > now,
        )
        .count()
    )


# =============================================================================
# 6. CLEANUP
# =============================================================================

def cleanup_expired_sessions() -> int:
    """
    Supprime les sessions expirées ou révoquées depuis > 30 jours.

    Appelé par le cron horaire via /internal/cleanup.

    Returns:
        Nombre de sessions supprimées.
    """
    from models_session import Session
    from utils_time import now_plus_days

    try:
        now = utcnow()
        cutoff = now_plus_days(-30)  # Il y a 30 jours

        # Supprime les sessions :
        #   - expirées (expires_at < now)
        #   - OU révoquées depuis > 30 jours
        count = (
            db.session.query(Session)
            .filter(
                db.or_(
                    Session.expires_at < now,
                    db.and_(
                        Session.revoked.is_(True),
                        Session.revoked_at < cutoff,
                    ),
                )
            )
            .delete(synchronize_session=False)
        )

        db.session.commit()

        if count > 0:
            logger.info(f"Sessions expirées supprimées : {count}")

        return count

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur cleanup_expired_sessions : {e}")
        return 0


# =============================================================================
# 7. HELPERS
# =============================================================================

def _get_client_ip() -> str:
    """
    Récupère l'IP du client (gère X-Forwarded-For derrière proxy).

    Returns:
        IP du client.
    """
    try:
        # Render / reverse proxy : X-Forwarded-For
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            # Prend la première IP (client réel)
            return forwarded.split(",")[0].strip()[:45]

        # Sinon, IP directe
        return (request.remote_addr or "")[:45]

    except RuntimeError:
        return ""


def build_session_cookie_params() -> dict:
    """
    Construit les paramètres du cookie de session.

    Returns:
        Dictionnaire prêt pour `response.set_cookie(**params)`.
    """
    from flask import current_app

    cookie_name = "indpns_session"
    secure = True
    httponly = True
    samesite = "Lax"
    max_age = 7 * 24 * 3600
    domain = None

    if current_app:
        cookie_name = current_app.config.get("SESSION_COOKIE_NAME", cookie_name)
        secure = current_app.config.get("SESSION_COOKIE_SECURE", True)
        httponly = current_app.config.get("SESSION_COOKIE_HTTPONLY", True)
        samesite = current_app.config.get("SESSION_COOKIE_SAMESITE", "Lax")
        max_age = current_app.config.get("SESSION_TTL", max_age)

    return {
        "key": cookie_name,
        "httponly": httponly,
        "secure": secure,
        "samesite": samesite,
        "max_age": max_age,
        "path": "/",
        "domain": domain,
    }


def set_session_cookie(response, token_clear: str):
    """
    Ajoute le cookie de session à une réponse Flask.

    Args:
        response: La réponse Flask.
        token_clear: Token de session en clair.

    Returns:
        La réponse modifiée.
    """
    params = build_session_cookie_params()
    response.set_cookie(
        key=params["key"],
        value=token_clear,
        httponly=params["httponly"],
        secure=params["secure"],
        samesite=params["samesite"],
        max_age=params["max_age"],
        path=params["path"],
        domain=params["domain"],
    )
    return response


def clear_session_cookie(response):
    """
    Supprime le cookie de session d'une réponse Flask.

    Args:
        response: La réponse Flask.

    Returns:
        La réponse modifiée.
    """
    params = build_session_cookie_params()
    response.delete_cookie(
        key=params["key"],
        path=params["path"],
        domain=params["domain"],
        secure=params["secure"],
        httponly=params["httponly"],
        samesite=params["samesite"],
    )
    return response


# =============================================================================
# 8. AUDIT (helper interne)
# =============================================================================

def _audit(event_type: str, user_id: int = None, **kwargs) -> None:
    """
    Helper interne pour créer un log d'audit.

    Ne commit PAS de manière bloquante (attrape toutes les exceptions).

    Args:
        event_type: Type d'événement.
        user_id: ID du user (optionnel).
        **kwargs: Données additionnelles.
    """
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
    # Création
    "create_session",
    # Vérification
    "verify_session_token",
    "get_current_user_from_session",
    # Touch
    "touch_session",
    # Révocation
    "revoke_session",
    "revoke_session_by_id",
    "revoke_all_sessions",
    "revoke_current_session",
    # Liste
    "get_user_sessions",
    "count_active_sessions",
    # Cleanup
    "cleanup_expired_sessions",
    # Helpers cookie
    "build_session_cookie_params",
    "set_session_cookie",
    "clear_session_cookie",
]
