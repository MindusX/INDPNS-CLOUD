# =============================================================================
# INDPNS AUTH — HANDLERS AUDIT
# =============================================================================
# Fichier : handlers_audit.py
# Rôle    : Logging centralisé de TOUS les événements sensibles
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier centralise l'enregistrement des ÉVÉNEMENTS SENSIBLES :
#   - Authentification (signin, signup, signout)
#   - OAuth (authorize, token, refresh, revoke, rejeu)
#   - Providers (liaison, login)
#   - Password (changement, reset)
#   - Email (vérification)
#   - Admin (actions sensibles)
#   - Sécurité (verrouillage, rejeu détecté)
#
# DOUBLE TRAÇABILITÉ :
#   1. DB (audit_logs) — pour l'interface admin /audit
#   2. Logger Python     — pour les logs serveur (Render stdout)
#
# RÈGLE D'OR :
#   ⚠️ AUCUNE fonction de ce fichier ne doit JAMAIS lever d'exception.
#   L'audit est NON BLOQUANT : un échec d'audit ne doit PAS casser l'action
#   métier en cours.
#
# =============================================================================

import logging
from typing import Optional

from flask import request

from extensions import db
from utils_time import utcnow, now_plus_days
from utils_constants import AuditEvent


logger = logging.getLogger(__name__)


# =============================================================================
# 1. FONCTION GÉNÉRIQUE
# =============================================================================

def log_event(
    event_type: str,
    user_id: int = None,
    client_id: int = None,
    ip_address: str = None,
    user_agent: str = None,
    success: bool = True,
    error_message: str = None,
    log_level: str = "info",
    **event_data,
) -> Optional["AuditLog"]:
    """
    Enregistre un événement d'audit (fonction générique).

    Étapes :
      1. Extrait IP + User-Agent de la requête (si non fournis)
      2. Crée le log en DB
      3. Commit immédiatement
      4. Écrit aussi dans le logger Python

    ⚠️ NON BLOQUANT : attrape TOUTES les exceptions.

    Args:
        event_type: Type d'événement (AuditEvent.*).
        user_id: ID du user concerné.
        client_id: ID du client OAuth concerné.
        ip_address: Adresse IP (extraite de la requête si None).
        user_agent: User-Agent (extrait de la requête si None).
        success: True si succès, False si échec.
        error_message: Message d'erreur si échec.
        log_level: "debug" | "info" | "warning" | "error" | "critical".
        **event_data: Données contextuelles additionnelles (JSONB).

    Returns:
        L'instance AuditLog créée, ou None si erreur.
    """
    # --- 1. Extraction IP/User-Agent ---
    if ip_address is None:
        ip_address = _get_client_ip()
    if user_agent is None:
        user_agent = _get_user_agent()

    # --- 2. Nettoyage des event_data ---
    clean_data = {k: v for k, v in event_data.items() if v is not None}

    # --- 3. Création en DB ---
    log_entry = None
    try:
        from models_audit import AuditLog

        log_entry = AuditLog.log(
            event_type=event_type,
            user_id=user_id,
            client_id=client_id,
            ip_address=ip_address,
            user_agent=user_agent,
            success=success,
            error_message=error_message,
            **clean_data,
        )
        db.session.commit()

    except Exception as e:
        # Non bloquant : on log juste l'erreur
        try:
            db.session.rollback()
        except Exception:
            pass
        logger.exception(f"Erreur log_event en DB (non bloquant) : {e}")

    # --- 4. Log Python (double traçabilité) ---
    _log_to_python(
        level=log_level,
        event_type=event_type,
        user_id=user_id,
        client_id=client_id,
        ip_address=ip_address,
        success=success,
        error_message=error_message,
        **clean_data,
    )

    return log_entry


# =============================================================================
# 2. HELPERS SPÉCIALISÉS — AUTHENTIFICATION
# =============================================================================

def log_signin(
    user_id: int = None,
    success: bool = True,
    email: str = None,
    provider: str = None,
    error_message: str = None,
    **kwargs,
) -> Optional["AuditLog"]:
    """
    Log une tentative de connexion.

    Args:
        user_id: ID du user (None si échec).
        success: True si connexion réussie.
        email: Email utilisé (utile pour les échecs).
        provider: "email", "github", "google", etc.
        error_message: Message d'erreur.
        **kwargs: Données additionnelles.

    Returns:
        L'AuditLog ou None.
    """
    event_type = AuditEvent.SIGNIN_SUCCESS if success else AuditEvent.SIGNIN_FAILED
    log_level = "info" if success else "warning"

    return log_event(
        event_type=event_type,
        user_id=user_id,
        success=success,
        error_message=error_message,
        log_level=log_level,
        email=email,
        provider=provider or "email",
        **kwargs,
    )


def log_signup(
    user_id: int = None,
    success: bool = True,
    email: str = None,
    provider: str = None,
    error_message: str = None,
    **kwargs,
) -> Optional["AuditLog"]:
    """
    Log une inscription.

    Args:
        user_id: ID du nouveau user.
        success: True si inscription réussie.
        email: Email utilisé.
        provider: "email", "github", "google", etc.
        error_message: Message d'erreur.
        **kwargs: Données additionnelles.

    Returns:
        L'AuditLog ou None.
    """
    log_level = "info" if success else "warning"

    return log_event(
        event_type=AuditEvent.SIGNUP,
        user_id=user_id,
        success=success,
        error_message=error_message,
        log_level=log_level,
        email=email,
        provider=provider or "email",
        **kwargs,
    )


def log_signout(
    user_id: int,
    all_devices: bool = False,
    **kwargs,
) -> Optional["AuditLog"]:
    """
    Log une déconnexion.

    Args:
        user_id: ID du user.
        all_devices: True si déconnexion globale.
        **kwargs: Données additionnelles.

    Returns:
        L'AuditLog ou None.
    """
    event_type = AuditEvent.SIGNOUT_ALL if all_devices else AuditEvent.SIGNOUT

    return log_event(
        event_type=event_type,
        user_id=user_id,
        success=True,
        log_level="info",
        all_devices=all_devices,
        **kwargs,
    )


# =============================================================================
# 3. HELPERS SPÉCIALISÉS — OAUTH
# =============================================================================

def log_auth_authorize(
    user_id: int = None,
    client_id: int = None,
    scopes: list = None,
    success: bool = True,
    error_message: str = None,
    **kwargs,
) -> Optional["AuditLog"]:
    """
    Log une autorisation OAuth (page /authorize).

    Args:
        user_id: ID du user.
        client_id: ID du client.
        scopes: Scopes accordés.
        success: True si succès.
        error_message: Message d'erreur.
        **kwargs: Données additionnelles.

    Returns:
        L'AuditLog ou None.
    """
    return log_event(
        event_type=AuditEvent.OAUTH_AUTHORIZE,
        user_id=user_id,
        client_id=client_id,
        success=success,
        error_message=error_message,
        log_level="info" if success else "warning",
        scopes=scopes,
        **kwargs,
    )


def log_token_issued(
    user_id: int,
    client_id: int,
    scopes: list = None,
    jti: str = None,
    **kwargs,
) -> Optional["AuditLog"]:
    """
    Log l'émission d'un token OAuth.

    Args:
        user_id: ID du user.
        client_id: ID du client.
        scopes: Scopes accordés.
        jti: JWT ID (optionnel).
        **kwargs: Données additionnelles.

    Returns:
        L'AuditLog ou None.
    """
    return log_event(
        event_type=AuditEvent.OAUTH_TOKEN_ISSUED,
        user_id=user_id,
        client_id=client_id,
        success=True,
        log_level="info",
        scopes=scopes,
        jti=jti,
        **kwargs,
    )


def log_token_refreshed(
    user_id: int,
    client_id: int,
    old_token_id: int = None,
    new_token_id: int = None,
    **kwargs,
) -> Optional["AuditLog"]:
    """
    Log le rafraîchissement d'un token (rotation refresh).

    Args:
        user_id: ID du user.
        client_id: ID du client.
        old_token_id: ID de l'ancien token.
        new_token_id: ID du nouveau token.
        **kwargs: Données additionnelles.

    Returns:
        L'AuditLog ou None.
    """
    return log_event(
        event_type=AuditEvent.OAUTH_TOKEN_REFRESHED,
        user_id=user_id,
        client_id=client_id,
        success=True,
        log_level="info",
        old_token_id=old_token_id,
        new_token_id=new_token_id,
        **kwargs,
    )


def log_token_revoked(
    user_id: int = None,
    client_id: int = None,
    token_id: int = None,
    **kwargs,
) -> Optional["AuditLog"]:
    """
    Log la révocation d'un token.

    Args:
        user_id: ID du user.
        client_id: ID du client.
        token_id: ID du token révoqué.
        **kwargs: Données additionnelles.

    Returns:
        L'AuditLog ou None.
    """
    return log_event(
        event_type=AuditEvent.OAUTH_TOKEN_REVOKED,
        user_id=user_id,
        client_id=client_id,
        success=True,
        log_level="info",
        token_id=token_id,
        **kwargs,
    )


def log_token_reuse_detected(
    user_id: int = None,
    client_id: int = None,
    token_id: int = None,
    **kwargs,
) -> Optional["AuditLog"]:
    """
    Log la détection de REJEU de token (ÉVÉNEMENT CRITIQUE).

    Args:
        user_id: ID du user.
        client_id: ID du client.
        token_id: ID du token rejoué.
        **kwargs: Données additionnelles.

    Returns:
        L'AuditLog ou None.
    """
    return log_event(
        event_type=AuditEvent.OAUTH_TOKEN_REUSE_DETECTED,
        user_id=user_id,
        client_id=client_id,
        success=False,
        log_level="critical",
        error_message="Rejeu de token détecté. Tous les tokens révoqués.",
        token_id=token_id,
        **kwargs,
    )


def log_consent_granted(
    user_id: int,
    client_id: int,
    scopes: list = None,
    is_update: bool = False,
    **kwargs,
) -> Optional["AuditLog"]:
    """
    Log l'octroi d'un consentement.

    Args:
        user_id: ID du user.
        client_id: ID du client.
        scopes: Scopes consentis.
        is_update: True si mise à jour (scopes cumulés).
        **kwargs: Données additionnelles.

    Returns:
        L'AuditLog ou None.
    """
    return log_event(
        event_type=AuditEvent.OAUTH_CONSENT_GRANTED,
        user_id=user_id,
        client_id=client_id,
        success=True,
        log_level="info",
        scopes=scopes,
        is_update=is_update,
        **kwargs,
    )


def log_consent_revoked(
    user_id: int,
    client_id: int,
    tokens_revoked: int = 0,
    **kwargs,
) -> Optional["AuditLog"]:
    """
    Log la révocation d'un consentement.

    Args:
        user_id: ID du user.
        client_id: ID du client.
        tokens_revoked: Nombre de tokens révoqués en cascade.
        **kwargs: Données additionnelles.

    Returns:
        L'AuditLog ou None.
    """
    return log_event(
        event_type=AuditEvent.OAUTH_CONSENT_REVOKED,
        user_id=user_id,
        client_id=client_id,
        success=True,
        log_level="info",
        tokens_revoked=tokens_revoked,
        **kwargs,
    )


# =============================================================================
# 4. HELPERS SPÉCIALISÉS — PROVIDERS EXTERNES
# =============================================================================

def log_provider_linked(
    user_id: int,
    provider: str,
    provider_user_id: str = None,
    **kwargs,
) -> Optional["AuditLog"]:
    """
    Log la liaison d'une identité OAuth externe.

    Args:
        user_id: ID du user.
        provider: "github", "google", etc.
        provider_user_id: ID chez le provider.
        **kwargs: Données additionnelles.

    Returns:
        L'AuditLog ou None.
    """
    return log_event(
        event_type=AuditEvent.PROVIDER_LINKED,
        user_id=user_id,
        success=True,
        log_level="info",
        provider=provider,
        provider_user_id=provider_user_id,
        **kwargs,
    )


def log_provider_login(
    user_id: int,
    provider: str,
    is_new_user: bool = False,
    **kwargs,
) -> Optional["AuditLog"]:
    """
    Log une connexion via un provider externe.

    Args:
        user_id: ID du user.
        provider: "github", "google", etc.
        is_new_user: True si nouveau user créé.
        **kwargs: Données additionnelles.

    Returns:
        L'AuditLog ou None.
    """
    return log_event(
        event_type=AuditEvent.PROVIDER_LOGIN,
        user_id=user_id,
        success=True,
        log_level="info",
        provider=provider,
        is_new_user=is_new_user,
        **kwargs,
    )


# =============================================================================
# 5. HELPERS SPÉCIALISÉS — PASSWORD & EMAIL
# =============================================================================

def log_password_changed(
    user_id: int,
    success: bool = True,
    error_message: str = None,
    **kwargs,
) -> Optional["AuditLog"]:
    """
    Log un changement de mot de passe.

    Args:
        user_id: ID du user.
        success: True si succès.
        error_message: Message d'erreur.
        **kwargs: Données additionnelles.

    Returns:
        L'AuditLog ou None.
    """
    return log_event(
        event_type=AuditEvent.PASSWORD_CHANGED,
        user_id=user_id,
        success=success,
        error_message=error_message,
        log_level="info" if success else "warning",
        **kwargs,
    )


def log_password_reset_requested(
    user_id: int = None,
    email: str = None,
    **kwargs,
) -> Optional["AuditLog"]:
    """
    Log une demande de reset password.

    Args:
        user_id: ID du user (None si email inconnu).
        email: Email demandé.
        **kwargs: Données additionnelles.

    Returns:
        L'AuditLog ou None.
    """
    return log_event(
        event_type=AuditEvent.PASSWORD_RESET_REQUESTED,
        user_id=user_id,
        success=True,
        log_level="info",
        email=email,
        **kwargs,
    )


def log_password_reset_completed(
    user_id: int,
    **kwargs,
) -> Optional["AuditLog"]:
    """
    Log un reset password réussi.

    Args:
        user_id: ID du user.
        **kwargs: Données additionnelles.

    Returns:
        L'AuditLog ou None.
    """
    return log_event(
        event_type=AuditEvent.PASSWORD_RESET_COMPLETED,
        user_id=user_id,
        success=True,
        log_level="info",
        **kwargs,
    )


def log_email_verification_sent(
    user_id: int,
    email: str,
    **kwargs,
) -> Optional["AuditLog"]:
    """
    Log l'envoi d'un email de vérification.

    Args:
        user_id: ID du user.
        email: Email cible.
        **kwargs: Données additionnelles.

    Returns:
        L'AuditLog ou None.
    """
    return log_event(
        event_type=AuditEvent.EMAIL_VERIFICATION_SENT,
        user_id=user_id,
        success=True,
        log_level="info",
        email=email,
        **kwargs,
    )


def log_email_verified(
    user_id: int,
    email: str = None,
    **kwargs,
) -> Optional["AuditLog"]:
    """
    Log la vérification d'un email.

    Args:
        user_id: ID du user.
        email: Email vérifié.
        **kwargs: Données additionnelles.

    Returns:
        L'AuditLog ou None.
    """
    return log_event(
        event_type=AuditEvent.EMAIL_VERIFIED,
        user_id=user_id,
        success=True,
        log_level="info",
        email=email,
        **kwargs,
    )


# =============================================================================
# 6. HELPERS SPÉCIALISÉS — SÉCURITÉ
# =============================================================================

def log_account_locked(
    user_id: int,
    lockout_duration: int = None,
    failed_attempts: int = None,
    **kwargs,
) -> Optional["AuditLog"]:
    """
    Log le verrouillage d'un compte.

    Args:
        user_id: ID du user.
        lockout_duration: Durée du verrouillage en secondes.
        failed_attempts: Nombre d'échecs avant verrouillage.
        **kwargs: Données additionnelles.

    Returns:
        L'AuditLog ou None.
    """
    return log_event(
        event_type=AuditEvent.ACCOUNT_LOCKED,
        user_id=user_id,
        success=False,
        log_level="warning",
        lockout_duration=lockout_duration,
        failed_attempts=failed_attempts,
        **kwargs,
    )


def log_rate_limit_exceeded(
    bucket_key: str,
    endpoint: str = None,
    **kwargs,
) -> Optional["AuditLog"]:
    """
    Log un dépassement de rate limit.

    Args:
        bucket_key: Clé du bucket de rate limit.
        endpoint: Endpoint concerné.
        **kwargs: Données additionnelles.

    Returns:
        L'AuditLog ou None.
    """
    return log_event(
        event_type="rate_limit_exceeded",
        success=False,
        log_level="warning",
        bucket_key=bucket_key,
        endpoint=endpoint,
        **kwargs,
    )


# =============================================================================
# 7. HELPERS SPÉCIALISÉS — ADMIN
# =============================================================================

def log_admin_action(
    admin_user_id: int,
    action: str,
    target_type: str = None,
    target_id: int = None,
    success: bool = True,
    error_message: str = None,
    **kwargs,
) -> Optional["AuditLog"]:
    """
    Log une action administrative.

    Args:
        admin_user_id: ID de l'admin.
        action: Action effectuée (ex: "create_client").
        target_type: Type de cible ("user", "client").
        target_id: ID de la cible.
        success: True si succès.
        error_message: Message d'erreur.
        **kwargs: Données additionnelles.

    Returns:
        L'AuditLog ou None.
    """
    return log_event(
        event_type=f"admin_{action}",
        user_id=admin_user_id,
        success=success,
        error_message=error_message,
        log_level="info" if success else "warning",
        target_type=target_type,
        target_id=target_id,
        **kwargs,
    )


# =============================================================================
# 8. RÉCUPÉRATION DES LOGS
# =============================================================================

def get_user_audit_logs(
    user_id: int,
    limit: int = 50,
    offset: int = 0,
    event_types: list = None,
) -> list:
    """
    Récupère les logs d'audit d'un user.

    Args:
        user_id: ID du user.
        limit: Nombre max de logs.
        offset: Offset pour pagination.
        event_types: Filtre par types d'événements.

    Returns:
        Liste d'AuditLog (triés par created_at DESC).
    """
    from models_audit import AuditLog

    if not user_id:
        return []

    query = db.session.query(AuditLog).filter(AuditLog.user_id == user_id)

    if event_types:
        query = query.filter(AuditLog.event_type.in_(event_types))

    return (
        query.order_by(AuditLog.created_at.desc())
        .limit(limit)
        .offset(offset)
        .all()
    )


def get_recent_audit_logs(
    limit: int = 100,
    event_types: list = None,
    success_only: bool = False,
    failures_only: bool = False,
) -> list:
    """
    Récupère les logs d'audit récents (tous users confondus).

    Args:
        limit: Nombre max de logs.
        event_types: Filtre par types d'événements.
        success_only: Ne retourner que les succès.
        failures_only: Ne retourner que les échecs.

    Returns:
        Liste d'AuditLog.
    """
    from models_audit import AuditLog

    query = db.session.query(AuditLog)

    if event_types:
        query = query.filter(AuditLog.event_type.in_(event_types))

    if success_only:
        query = query.filter(AuditLog.success.is_(True))
    elif failures_only:
        query = query.filter(AuditLog.success.is_(False))

    return (
        query.order_by(AuditLog.created_at.desc())
        .limit(limit)
        .all()
    )


def get_client_audit_logs(
    client_id: int,
    limit: int = 50,
    offset: int = 0,
) -> list:
    """
    Récupère les logs d'audit d'un client OAuth.

    Args:
        client_id: ID du client.
        limit: Nombre max de logs.
        offset: Offset pour pagination.

    Returns:
        Liste d'AuditLog.
    """
    from models_audit import AuditLog

    if not client_id:
        return []

    return (
        db.session.query(AuditLog)
        .filter(AuditLog.client_id == client_id)
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
        .offset(offset)
        .all()
    )


# =============================================================================
# 9. STATISTIQUES
# =============================================================================

def get_audit_stats(days: int = 7) -> dict:
    """
    Récupère des statistiques d'audit sur les N derniers jours.

    Args:
        days: Nombre de jours à analyser.

    Returns:
        Dictionnaire de statistiques.
    """
    from models_audit import AuditLog
    from utils_time import now_plus_days

    try:
        cutoff = now_plus_days(-days)

        # Total
        total = (
            db.session.query(AuditLog)
            .filter(AuditLog.created_at >= cutoff)
            .count()
        )

        # Succès vs échecs
        successes = (
            db.session.query(AuditLog)
            .filter(
                AuditLog.created_at >= cutoff,
                AuditLog.success.is_(True),
            )
            .count()
        )
        failures = total - successes

        # Compte par type d'événement
        event_counts = (
            db.session.query(
                AuditLog.event_type,
                db.func.count(AuditLog.id).label("count"),
            )
            .filter(AuditLog.created_at >= cutoff)
            .group_by(AuditLog.event_type)
            .order_by(db.desc("count"))
            .limit(20)
            .all()
        )

        # Compte par jour
        daily_counts = (
            db.session.query(
                db.func.date(AuditLog.created_at).label("date"),
                db.func.count(AuditLog.id).label("count"),
            )
            .filter(AuditLog.created_at >= cutoff)
            .group_by(db.func.date(AuditLog.created_at))
            .order_by(db.desc("date"))
            .all()
        )

        # Top IPs (potentielles attaques)
        top_ips = (
            db.session.query(
                AuditLog.ip_address,
                db.func.count(AuditLog.id).label("count"),
            )
            .filter(
                AuditLog.created_at >= cutoff,
                AuditLog.ip_address.isnot(None),
                AuditLog.success.is_(False),
            )
            .group_by(AuditLog.ip_address)
            .order_by(db.desc("count"))
            .limit(10)
            .all()
        )

        return {
            "period_days": days,
            "total": total,
            "successes": successes,
            "failures": failures,
            "success_rate": round(successes / total * 100, 2) if total > 0 else 0,
            "by_event_type": [
                {"event_type": row[0], "count": row[1]}
                for row in event_counts
            ],
            "by_day": [
                {"date": str(row[0]), "count": row[1]}
                for row in daily_counts
            ],
            "top_failed_ips": [
                {"ip_address": row[0], "count": row[1]}
                for row in top_ips
            ],
        }

    except Exception as e:
        logger.exception(f"Erreur get_audit_stats : {e}")
        return {
            "period_days": days,
            "total": 0,
            "successes": 0,
            "failures": 0,
            "success_rate": 0,
            "by_event_type": [],
            "by_day": [],
            "top_failed_ips": [],
        }


# =============================================================================
# 10. PURGE
# =============================================================================

def purge_old_logs(days: int = None) -> int:
    """
    Supprime les logs d'audit > N jours.

    Appelé par le cron horaire via /internal/cleanup.

    Args:
        days: Nombre de jours (défaut : AUDIT_LOG_RETENTION_DAYS de config).

    Returns:
        Nombre de logs supprimés.
    """
    if days is None:
        try:
            from flask import current_app
            days = current_app.config.get("AUDIT_LOG_RETENTION_DAYS", 90)
        except RuntimeError:
            days = 90

    try:
        from models_audit import AuditLog
        from utils_time import now_plus_days

        cutoff = now_plus_days(-days)

        deleted = (
            db.session.query(AuditLog)
            .filter(AuditLog.created_at < cutoff)
            .delete(synchronize_session=False)
        )

        db.session.commit()

        if deleted > 0:
            logger.info(f"Logs d'audit supprimés : {deleted} (> {days} jours)")

        return deleted

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur purge_old_logs : {e}")
        return 0


# =============================================================================
# 11. HELPERS INTERNES
# =============================================================================

def _get_client_ip() -> str:
    """Extrait l'IP du client (gère X-Forwarded-For)."""
    try:
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()[:45]
        return (request.remote_addr or "")[:45]
    except RuntimeError:
        return ""


def _get_user_agent() -> str:
    """Extrait le User-Agent de la requête."""
    try:
        return (request.headers.get("User-Agent", "") or "")[:255]
    except RuntimeError:
        return ""


def _log_to_python(
    level: str,
    event_type: str,
    user_id: int = None,
    client_id: int = None,
    ip_address: str = None,
    success: bool = True,
    error_message: str = None,
    **extra,
) -> None:
    """
    Écrit l'événement dans le logger Python (double traçabilité).

    Args:
        level: Niveau de log ("debug", "info", "warning", "error", "critical").
        event_type: Type d'événement.
        user_id: ID du user.
        client_id: ID du client.
        ip_address: IP.
        success: True/False.
        error_message: Erreur.
        **extra: Données additionnelles.
    """
    try:
        # Format compact
        parts = [f"AUDIT:{event_type}"]
        if user_id:
            parts.append(f"user={user_id}")
        if client_id:
            parts.append(f"client={client_id}")
        if ip_address:
            parts.append(f"ip={ip_address}")
        parts.append("success" if success else "FAILED")
        if error_message:
            parts.append(f"err='{error_message}'")

        # Ajoute les données extra (tronquées)
        if extra:
            extra_str = " ".join(
                f"{k}={str(v)[:50]}"
                for k, v in list(extra.items())[:5]
            )
            parts.append(extra_str)

        message = " | ".join(parts)

        # Log selon le niveau
        log_fn = getattr(logger, level.lower(), logger.info)
        log_fn(message)

    except Exception:
        # Vraiment non bloquant : on ignore
        pass


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    # Générique
    "log_event",
    # Auth
    "log_signin",
    "log_signup",
    "log_signout",
    # OAuth
    "log_auth_authorize",
    "log_token_issued",
    "log_token_refreshed",
    "log_token_revoked",
    "log_token_reuse_detected",
    "log_consent_granted",
    "log_consent_revoked",
    # Providers
    "log_provider_linked",
    "log_provider_login",
    # Password & Email
    "log_password_changed",
    "log_password_reset_requested",
    "log_password_reset_completed",
    "log_email_verification_sent",
    "log_email_verified",
    # Sécurité
    "log_account_locked",
    "log_rate_limit_exceeded",
    # Admin
    "log_admin_action",
    # Récupération
    "get_user_audit_logs",
    "get_recent_audit_logs",
    "get_client_audit_logs",
    # Stats
    "get_audit_stats",
    # Purge
    "purge_old_logs",
]
