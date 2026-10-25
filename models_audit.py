# =============================================================================
# INDPNS AUTH — MODÈLES AUDIT & RATE LIMITING
# =============================================================================
# Fichier : models_audit.py
# Rôle    : Logs d'audit complets + buckets de rate limiting custom
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier définit les 2 tables d'observabilité et de protection :
#
#   1. audit_logs          → Historique COMPLET de tous les événements
#                            sensibles (connexions, tokens, admin, etc.)
#                            Conservation : 90 jours (configurable)
#                            user_id : ON DELETE SET NULL (traçabilité préservée)
#
#   2. rate_limit_buckets  → Buckets de rate limiting custom
#                            Complète Flask-Limiter pour les cas où la clé
#                            n'est PAS l'IP (ex: rate limit par email)
#
# NOTE NEON :
#   Compatible Neon PostgreSQL serverless. Aucune modification nécessaire.
#
# =============================================================================

from datetime import datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import relationship

from extensions import db
from utils_time import utcnow


# =============================================================================
# TABLE : audit_logs
# =============================================================================
# Logs COMPLETS de tous les événements sensibles de l'écosystème Indpns.
#
# Chaque événement est enregistré avec :
#   - Le type d'événement (signin_success, oauth_token_issued, etc.)
#   - L'utilisateur concerné (SET NULL si supprimé)
#   - Le client OAuth concerné (SET NULL si supprimé)
#   - L'IP, le User-Agent
#   - Le succès ou l'échec
#   - Un message d'erreur si échec
#   - Des données contextuelles (JSON)
#
# CONSERVATION : 90 jours minimum (AUDIT_LOG_RETENTION_DAYS dans config.py)
# PURGE : via cron horaire → POST /internal/cleanup
# =============================================================================

class AuditLog(db.Model):
    """
    Log d'audit d'un événement sensible.

    Attributs :
        id              : PK
        user_id         : FK vers users.id (SET NULL si user supprimé)
        event_type      : Type d'événement (ex: "signin_success")
        event_data      : Données contextuelles (JSONB)
        client_id       : FK vers auth_clients.id (SET NULL si client supprimé)
        ip_address      : Adresse IP (IPv4 ou IPv6)
        user_agent      : User-Agent du client
        success         : True si l'événement a réussi
        error_message   : Message d'erreur si échec (TEXT)
        created_at      : Date de l'événement
    """

    __tablename__ = "audit_logs"

    # -------------------------------------------------------------------------
    # Colonnes
    # -------------------------------------------------------------------------

    id = db.Column(Integer, primary_key=True, autoincrement=True)

    # User (SET NULL : on garde le log même si l'user est supprimé)
    user_id = db.Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    # Type d'événement (ex: "signin_success", "oauth_token_issued")
    event_type = db.Column(String(50), nullable=False, index=True)

    # Données contextuelles (JSONB pour flexibilité)
    # Ex: {"provider": "github", "scopes": ["openid", "profile"]}
    event_data = db.Column(JSONB, nullable=True)

    # Client OAuth concerné (SET NULL si client supprimé)
    # ⚠️ CORRECTION : référence auth_clients (pas oauth_clients)
    client_id = db.Column(
        Integer,
        ForeignKey("auth_clients.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    # Traçabilité
    ip_address = db.Column(String(45), nullable=True)  # 45 = IPv6 max
    user_agent = db.Column(String(255), nullable=True)

    # Résultat
    success = db.Column(Boolean, default=True, nullable=False, index=True)
    error_message = db.Column(Text, nullable=True)

    # Timestamp
    created_at = db.Column(DateTime, default=utcnow, nullable=False, index=True)

    # -------------------------------------------------------------------------
    # Relations
    # -------------------------------------------------------------------------

    user = relationship("User", lazy="joined")
    client = relationship("OAuthClient", lazy="joined")

    # -------------------------------------------------------------------------
    # Contraintes
    # -------------------------------------------------------------------------

    __table_args__ = (
        # Historique par user (tri chronologique)
        Index("ix_audit_logs_user_created", "user_id", "created_at"),
        # Recherche par type d'événement
        Index("ix_audit_logs_event_created", "event_type", "created_at"),
        # Filtre succès/échec
        Index("ix_audit_logs_success_created", "success", "created_at"),
        # Purge cron (suppression par ancienneté)
        Index("ix_audit_logs_created_at", "created_at"),
        # Filtre par client OAuth
        Index("ix_audit_logs_client_created", "client_id", "created_at"),
    )

    # -------------------------------------------------------------------------
    # Méthodes — Création
    # -------------------------------------------------------------------------

    @staticmethod
    def log(
        event_type: str,
        user_id: int = None,
        client_id: int = None,
        ip_address: str = None,
        user_agent: str = None,
        success: bool = True,
        error_message: str = None,
        **event_data,
    ) -> "AuditLog":
        """
        Crée et persiste un log d'audit.

        ⚠️ ATTENTION : cette méthode ajoute le log à la session SQLAlchemy
        mais NE COMMIT PAS. C'est au caller de faire `db.session.commit()`.

        Args:
            event_type: Type d'événement (utiliser AuditEvent.*).
            user_id: ID de l'utilisateur concerné (optionnel).
            client_id: ID du client OAuth concerné (optionnel).
            ip_address: Adresse IP (optionnel).
            user_agent: User-Agent (optionnel).
            success: True si l'événement a réussi (défaut True).
            error_message: Message d'erreur si échec (optionnel).
            **event_data: Données contextuelles additionnelles (stockées en JSONB).

        Returns:
            L'instance AuditLog créée (non commitée).

        Exemple :
            AuditLog.log(
                event_type=AuditEvent.SIGNIN_SUCCESS,
                user_id=user.id,
                ip_address="1.2.3.4",
                user_agent="Mozilla/5.0...",
                provider="email",
            )
            db.session.commit()
        """
        # Filtre les valeurs None dans event_data (JSONB propre)
        clean_data = {k: v for k, v in event_data.items() if v is not None}

        log_entry = AuditLog(
            user_id=user_id,
            event_type=event_type,
            event_data=clean_data if clean_data else None,
            client_id=client_id,
            ip_address=ip_address,
            user_agent=user_agent,
            success=success,
            error_message=error_message,
        )

        db.session.add(log_entry)
        return log_entry

    # -------------------------------------------------------------------------
    # Méthodes — Purge
    # -------------------------------------------------------------------------

    @staticmethod
    def purge_older_than(days: int = 90) -> int:
        """
        Supprime les logs plus vieux que N jours.

        Appelé par le cron horaire via /internal/cleanup.

        Args:
            days: Nombre de jours de conservation (défaut 90).

        Returns:
            Nombre de logs supprimés.
        """
        from utils_time import now_plus_days

        cutoff = now_plus_days(-days)
        deleted = (
            db.session.query(AuditLog)
            .filter(AuditLog.created_at < cutoff)
            .delete(synchronize_session=False)
        )
        db.session.commit()
        return deleted

    # -------------------------------------------------------------------------
    # Méthodes — Sérialisation
    # -------------------------------------------------------------------------

    def to_dict(self) -> dict:
        """Sérialise le log en dictionnaire."""
        return {
            "id": self.id,
            "user_id": self.user_id,
            "event_type": self.event_type,
            "event_data": self.event_data or {},
            "client_id": self.client_id,
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
            "success": self.success,
            "error_message": self.error_message,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }

    def __repr__(self) -> str:
        return (
            f"<AuditLog id={self.id} event_type={self.event_type} "
            f"user_id={self.user_id} success={self.success}>"
        )


# =============================================================================
# TABLE : rate_limit_buckets
# =============================================================================
# Buckets de rate limiting CUSTOM.
#
# Flask-Limiter gère déjà le rate limiting par IP via Redis.
# Cette table complète pour les cas où la clé n'est PAS l'IP :
#   - Rate limit par email sur /forgot-password (anti-spam)
#   - Rate limit par client_id sur /oauth/token
#   - Rate limit par user_id sur certaines actions
#
# Algorithme : fixed-window (fenêtre fixe).
# Clé exemple : "forgot_password:email:user@example.com"
# =============================================================================

class RateLimitBucket(db.Model):
    """
    Bucket de rate limiting custom (fixed-window).

    Attributs :
        id              : PK
        bucket_key      : Clé unique du bucket (ex: "signin:ip:1.2.3.4")
        counter         : Nombre de hits dans la fenêtre actuelle
        window_start    : Début de la fenêtre
        expires_at      : Fin de la fenêtre (pour purge)
    """

    __tablename__ = "rate_limit_buckets"

    # -------------------------------------------------------------------------
    # Colonnes
    # -------------------------------------------------------------------------

    id = db.Column(Integer, primary_key=True, autoincrement=True)

    bucket_key = db.Column(String(255), unique=True, nullable=False, index=True)

    counter = db.Column(Integer, default=0, nullable=False)

    window_start = db.Column(DateTime, nullable=False)
    expires_at = db.Column(DateTime, nullable=False, index=True)

    # -------------------------------------------------------------------------
    # Contraintes
    # -------------------------------------------------------------------------

    __table_args__ = (
        Index("ix_rate_limit_buckets_expires", "expires_at"),
    )

    # -------------------------------------------------------------------------
    # Méthodes — Incrémentation
    # -------------------------------------------------------------------------

    @staticmethod
    def increment(
        bucket_key: str,
        window_seconds: int,
        max_requests: int,
    ) -> tuple:
        """
        Incrémente un bucket et vérifie la limite.

        Algorithme fixed-window :
          - Si le bucket n'existe pas OU est expiré → créer un nouveau
          - Sinon → incrémenter le compteur
          - Si counter > max_requests → refuser

        Args:
            bucket_key: Clé unique (ex: "signin:ip:1.2.3.4").
            window_seconds: Durée de la fenêtre en secondes.
            max_requests: Nombre max de requêtes autorisées.

        Returns:
            Tuple (allowed, retry_after, current_count).
            - allowed: True si la requête est autorisée.
            - retry_after: Secondes avant réessai (0 si autorisé).
            - current_count: Nombre actuel de hits.
        """
        from utils_time import now_plus_seconds, seconds_until

        now = utcnow()

        # Cherche le bucket existant
        bucket = (
            db.session.query(RateLimitBucket)
            .filter(RateLimitBucket.bucket_key == bucket_key)
            .first()
        )

        # Bucket inexistant ou expiré → en créer un nouveau
        if bucket is None or bucket.expires_at < now:
            bucket = RateLimitBucket(
                bucket_key=bucket_key,
                counter=1,
                window_start=now,
                expires_at=now_plus_seconds(window_seconds),
            )
            db.session.add(bucket)
            db.session.commit()
            return True, 0, 1

        # Bucket actif → incrémenter
        bucket.counter += 1

        # Vérifie la limite
        if bucket.counter > max_requests:
            db.session.commit()
            retry_after = seconds_until(bucket.expires_at)
            return False, retry_after, bucket.counter

        db.session.commit()
        return True, 0, bucket.counter

    # -------------------------------------------------------------------------
    # Méthodes — Reset
    # -------------------------------------------------------------------------

    @staticmethod
    def reset(bucket_key: str) -> bool:
        """
        Réinitialise un bucket (suppression).

        Args:
            bucket_key: Clé unique du bucket.

        Returns:
            True si un bucket a été supprimé, False sinon.
        """
        deleted = (
            db.session.query(RateLimitBucket)
            .filter(RateLimitBucket.bucket_key == bucket_key)
            .delete(synchronize_session=False)
        )
        db.session.commit()
        return deleted > 0

    @staticmethod
    def reset_by_prefix(prefix: str) -> int:
        """
        Réinitialise tous les buckets dont la clé commence par un préfixe.

        Exemple : reset_by_prefix("signin:ip:") → supprime tous les buckets
        de rate limiting de /signin par IP.

        Args:
            prefix: Préfixe des clés à supprimer.

        Returns:
            Nombre de buckets supprimés.
        """
        deleted = (
            db.session.query(RateLimitBucket)
            .filter(RateLimitBucket.bucket_key.like(f"{prefix}%"))
            .delete(synchronize_session=False)
        )
        db.session.commit()
        return deleted

    # -------------------------------------------------------------------------
    # Méthodes — Cleanup
    # -------------------------------------------------------------------------

    @staticmethod
    def cleanup_expired() -> int:
        """
        Supprime tous les buckets expirés.

        Appelé par le cron horaire via /internal/cleanup.

        Returns:
            Nombre de buckets supprimés.
        """
        now = utcnow()
        deleted = (
            db.session.query(RateLimitBucket)
            .filter(RateLimitBucket.expires_at < now)
            .delete(synchronize_session=False)
        )
        db.session.commit()
        return deleted

    # -------------------------------------------------------------------------
    # Méthodes — Statistiques
    # -------------------------------------------------------------------------

    @staticmethod
    def get_active_count() -> int:
        """Retourne le nombre de buckets actifs (non expirés)."""
        now = utcnow()
        return (
            db.session.query(RateLimitBucket)
            .filter(RateLimitBucket.expires_at >= now)
            .count()
        )

    # -------------------------------------------------------------------------
    # Méthodes — Sérialisation
    # -------------------------------------------------------------------------

    def to_dict(self) -> dict:
        """Sérialise le bucket en dictionnaire."""
        return {
            "id": self.id,
            "bucket_key": self.bucket_key,
            "counter": self.counter,
            "window_start": (
                self.window_start.isoformat() if self.window_start else None
            ),
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
        }

    def __repr__(self) -> str:
        return (
            f"<RateLimitBucket id={self.id} key={self.bucket_key} "
            f"counter={self.counter}>"
        )


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    "AuditLog",
    "RateLimitBucket",
]
