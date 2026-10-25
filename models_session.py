# =============================================================================
# INDPNS AUTH — MODÈLES SESSION & TOKENS TEMPORAIRES
# =============================================================================
# Fichier : models_session.py
# Rôle    : Sessions navigateur + tokens de vérification email/reset password
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier définit les 3 tables de gestion des sessions et tokens
# temporaires :
#
#   1. sessions                  → Sessions navigateur (cookie)
#                                  L'utilisateur est "connecté à Indpns Auth"
#
#   2. email_verification_tokens → Tokens de vérification email (24h)
#                                  Envoyés lors du signup
#
#   3. password_reset_tokens     → Tokens de réinitialisation mot de passe (1h)
#                                  Envoyés lors de "mot de passe oublié"
#
# Tous les tokens sont stockés HASHÉS (SHA256 + pepper).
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
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from extensions import db
from utils_time import utcnow


# =============================================================================
# TABLE : sessions
# =============================================================================
# Session navigateur : maintient l'utilisateur connecté à Indpns Auth.
#
# Une session est créée au login (email/password ou OAuth provider)
# et est référencée par un cookie HttpOnly, Secure, SameSite=Lax.
#
# L'utilisateur peut voir et révoquer toutes ses sessions actives
# depuis /sessions (avec IP, User-Agent, dernière activité).
#
# Durée de vie : 7 jours (SESSION_TTL dans config.py)
# =============================================================================

class Session(db.Model):
    """
    Session navigateur d'un utilisateur Indpns.

    Attributs :
        id                  : PK
        session_token_hash  : Hash SHA256+pepper du token de session
        user_id             : FK vers users.id
        user_agent          : User-Agent du navigateur
        ip_address          : Adresse IP (IPv4 ou IPv6)
        expires_at          : Date d'expiration (7 jours)
        revoked             : True si révoquée
        revoked_at          : Date de révocation
        last_activity_at    : Dernière activité (touch)
        created_at          : Date de création
    """

    __tablename__ = "sessions"

    # -------------------------------------------------------------------------
    # Colonnes
    # -------------------------------------------------------------------------

    id = db.Column(Integer, primary_key=True, autoincrement=True)

    session_token_hash = db.Column(
        String(128), unique=True, nullable=False, index=True
    )

    user_id = db.Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    # Traçabilité
    user_agent = db.Column(String(255), nullable=True)
    ip_address = db.Column(String(45), nullable=True)  # 45 = IPv6 max

    # Expiration
    expires_at = db.Column(DateTime, nullable=False, index=True)

    # Révocation
    revoked = db.Column(Boolean, default=False, nullable=False, index=True)
    revoked_at = db.Column(DateTime, nullable=True)

    # Activité
    last_activity_at = db.Column(DateTime, default=utcnow, nullable=False)

    # Timestamp
    created_at = db.Column(DateTime, default=utcnow, nullable=False)

    # -------------------------------------------------------------------------
    # Relations
    # -------------------------------------------------------------------------

    user = relationship("User", back_populates="sessions")

    # -------------------------------------------------------------------------
    # Contraintes
    # -------------------------------------------------------------------------

    __table_args__ = (
        Index("ix_sessions_user_revoked", "user_id", "revoked"),
    )

    # -------------------------------------------------------------------------
    # Méthodes — Validation
    # -------------------------------------------------------------------------

    def is_expired(self) -> bool:
        """Vérifie si la session est expirée."""
        return utcnow() >= self.expires_at

    def is_valid(self) -> bool:
        """
        Vérifie si la session est valide.

        Returns:
            True si non révoquée ET non expirée.
        """
        if self.revoked:
            return False
        if self.is_expired():
            return False
        return True

    # -------------------------------------------------------------------------
    # Méthodes — Cycle de vie
    # -------------------------------------------------------------------------

    def touch(self) -> None:
        """
        Met à jour `last_activity_at` (appelé à chaque requête authentifiée).

        Ne prolonge PAS `expires_at` (durée fixe de 7 jours).
        """
        self.last_activity_at = utcnow()

    def revoke(self) -> None:
        """Révoque la session."""
        self.revoked = True
        self.revoked_at = utcnow()

    def extend(self, seconds: int) -> None:
        """
        Prolonge la session (optionnel, V1).

        Args:
            seconds: Durée d'extension en secondes.
        """
        from utils_time import add_seconds
        self.expires_at = add_seconds(self.expires_at, seconds)

    # -------------------------------------------------------------------------
    # Méthodes — Sérialisation
    # -------------------------------------------------------------------------

    def to_dict(self) -> dict:
        """
        Sérialise la session en dictionnaire PUBLIC.

        N'inclut PAS le hash du token.
        """
        return {
            "id": self.id,
            "user_agent": self.user_agent,
            "ip_address": self.ip_address,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "revoked": self.revoked,
            "last_activity_at": (
                self.last_activity_at.isoformat() if self.last_activity_at else None
            ),
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }

    def __repr__(self) -> str:
        return (
            f"<Session id={self.id} user_id={self.user_id} "
            f"revoked={self.revoked} expires_at={self.expires_at}>"
        )


# =============================================================================
# TABLE : email_verification_tokens
# =============================================================================
# Token envoyé par email lors du signup pour vérifier l'adresse email.
#
# Durée de vie : 24 heures (EMAIL_VERIFY_TTL dans config.py)
# Usage unique : le token est marqué `used=True` après vérification.
# Le token est stocké HASHÉ (SHA256 + pepper).
# =============================================================================

class EmailVerificationToken(db.Model):
    """
    Token de vérification email (durée : 24h).

    Attributs :
        id              : PK
        token_hash      : Hash SHA256+pepper du token
        user_id         : FK vers users.id
        email           : Email à vérifier (peut être un email secondaire)
        expires_at      : Date d'expiration (24h)
        used            : True si déjà utilisé
        used_at         : Date d'utilisation
        created_at      : Date de création
    """

    __tablename__ = "email_verification_tokens"

    # -------------------------------------------------------------------------
    # Colonnes
    # -------------------------------------------------------------------------

    id = db.Column(Integer, primary_key=True, autoincrement=True)

    token_hash = db.Column(String(128), unique=True, nullable=False, index=True)

    user_id = db.Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    email = db.Column(String(254), nullable=False)

    # Expiration
    expires_at = db.Column(DateTime, nullable=False, index=True)

    # Usage unique
    used = db.Column(Boolean, default=False, nullable=False, index=True)
    used_at = db.Column(DateTime, nullable=True)

    # Timestamp
    created_at = db.Column(DateTime, default=utcnow, nullable=False)

    # -------------------------------------------------------------------------
    # Relations
    # -------------------------------------------------------------------------

    user = relationship("User", lazy="joined")

    # -------------------------------------------------------------------------
    # Méthodes — Validation
    # -------------------------------------------------------------------------

    def is_expired(self) -> bool:
        """Vérifie si le token est expiré."""
        return utcnow() >= self.expires_at

    def is_valid(self) -> bool:
        """
        Vérifie si le token est valide.

        Returns:
            True si non utilisé ET non expiré.
        """
        if self.used:
            return False
        if self.is_expired():
            return False
        return True

    # -------------------------------------------------------------------------
    # Méthodes — Utilisation
    # -------------------------------------------------------------------------

    def use(self) -> None:
        """Marque le token comme utilisé."""
        self.used = True
        self.used_at = utcnow()

    # -------------------------------------------------------------------------
    # Méthodes — Sérialisation
    # -------------------------------------------------------------------------

    def to_dict(self) -> dict:
        """Sérialise le token en dictionnaire (sans le hash)."""
        return {
            "id": self.id,
            "user_id": self.user_id,
            "email": self.email,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "used": self.used,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }

    def __repr__(self) -> str:
        return (
            f"<EmailVerificationToken id={self.id} user_id={self.user_id} "
            f"email={self.email} used={self.used}>"
        )


# =============================================================================
# TABLE : password_reset_tokens
# =============================================================================
# Token envoyé par email lors de "mot de passe oublié".
#
# Durée de vie : 1 heure (PASSWORD_RESET_TTL dans config.py)
# Usage unique : le token est marqué `used=True` après reset.
# Le token est stocké HASHÉ (SHA256 + pepper).
#
# SÉCURITÉ : toujours retourner 200 même si l'email n'existe pas
# (anti-énumération d'utilisateurs).
# =============================================================================

class PasswordResetToken(db.Model):
    """
    Token de réinitialisation de mot de passe (durée : 1h).

    Attributs :
        id          : PK
        token_hash  : Hash SHA256+pepper du token
        user_id     : FK vers users.id
        expires_at  : Date d'expiration (1h)
        used        : True si déjà utilisé
        used_at     : Date d'utilisation
        ip_address  : IP de la demande (traçabilité)
        created_at  : Date de création
    """

    __tablename__ = "password_reset_tokens"

    # -------------------------------------------------------------------------
    # Colonnes
    # -------------------------------------------------------------------------

    id = db.Column(Integer, primary_key=True, autoincrement=True)

    token_hash = db.Column(String(128), unique=True, nullable=False, index=True)

    user_id = db.Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    # Expiration
    expires_at = db.Column(DateTime, nullable=False, index=True)

    # Usage unique
    used = db.Column(Boolean, default=False, nullable=False, index=True)
    used_at = db.Column(DateTime, nullable=True)

    # Traçabilité
    ip_address = db.Column(String(45), nullable=True)

    # Timestamp
    created_at = db.Column(DateTime, default=utcnow, nullable=False)

    # -------------------------------------------------------------------------
    # Relations
    # -------------------------------------------------------------------------

    user = relationship("User", lazy="joined")

    # -------------------------------------------------------------------------
    # Méthodes — Validation
    # -------------------------------------------------------------------------

    def is_expired(self) -> bool:
        """Vérifie si le token est expiré."""
        return utcnow() >= self.expires_at

    def is_valid(self) -> bool:
        """
        Vérifie si le token est valide.

        Returns:
            True si non utilisé ET non expiré.
        """
        if self.used:
            return False
        if self.is_expired():
            return False
        return True

    # -------------------------------------------------------------------------
    # Méthodes — Utilisation
    # -------------------------------------------------------------------------

    def use(self) -> None:
        """Marque le token comme utilisé."""
        self.used = True
        self.used_at = utcnow()

    # -------------------------------------------------------------------------
    # Méthodes — Sérialisation
    # -------------------------------------------------------------------------

    def to_dict(self) -> dict:
        """Sérialise le token en dictionnaire (sans le hash)."""
        return {
            "id": self.id,
            "user_id": self.user_id,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "used": self.used,
            "ip_address": self.ip_address,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }

    def __repr__(self) -> str:
        return (
            f"<PasswordResetToken id={self.id} user_id={self.user_id} "
            f"used={self.used}>"
        )


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    "Session",
    "EmailVerificationToken",
    "PasswordResetToken",
]
