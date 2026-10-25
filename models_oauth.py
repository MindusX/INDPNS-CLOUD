# =============================================================================
# INDPNS AUTH — MODÈLES OAUTH 2.0
# =============================================================================
# Fichier : models_oauth.py
# Rôle    : Modèles SQLAlchemy pour les entités OAuth 2.0 + OIDC
# Version : 1.1.0 (Ajout du champ owner_user_id)
# Auteur  : MindusX / Indpns
# =============================================================================
#
# CORRECTIONS v1.1.0 :
#   - ⭐ Ajout du champ `owner_user_id` sur OAuthClient
#     → Permet à un utilisateur de créer et gérer ses propres clients OAuth
#     → Nécessaire pour la page /oauth-clients (console développeur)
#
# Ce fichier définit les 4 tables du protocole OAuth 2.0 :
#
#   1. auth_clients               → Les produits Indpns consommateurs
#   2. auth_authorizations        → Les consentements utilisateur
#   3. auth_authorization_codes   → Les codes temporaires (5 min)
#   4. auth_tokens                → Les access + refresh tokens émis
#
# =============================================================================

import secrets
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
from utils_crypto import (
    hash_token,
    verify_token_hash,
    constant_time_compare,
)
from utils_time import utcnow


# =============================================================================
# TABLE : auth_clients
# =============================================================================

class OAuthClient(db.Model):
    """
    Client OAuth 2.0 (produit Indpns consommateur ou app externe).

    Attributs :
        id                  : PK
        client_id           : Identifiant public (ex: "mindus-data-a1b2c3d4")
        client_secret_hash  : Hash SHA256+pepper du secret
        name                : Nom affiché
        description         : Description (optionnel)
        logo_url            : URL du logo (pour /consent)
        homepage_url        : URL du site du produit
        redirect_uris       : Liste des URIs autorisées (JSONB)
        allowed_scopes      : Liste des scopes autorisés (JSONB)
        is_confidential     : True = server-side, False = SPA/mobile
        is_active           : False = client désactivé
        owner_email         : Email du responsable (optionnel, legacy)
        owner_user_id       : ⭐ FK vers users.id (propriétaire du client)
        created_at          : Date de création
        updated_at          : Date de dernière modification
    """

    __tablename__ = "auth_clients"

    # -------------------------------------------------------------------------
    # Colonnes
    # -------------------------------------------------------------------------

    id = db.Column(Integer, primary_key=True, autoincrement=True)

    # Identifiant public du client (URL-safe)
    client_id = db.Column(String(100), unique=True, nullable=False, index=True)

    # Hash SHA256+pepper du secret (JAMAIS le secret en clair)
    client_secret_hash = db.Column(String(128), nullable=False)

    # Métadonnées
    name = db.Column(String(255), nullable=False)
    description = db.Column(Text, nullable=True)
    logo_url = db.Column(Text, nullable=True)
    homepage_url = db.Column(Text, nullable=True)

    # Listes JSONB
    redirect_uris = db.Column(JSONB, nullable=False, default=list)
    allowed_scopes = db.Column(JSONB, nullable=False, default=list)

    # Type de client
    is_confidential = db.Column(Boolean, default=True, nullable=False)
    is_active = db.Column(Boolean, default=True, nullable=False)

    # Responsable (email legacy)
    owner_email = db.Column(String(254), nullable=True)

    # ⭐ Propriétaire du client (FK vers users.id)
    owner_user_id = db.Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    # Timestamps
    created_at = db.Column(DateTime, default=utcnow, nullable=False)
    updated_at = db.Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    # -------------------------------------------------------------------------
    # Relations
    # -------------------------------------------------------------------------

    # ⭐ Relation vers le propriétaire
    owner = relationship("User", foreign_keys=[owner_user_id], lazy="joined")

    authorizations = relationship(
        "OAuthAuthorization",
        back_populates="client",
        cascade="all, delete-orphan",
        lazy="dynamic",
    )

    tokens = relationship(
        "OAuthToken",
        back_populates="client",
        cascade="all, delete-orphan",
        lazy="dynamic",
    )

    # -------------------------------------------------------------------------
    # Contraintes
    # -------------------------------------------------------------------------

    __table_args__ = (
        Index("ix_auth_clients_active", "is_active"),
        Index("ix_auth_clients_confidential", "is_confidential"),
        Index("ix_auth_clients_owner", "owner_user_id"),
    )

    # -------------------------------------------------------------------------
    # Méthodes — Génération
    # -------------------------------------------------------------------------

    @staticmethod
    def generate_client_id(name: str) -> str:
        """Génère un client_id lisible à partir du nom."""
        import re
        slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
        slug = slug[:32] or "client"
        suffix = secrets.token_hex(4)
        return f"{slug}-{suffix}"

    @staticmethod
    def generate_client_secret() -> str:
        """Génère un client_secret (URL-safe, 64 chars)."""
        return secrets.token_urlsafe(48)

    # -------------------------------------------------------------------------
    # Méthodes — Gestion du secret
    # -------------------------------------------------------------------------

    def set_secret(self, secret: str) -> None:
        """Définit (ou remplace) le client_secret."""
        self.client_secret_hash = hash_token(secret)

    def check_secret(self, secret: str) -> bool:
        """Vérifie qu'un client_secret correspond à celui du client."""
        if not secret or not self.client_secret_hash:
            return False
        return verify_token_hash(secret, self.client_secret_hash)

    # -------------------------------------------------------------------------
    # Méthodes — Validation redirect_uri
    # -------------------------------------------------------------------------

    def is_redirect_uri_allowed(self, uri: str) -> bool:
        """Vérifie qu'une redirect_uri est exactement dans la whitelist."""
        if not uri or not self.redirect_uris:
            return False
        return uri in self.redirect_uris

    def get_redirect_uris(self) -> list:
        """Retourne la liste des redirect_uris autorisées."""
        return list(self.redirect_uris or [])

    # -------------------------------------------------------------------------
    # Méthodes — Validation scopes
    # -------------------------------------------------------------------------

    def has_scope(self, scope: str) -> bool:
        """Vérifie qu'un scope est autorisé pour ce client."""
        if not scope:
            return False
        return scope in (self.allowed_scopes or [])

    def validate_scopes(self, requested_scopes: list) -> tuple:
        """Valide une liste de scopes demandés."""
        if not requested_scopes:
            return True, []
        invalid = [s for s in requested_scopes if not self.has_scope(s)]
        return len(invalid) == 0, invalid

    def get_allowed_scopes(self) -> list:
        """Retourne la liste des scopes autorisés."""
        return list(self.allowed_scopes or [])

    # -------------------------------------------------------------------------
    # Méthodes — Statut
    # -------------------------------------------------------------------------

    def is_usable(self) -> bool:
        """Vérifie que le client peut être utilisé."""
        if not self.is_active:
            return False
        if not self.redirect_uris:
            return False
        return True

    # -------------------------------------------------------------------------
    # Méthodes — Sérialisation
    # -------------------------------------------------------------------------

    def to_dict(self) -> dict:
        """Sérialise le client en dictionnaire PUBLIC (pour /consent)."""
        return {
            "client_id": self.client_id,
            "name": self.name,
            "description": self.description,
            "logo_url": self.logo_url,
            "homepage_url": self.homepage_url,
        }

    def to_dict_admin(self) -> dict:
        """Sérialise le client en dictionnaire ADMIN."""
        return {
            "id": self.id,
            "client_id": self.client_id,
            "name": self.name,
            "description": self.description,
            "logo_url": self.logo_url,
            "homepage_url": self.homepage_url,
            "redirect_uris": self.get_redirect_uris(),
            "allowed_scopes": self.get_allowed_scopes(),
            "is_confidential": self.is_confidential,
            "is_active": self.is_active,
            "owner_email": self.owner_email,
            "owner_user_id": self.owner_user_id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }

    def __repr__(self) -> str:
        return f"<OAuthClient id={self.id} client_id={self.client_id} name={self.name}>"


# =============================================================================
# TABLE : auth_authorizations
# =============================================================================

class OAuthAuthorization(db.Model):
    """Consentement d'un utilisateur pour un client OAuth."""

    __tablename__ = "auth_authorizations"

    id = db.Column(Integer, primary_key=True, autoincrement=True)

    user_id = db.Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    client_id = db.Column(
        Integer,
        ForeignKey("auth_clients.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    scopes = db.Column(JSONB, nullable=False, default=list)

    granted_at = db.Column(DateTime, default=utcnow, nullable=False)
    revoked_at = db.Column(DateTime, nullable=True)
    last_used_at = db.Column(DateTime, nullable=True)

    user = relationship("User", back_populates="authorizations")
    client = relationship("OAuthClient", back_populates="authorizations")

    __table_args__ = (
        UniqueConstraint("user_id", "client_id", name="uq_user_client_auth"),
        Index("ix_auth_authorizations_active", "user_id", "revoked_at"),
    )

    def is_active(self) -> bool:
        return self.revoked_at is None

    def revoke(self) -> None:
        self.revoked_at = utcnow()

    def record_usage(self) -> None:
        self.last_used_at = utcnow()

    def has_scope(self, scope: str) -> bool:
        if not self.is_active():
            return False
        return scope in (self.scopes or [])

    def covers_scopes(self, requested_scopes: list) -> bool:
        if not self.is_active():
            return False
        current = set(self.scopes or [])
        return set(requested_scopes).issubset(current)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "client_id": self.client_id,
            "client_name": self.client.name if self.client else None,
            "scopes": list(self.scopes or []),
            "granted_at": self.granted_at.isoformat() if self.granted_at else None,
            "revoked_at": self.revoked_at.isoformat() if self.revoked_at else None,
            "last_used_at": self.last_used_at.isoformat() if self.last_used_at else None,
            "is_active": self.is_active(),
        }

    def __repr__(self) -> str:
        return (
            f"<OAuthAuthorization id={self.id} user_id={self.user_id} "
            f"client_id={self.client_id} active={self.is_active()}>"
        )


# =============================================================================
# TABLE : auth_authorization_codes
# =============================================================================

class OAuthAuthorizationCode(db.Model):
    """Code d'autorisation OAuth 2.0 (durée : 5 minutes)."""

    __tablename__ = "auth_authorization_codes"

    id = db.Column(Integer, primary_key=True, autoincrement=True)

    code_hash = db.Column(String(128), unique=True, nullable=False, index=True)

    user_id = db.Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    client_id = db.Column(
        Integer,
        ForeignKey("auth_clients.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    redirect_uri = db.Column(Text, nullable=False)
    scopes = db.Column(JSONB, nullable=False, default=list)

    code_challenge = db.Column(String(128), nullable=True)
    code_challenge_method = db.Column(String(10), nullable=True)

    expires_at = db.Column(DateTime, nullable=False)

    used = db.Column(Boolean, default=False, nullable=False)
    used_at = db.Column(DateTime, nullable=True)

    created_at = db.Column(DateTime, default=utcnow, nullable=False)

    user = relationship("User", lazy="joined")
    client = relationship("OAuthClient", lazy="joined")

    __table_args__ = (
        Index("ix_auth_codes_expires", "expires_at"),
        Index("ix_auth_codes_used", "used"),
    )

    def is_expired(self) -> bool:
        return utcnow() >= self.expires_at

    def is_valid(self) -> bool:
        if self.used:
            return False
        if self.is_expired():
            return False
        return True

    def use(self) -> None:
        self.used = True
        self.used_at = utcnow()

    def has_pkce(self) -> bool:
        return self.code_challenge is not None

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "scopes": list(self.scopes or []),
            "has_pkce": self.has_pkce(),
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "used": self.used,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }

    def __repr__(self) -> str:
        return (
            f"<OAuthAuthorizationCode id={self.id} user_id={self.user_id} "
            f"client_id={self.client_id} used={self.used}>"
        )


# =============================================================================
# TABLE : auth_tokens
# =============================================================================

class OAuthToken(db.Model):
    """Token OAuth 2.0 (access + refresh)."""

    __tablename__ = "auth_tokens"

    id = db.Column(Integer, primary_key=True, autoincrement=True)

    access_token_hash = db.Column(
        String(128), unique=True, nullable=True, index=True
    )

    refresh_token_hash = db.Column(
        String(128), unique=True, nullable=True, index=True
    )

    user_id = db.Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    client_id = db.Column(
        Integer,
        ForeignKey("auth_clients.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    scopes = db.Column(JSONB, nullable=False, default=list)

    access_expires_at = db.Column(DateTime, nullable=True)
    refresh_expires_at = db.Column(DateTime, nullable=True)

    revoked = db.Column(Boolean, default=False, nullable=False, index=True)
    revoked_at = db.Column(DateTime, nullable=True)

    rotated_from_id = db.Column(Integer, nullable=True, index=True)

    user_agent = db.Column(String(255), nullable=True)
    ip_address = db.Column(String(45), nullable=True)

    created_at = db.Column(DateTime, default=utcnow, nullable=False)
    last_used_at = db.Column(DateTime, nullable=True)

    user = relationship("User", back_populates="tokens")
    client = relationship("OAuthClient", back_populates="tokens")

    __table_args__ = (
        Index("ix_auth_tokens_user_client", "user_id", "client_id"),
        Index("ix_auth_tokens_access_expires", "access_expires_at"),
        Index("ix_auth_tokens_refresh_expires", "refresh_expires_at"),
    )

    def is_access_valid(self) -> bool:
        if self.revoked:
            return False
        if not self.access_token_hash:
            return False
        if self.access_expires_at and self.access_expires_at < utcnow():
            return False
        return True

    def is_refresh_valid(self) -> bool:
        if self.revoked:
            return False
        if not self.refresh_token_hash:
            return False
        if self.refresh_expires_at and self.refresh_expires_at < utcnow():
            return False
        return True

    def revoke(self) -> None:
        self.revoked = True
        self.revoked_at = utcnow()

    def record_usage(self) -> None:
        self.last_used_at = utcnow()

    def has_scope(self, scope: str) -> bool:
        return scope in (self.scopes or [])

    def covers_scopes(self, requested_scopes: list) -> bool:
        current = set(self.scopes or [])
        return set(requested_scopes).issubset(current)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "client_id": self.client_id,
            "scopes": list(self.scopes or []),
            "access_expires_at": (
                self.access_expires_at.isoformat() if self.access_expires_at else None
            ),
            "refresh_expires_at": (
                self.refresh_expires_at.isoformat() if self.refresh_expires_at else None
            ),
            "revoked": self.revoked,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_used_at": (
                self.last_used_at.isoformat() if self.last_used_at else None
            ),
        }

    def __repr__(self) -> str:
        return (
            f"<OAuthToken id={self.id} user_id={self.user_id} "
            f"client_id={self.client_id} revoked={self.revoked}>"
        )


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    "OAuthClient",
    "OAuthAuthorization",
    "OAuthAuthorizationCode",
    "OAuthToken",
]
