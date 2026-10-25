# =============================================================================
# INDPNS AUTH — MODÈLES CORE (Utilisateurs + Tokens API)
# =============================================================================
# Fichier : models_core.py
# Rôle    : Modèles SQLAlchemy pour User, UserEmail, UserIdentity, ApiKey
# Version : 1.3.0 (is_admin ROBUSTE + support liste/string)
# Auteur  : MindusX / Indpns
# =============================================================================
#
# CORRECTIONS v1.3.0 :
#   - ⭐ is_admin() ROBUSTE : supporte ADMIN_EMAILS en string OU liste
#   - ⭐ Normalisation systématique en lowercase
#   - ⭐ Logs de debug clairs
#   - ⭐ Méthode is_admin() ne dépend plus du format de la config
#
# CORRECTIONS v1.2.0 :
#   - ⭐ Admin détecté par EMAIL (variable ADMIN_EMAILS)
#   - ⭐ Correction de l'indentation de is_admin() et get_admin_role()
#
# =============================================================================

from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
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
from utils_crypto import hash_password, verify_password
from utils_time import utcnow


# =============================================================================
# TABLE : users
# =============================================================================

class User(db.Model):
    """
    Compte utilisateur Indpns.
    """
    __tablename__ = "users"

    id = db.Column(Integer, primary_key=True, autoincrement=True)
    primary_email = db.Column(String(254), unique=True, nullable=False)
    primary_email_lower = db.Column(String(254), unique=True, nullable=False, index=True)

    email_verified = db.Column(Boolean, default=False, nullable=False)
    email_verified_at = db.Column(DateTime, nullable=True)

    display_name = db.Column(String(255), nullable=False)
    username = db.Column(String(32), unique=True, nullable=True, index=True)
    avatar_url = db.Column(Text, nullable=True)

    password_hash = db.Column(String(255), nullable=True)

    phone_number = db.Column(String(50), nullable=True)
    phone_verified = db.Column(Boolean, default=False, nullable=False)

    locale = db.Column(String(10), default="fr", nullable=False)
    timezone = db.Column(String(50), default="UTC", nullable=False)

    is_active = db.Column(Boolean, default=True, nullable=False)
    is_locked = db.Column(Boolean, default=False, nullable=False)
    locked_until = db.Column(DateTime, nullable=True)
    failed_login_count = db.Column(Integer, default=0, nullable=False)

    last_login_at = db.Column(DateTime, nullable=True)
    last_login_ip = db.Column(String(45), nullable=True)

    created_at = db.Column(DateTime, default=utcnow, nullable=False)
    updated_at = db.Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    # -------------------------------------------------------------------------
    # Relations
    # -------------------------------------------------------------------------

    emails = relationship(
        "UserEmail",
        back_populates="user",
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    identities = relationship(
        "UserIdentity",
        back_populates="user",
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    sessions = relationship(
        "Session",
        back_populates="user",
        cascade="all, delete-orphan",
        lazy="dynamic",
    )
    tokens = relationship(
        "OAuthToken",
        back_populates="user",
        cascade="all, delete-orphan",
        lazy="dynamic",
    )
    authorizations = relationship(
        "OAuthAuthorization",
        back_populates="user",
        cascade="all, delete-orphan",
        lazy="dynamic",
    )

    __table_args__ = (
        Index("ix_users_active_locked", "is_active", "is_locked"),
        Index("ix_users_created_at", "created_at"),
    )

    # -------------------------------------------------------------------------
    # Méthodes — Mot de passe
    # -------------------------------------------------------------------------

    def set_password(self, password: str) -> None:
        """Définit (ou remplace) le mot de passe de l'utilisateur."""
        self.password_hash = hash_password(password)

    def check_password(self, password: str) -> bool:
        """Vérifie qu'un mot de passe correspond à celui de l'utilisateur."""
        if not self.password_hash:
            return False
        return verify_password(password, self.password_hash)

    def has_password(self) -> bool:
        """Retourne True si l'utilisateur a un mot de passe défini."""
        return self.password_hash is not None

    # -------------------------------------------------------------------------
    # Méthodes — Email
    # -------------------------------------------------------------------------

    def mark_email_verified(self) -> None:
        """Marque l'email principal comme vérifié."""
        self.email_verified = True
        self.email_verified_at = utcnow()

    def get_primary_email_normalized(self) -> str:
        """Retourne l'email principal en lowercase."""
        return self.primary_email_lower

    # -------------------------------------------------------------------------
    # Méthodes — Statut du compte
    # -------------------------------------------------------------------------

    def is_account_locked(self) -> bool:
        """Vérifie si le compte est actuellement verrouillé."""
        if not self.is_locked:
            return False
        if self.locked_until and self.locked_until < utcnow():
            self.is_locked = False
            self.locked_until = None
            self.failed_login_count = 0
            return False
        return True

    def lock_account(self, duration_seconds: int) -> None:
        """Verrouille le compte pour une durée donnée."""
        from utils_time import now_plus_seconds
        self.is_locked = True
        self.locked_until = now_plus_seconds(duration_seconds)

    def unlock_account(self) -> None:
        """Déverrouille le compte et réinitialise le compteur d'échecs."""
        self.is_locked = False
        self.locked_until = None
        self.failed_login_count = 0

    def can_login(self) -> bool:
        """Vérifie si l'utilisateur peut se connecter."""
        if not self.is_active:
            return False
        if self.is_account_locked():
            return False
        return True

    # -------------------------------------------------------------------------
    # Méthodes — Traçabilité
    # -------------------------------------------------------------------------

    def record_login(self, ip_address: str = None) -> None:
        """Enregistre une connexion réussie."""
        self.last_login_at = utcnow()
        self.last_login_ip = ip_address
        self.failed_login_count = 0
        self.is_locked = False
        self.locked_until = None

    def record_failed_login(self, max_attempts: int = 5, lockout_seconds: int = 900) -> bool:
        """Enregistre une tentative de connexion échouée."""
        self.failed_login_count += 1
        if self.failed_login_count >= max_attempts:
            self.lock_account(lockout_seconds)
            return True
        return False

    # -------------------------------------------------------------------------
    # ⭐ Méthodes — Admin (v1.3.0 : ROBUSTE)
    # -------------------------------------------------------------------------

    @staticmethod
    def _normalize_admin_emails(raw_value) -> list:
        """
        Normalise ADMIN_EMAILS en liste lowercase, peu importe le format.

        Accepte : liste, tuple, set, string avec virgules/espaces/points-virgules.

        Returns:
            Liste de strings lowercase dédoublonnée.
        """
        if not raw_value:
            return []

        # Cas 1 : déjà une liste/tuple/set
        if isinstance(raw_value, (list, tuple, set)):
            candidates = list(raw_value)
        else:
            # Cas 2 : string → on découpe sur TOUS les séparateurs possibles
            normalized = str(raw_value)
            for sep in [";", "\n", "\r", "\t", "|"]:
                normalized = normalized.replace(sep, ",")
            candidates = normalized.split(",")

        # Nettoie + lowercase + dédoublonne
        seen = set()
        result = []
        for item in candidates:
            email = str(item).strip().lower()
            if email and email not in seen:
                seen.add(email)
                result.append(email)

        return result

    def is_admin(self) -> bool:
        """
        Vérifie si l'utilisateur est administrateur.

        ⭐ v1.3.0 ROBUSTE :
            - Récupère ADMIN_EMAILS depuis la config Flask
            - Normalise TOUJOURS en liste lowercase
            - Supporte string OU liste
            - Compare l'email principal ET les emails secondaires

        Returns:
            True si l'utilisateur est admin, False sinon.
        """
        try:
            from flask import current_app
            if not current_app:
                return False

            # ⭐ Récupère et normalise
            raw = current_app.config.get("ADMIN_EMAILS", [])
            admin_emails = self._normalize_admin_emails(raw)

            # Log de debug (une seule fois par requête grâce au flag)
            try:
                import logging
                _logger = logging.getLogger(__name__)
                if not getattr(self, "_admin_debug_logged", False):
                    _logger.info(
                        f"🔍 is_admin : user_email={self.primary_email!r} "
                        f"admin_emails={admin_emails!r}"
                    )
                    self._admin_debug_logged = True
            except Exception:
                pass

            if not admin_emails:
                return False

            # Vérifie l'email principal
            user_email = (self.primary_email or "").strip().lower()
            if user_email and user_email in admin_emails:
                return True

            # Vérifie aussi les emails secondaires (UserEmail)
            try:
                secondary_emails = (
                    db.session.query(UserEmail.email_lower)
                    .filter(UserEmail.user_id == self.id)
                    .all()
                )
                for (email_lower,) in secondary_emails:
                    if email_lower and email_lower.strip().lower() in admin_emails:
                        return True
            except Exception:
                pass

            return False

        except Exception as e:
            import logging
            logging.getLogger(__name__).warning(f"Erreur is_admin : {e}")
            return False

    def get_admin_role(self) -> str:
        """
        Retourne le rôle admin de l'utilisateur.

        Returns:
            "super_admin" si admin, sinon None.
        """
        if self.is_admin():
            return "super_admin"
        return None

    # -------------------------------------------------------------------------
    # Méthodes — Sérialisation
    # -------------------------------------------------------------------------

    def to_dict(self) -> dict:
        """Sérialise l'utilisateur en dictionnaire PUBLIC."""
        return {
            "id": self.id,
            "email": self.primary_email,
            "email_verified": self.email_verified,
            "display_name": self.display_name,
            "username": self.username,
            "avatar_url": self.avatar_url,
            "locale": self.locale,
            "timezone": self.timezone,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }

    def to_dict_full(self) -> dict:
        """Sérialise l'utilisateur en dictionnaire COMPLET."""
        return {
            "id": self.id,
            "primary_email": self.primary_email,
            "primary_email_lower": self.primary_email_lower,
            "email_verified": self.email_verified,
            "email_verified_at": (
                self.email_verified_at.isoformat() if self.email_verified_at else None
            ),
            "display_name": self.display_name,
            "username": self.username,
            "avatar_url": self.avatar_url,
            "has_password": self.has_password(),
            "phone_number": self.phone_number,
            "phone_verified": self.phone_verified,
            "locale": self.locale,
            "timezone": self.timezone,
            "is_active": self.is_active,
            "is_locked": self.is_locked,
            "locked_until": (
                self.locked_until.isoformat() if self.locked_until else None
            ),
            "failed_login_count": self.failed_login_count,
            "last_login_at": (
                self.last_login_at.isoformat() if self.last_login_at else None
            ),
            "last_login_ip": self.last_login_ip,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "is_admin": self.is_admin(),
            "admin_role": self.get_admin_role(),
        }

    def to_oidc_claims(self, scopes: list = None) -> dict:
        """Sérialise l'utilisateur en claims OIDC."""
        if scopes is None:
            scopes = ["openid", "profile", "email"]

        claims = {"sub": str(self.id)}

        if "email" in scopes:
            claims["email"] = self.primary_email
            claims["email_verified"] = self.email_verified

        if "profile" in scopes:
            claims["name"] = self.display_name
            claims["preferred_username"] = self.username
            claims["picture"] = self.avatar_url
            claims["locale"] = self.locale
            claims["zoneinfo"] = self.timezone

        if "profile.full" in scopes:
            claims["phone_number"] = self.phone_number
            claims["phone_number_verified"] = self.phone_verified

        return claims

    def __repr__(self) -> str:
        return f"<User id={self.id} email={self.primary_email}>"

    def __str__(self) -> str:
        return self.display_name or self.primary_email


# =============================================================================
# TABLE : user_emails
# =============================================================================

class UserEmail(db.Model):
    """Email secondaire d'un utilisateur."""
    __tablename__ = "user_emails"

    id = db.Column(Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    email = db.Column(String(254), nullable=False)
    email_lower = db.Column(String(254), nullable=False, index=True)

    is_primary = db.Column(Boolean, default=False, nullable=False)
    is_verified = db.Column(Boolean, default=False, nullable=False)
    verified_at = db.Column(DateTime, nullable=True)

    created_at = db.Column(DateTime, default=utcnow, nullable=False)

    user = relationship("User", back_populates="emails")

    __table_args__ = (
        UniqueConstraint("user_id", "email_lower", name="uq_user_email"),
        Index("ix_user_emails_email_lower", "email_lower"),
    )

    def mark_verified(self) -> None:
        """Marque cet email comme vérifié."""
        self.is_verified = True
        self.verified_at = utcnow()

    def to_dict(self) -> dict:
        """Sérialise l'email en dictionnaire."""
        return {
            "id": self.id,
            "email": self.email,
            "is_primary": self.is_primary,
            "is_verified": self.is_verified,
            "verified_at": self.verified_at.isoformat() if self.verified_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }

    def __repr__(self) -> str:
        return f"<UserEmail id={self.id} email={self.email} user_id={self.user_id}>"


# =============================================================================
# TABLE : user_identities
# =============================================================================

class UserIdentity(db.Model):
    """Identité OAuth externe liée à un user Indpns."""
    __tablename__ = "user_identities"

    id = db.Column(Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    provider = db.Column(String(50), nullable=False, index=True)
    provider_user_id = db.Column(String(255), nullable=False)
    provider_data = db.Column(JSONB, nullable=True)

    access_token = db.Column(Text, nullable=True)
    refresh_token = db.Column(Text, nullable=True)
    expires_at = db.Column(DateTime, nullable=True)

    created_at = db.Column(DateTime, default=utcnow, nullable=False)
    updated_at = db.Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    user = relationship("User", back_populates="identities")

    __table_args__ = (
        UniqueConstraint(
            "provider",
            "provider_user_id",
            name="uq_provider_user",
        ),
        UniqueConstraint(
            "user_id",
            "provider",
            name="uq_user_provider",
        ),
        Index("ix_user_identities_provider_user", "provider", "provider_user_id"),
    )

    def is_token_expired(self) -> bool:
        """Vérifie si le token provider est expiré."""
        if not self.expires_at:
            return False
        return self.expires_at < utcnow()

    def set_provider_tokens(
        self,
        access_token: str = None,
        refresh_token: str = None,
        expires_at: datetime = None,
    ) -> None:
        """Stocke les tokens provider (chiffrés avec Fernet)."""
        from utils_crypto import encrypt
        if access_token:
            self.access_token = encrypt(access_token)
        if refresh_token:
            self.refresh_token = encrypt(refresh_token)
        if expires_at:
            self.expires_at = expires_at

    def get_provider_access_token(self) -> str:
        """Récupère le token d'accès provider (déchiffré)."""
        from utils_crypto import decrypt
        if not self.access_token:
            return None
        try:
            return decrypt(self.access_token)
        except ValueError:
            return None

    def get_provider_refresh_token(self) -> str:
        """Récupère le refresh token provider (déchiffré)."""
        from utils_crypto import decrypt
        if not self.refresh_token:
            return None
        try:
            return decrypt(self.refresh_token)
        except ValueError:
            return None

    def to_dict(self) -> dict:
        """Sérialise l'identité en dictionnaire."""
        return {
            "id": self.id,
            "provider": self.provider,
            "provider_user_id": self.provider_user_id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }

    def __repr__(self) -> str:
        return (
            f"<UserIdentity id={self.id} provider={self.provider} "
            f"provider_user_id={self.provider_user_id} user_id={self.user_id}>"
        )


# =============================================================================
# TABLE : api_keys
# =============================================================================

class ApiKey(db.Model):
    """
    Token d'accès personnel (PAT) pour l'API Indpns.
    """
    __tablename__ = "api_keys"

    id = db.Column(Integer, primary_key=True, autoincrement=True)

    user_id = db.Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    name = db.Column(String(255), nullable=False)

    hashed_key = db.Column(String(255), unique=True, nullable=False, index=True)

    scopes = db.Column(String(500), default="", nullable=False)

    status = db.Column(String(50), default="active", nullable=False, index=True)

    last_used = db.Column(DateTime, nullable=True)
    expires_at = db.Column(DateTime, nullable=True)
    created_at = db.Column(DateTime, default=utcnow, nullable=False, index=True)

    user = relationship("User", backref="api_keys_rel")

    __table_args__ = (
        Index("ix_api_keys_user_status", "user_id", "status"),
        Index("ix_api_keys_hashed_key", "hashed_key"),
    )

    def is_active(self) -> bool:
        """Vérifie si le token est actif (non révoqué et non expiré)."""
        if self.status != "active":
            return False
        if self.expires_at and self.expires_at < utcnow():
            return False
        return True

    def is_expired(self) -> bool:
        """Vérifie si le token est expiré."""
        return self.expires_at is not None and self.expires_at < utcnow()

    def is_revoked(self) -> bool:
        """Vérifie si le token est révoqué."""
        return self.status == "revoked"

    def revoke(self) -> None:
        """Révoque le token."""
        self.status = "revoked"

    def record_usage(self) -> None:
        """Enregistre une utilisation du token."""
        self.last_used = utcnow()

    def has_scope(self, scope: str) -> bool:
        """Vérifie si le token a un scope donné."""
        if not self.scopes:
            return False
        return scope in self.scopes.split(",")

    def get_scopes(self) -> list:
        """Retourne la liste des scopes."""
        if not self.scopes:
            return []
        return [s.strip() for s in self.scopes.split(",") if s.strip()]

    def to_dict(self) -> dict:
        """Sérialise le token en dictionnaire PUBLIC."""
        return {
            "id": self.id,
            "user_id": self.user_id,
            "name": self.name,
            "scopes": self.get_scopes(),
            "status": self.status,
            "last_used": self.last_used.isoformat() if self.last_used else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "is_active": self.is_active(),
            "is_expired": self.is_expired(),
            "is_revoked": self.is_revoked(),
        }

    def __repr__(self) -> str:
        return (
            f"<ApiKey id={self.id} name={self.name} "
            f"user_id={self.user_id} status={self.status}>"
        )


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    "User",
    "UserEmail",
    "UserIdentity",
    "ApiKey",
]
