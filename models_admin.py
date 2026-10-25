# =============================================================================
# INDPNS AUTH — MODÈLES ADMIN & SIGNING KEYS
# =============================================================================
# Fichier : models_admin.py
# Rôle    : Administration + gestion des clés de signature JWT
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier définit les 2 tables critiques pour l'administration et la
# sécurité cryptographique :
#
#   1. admin_users    → Utilisateurs administrateurs d'Indpns Auth
#                       (rôles : admin, super_admin)
#
#   2. signing_keys   → Clés de signature des JWT (RS256)
#                       Génération, rotation, JWKS
#
# DÉCISIONS APPLIQUÉES :
#   - RS256 dès le MVP (JWKS utile, meilleure sécurité)
#   - Clé privée CHIFFRÉE avec Fernet en DB
#   - Rotation automatique tous les 90 jours (SIGNING_KEY_ROTATION_DAYS)
#
# NOTE NEON :
#   Compatible Neon PostgreSQL serverless. Aucune modification nécessaire.
#
# =============================================================================

import json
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
from sqlalchemy.orm import relationship

from extensions import db
from utils_crypto import decrypt, encrypt
from utils_time import utcnow


# =============================================================================
# TABLE : admin_users
# =============================================================================
# Utilisateurs ayant accès à l'interface /admin.
#
# Un admin est TOUJOURS un user Indpns (FK vers users.id) auquel on ajoute
# un rôle spécifique.
#
# Rôles :
#   - "admin"        : Accès en lecture + actions limitées
#   - "super_admin"  : Accès total (créer/supprimer clients, gérer admins)
# =============================================================================

class AdminUser(db.Model):
    """
    Utilisateur administrateur d'Indpns Auth.

    Attributs :
        id          : PK
        user_id     : FK vers users.id (UNIQUE)
        role        : "admin" ou "super_admin"
        granted_by  : FK vers users.id (qui a accordé le rôle)
        granted_at  : Date d'attribution du rôle
    """

    __tablename__ = "admin_users"

    # -------------------------------------------------------------------------
    # Colonnes
    # -------------------------------------------------------------------------

    id = db.Column(Integer, primary_key=True, autoincrement=True)

    user_id = db.Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
        index=True,
    )

    # Rôle : "admin" ou "super_admin"
    role = db.Column(String(50), default="admin", nullable=False, index=True)

    # Qui a accordé ce rôle (traçabilité)
    granted_by = db.Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    granted_at = db.Column(DateTime, default=utcnow, nullable=False)

    # -------------------------------------------------------------------------
    # Relations
    # -------------------------------------------------------------------------

    # Relation principale vers l'user admin
    user = relationship("User", foreign_keys=[user_id], lazy="joined")

    # Relation vers celui qui a accordé (peut être NULL)
    grantor = relationship("User", foreign_keys=[granted_by], lazy="selectin")

    # -------------------------------------------------------------------------
    # Contraintes
    # -------------------------------------------------------------------------

    __table_args__ = (
        Index("ix_admin_users_role", "role"),
    )

    # -------------------------------------------------------------------------
    # Méthodes — Vérification de rôle
    # -------------------------------------------------------------------------

    def is_super_admin(self) -> bool:
        """Vérifie si l'admin a le rôle super_admin."""
        return self.role == "super_admin"

    def is_admin(self) -> bool:
        """Vérifie si l'admin a le rôle admin (ou supérieur)."""
        return self.role in ("admin", "super_admin")

    def has_role(self, role: str) -> bool:
        """
        Vérifie si l'admin a un rôle spécifique.

        Args:
            role: Rôle à vérifier ("admin" ou "super_admin").

        Returns:
            True si l'admin a ce rôle.
        """
        return self.role == role

    # -------------------------------------------------------------------------
    # Méthodes — Sérialisation
    # -------------------------------------------------------------------------

    def to_dict(self) -> dict:
        """Sérialise l'admin en dictionnaire."""
        return {
            "id": self.id,
            "user_id": self.user_id,
            "role": self.role,
            "granted_by": self.granted_by,
            "granted_at": self.granted_at.isoformat() if self.granted_at else None,
        }

    def to_dict_full(self) -> dict:
        """Sérialise l'admin avec les infos de l'user."""
        data = self.to_dict()
        if self.user:
            data["email"] = self.user.primary_email
            data["display_name"] = self.user.display_name
            data["username"] = self.user.username
        return data

    def __repr__(self) -> str:
        return f"<AdminUser id={self.id} user_id={self.user_id} role={self.role}>"


# =============================================================================
# TABLE : signing_keys
# =============================================================================
# Clés de signature des JWT (RS256).
#
# Chaque clé a :
#   - Un `kid` (Key ID) unique, utilisé dans le header JWT
#   - Une clé PUBLIQUE (PEM, en clair, exposée via JWKS)
#   - Une clé PRIVÉE (PEM, CHIFFRÉE avec Fernet en DB)
#   - Un statut actif/inactif
#
# Rotation :
#   - Une seule clé active à la fois (is_active=True)
#   - À la rotation, l'ancienne reste "active" pendant une période de grâce
#     pour permettre la validation des JWT en circulation (24h)
#   - Puis elle est marquée `is_active=False` et `rotated_at` est renseigné
#
# JWKS :
#   - Expose TOUTES les clés publiques (actives + anciennes non révoquées)
#   - Permet aux clients de valider les JWT signés avec n'importe quelle clé
# =============================================================================

class SigningKey(db.Model):
    """
    Clé de signature JWT (RS256).

    Attributs :
        id                    : PK
        kid                   : Key ID (unique, utilisé dans le header JWT)
        algorithm             : "RS256" (défaut)
        public_key_pem        : Clé publique au format PEM (en clair)
        private_key_encrypted : Clé privée au format PEM (CHIFFRÉE Fernet)
        is_active             : True si la clé est active (signature)
        created_at            : Date de création
        rotated_at            : Date de rotation (NULL si encore active)
    """

    __tablename__ = "signing_keys"

    # -------------------------------------------------------------------------
    # Colonnes
    # -------------------------------------------------------------------------

    id = db.Column(Integer, primary_key=True, autoincrement=True)

    # Key ID (unique, ex: "key-a1b2c3d4")
    kid = db.Column(String(64), unique=True, nullable=False, index=True)

    # Algorithme (RS256 par défaut)
    algorithm = db.Column(String(10), default="RS256", nullable=False)

    # Clé publique (PEM, en clair, exposée dans JWKS)
    public_key_pem = db.Column(Text, nullable=True)

    # Clé privée (PEM, CHIFFRÉE avec Fernet)
    private_key_encrypted = db.Column(Text, nullable=False)

    # Statut
    is_active = db.Column(Boolean, default=True, nullable=False, index=True)

    # Timestamps
    created_at = db.Column(DateTime, default=utcnow, nullable=False)
    rotated_at = db.Column(DateTime, nullable=True)

    # -------------------------------------------------------------------------
    # Contraintes
    # -------------------------------------------------------------------------

    __table_args__ = (
        Index("ix_signing_keys_active_created", "is_active", "created_at"),
    )

    # -------------------------------------------------------------------------
    # Méthodes — Récupération
    # -------------------------------------------------------------------------

    @staticmethod
    def get_active() -> "SigningKey":
        """
        Récupère la clé de signature ACTIVE (celle utilisée pour signer).

        Returns:
            La SigningKey active, ou None si aucune n'existe.
        """
        return (
            db.session.query(SigningKey)
            .filter(SigningKey.is_active.is_(True))
            .order_by(SigningKey.created_at.desc())
            .first()
        )

    @staticmethod
    def get_all_public_keys() -> list:
        """
        Récupère TOUTES les clés publiques (pour JWKS).

        Inclut les clés actives ET les clés rotées (mais non supprimées)
        pour permettre la validation des anciens JWT.

        Returns:
            Liste des SigningKey ayant une clé publique.
        """
        return (
            db.session.query(SigningKey)
            .filter(SigningKey.public_key_pem.isnot(None))
            .order_by(SigningKey.created_at.desc())
            .all()
        )

    # -------------------------------------------------------------------------
    # Méthodes — Génération
    # -------------------------------------------------------------------------

    @staticmethod
    def generate_new(algorithm: str = "RS256", key_size: int = 2048) -> "SigningKey":
        """
        Génère une nouvelle paire de clés RSA.

        ⚠️ N'active PAS la clé automatiquement. Utiliser `rotate()` pour ça.

        Args:
            algorithm: Algorithme ("RS256").
            key_size: Taille de la clé RSA (2048 ou 4096).

        Returns:
            La SigningKey créée (non commitée).

        Raises:
            ValueError: Si l'algorithme n'est pas supporté.
        """
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        if algorithm != "RS256":
            raise ValueError(f"Algorithme non supporté : {algorithm}")

        # Génère la paire de clés RSA
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
        )

        # Sérialise la clé privée en PEM (PKCS8, sans chiffrement local car
        # on la chiffre nous-mêmes avec Fernet)
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")

        # Sérialise la clé publique en PEM
        public_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

        # Génère un kid unique
        kid = f"key-{secrets.token_hex(8)}"

        # Chiffre la clé privée avec Fernet
        encrypted_private = encrypt(private_pem)

        signing_key = SigningKey(
            kid=kid,
            algorithm=algorithm,
            public_key_pem=public_pem,
            private_key_encrypted=encrypted_private,
            is_active=False,  # Activée manuellement via rotate()
        )

        db.session.add(signing_key)
        return signing_key

    # -------------------------------------------------------------------------
    # Méthodes — Rotation
    # -------------------------------------------------------------------------

    @staticmethod
    def rotate(
        algorithm: str = "RS256",
        key_size: int = 2048,
        grace_period_hours: int = 24,
    ) -> "SigningKey":
        """
        Effectue une rotation complète des clés de signature.

        Étapes :
          1. Désactive toutes les clés actives (mais les garde pour JWKS)
          2. Génère une nouvelle clé
          3. L'active

        Args:
            algorithm: Algorithme ("RS256").
            key_size: Taille de la clé RSA.
            grace_period_hours: Durée de grâce (non utilisée pour l'instant,
                                mais gardée pour extensibilité V1).

        Returns:
            La nouvelle SigningKey active.
        """
        # Désactive toutes les clés actives
        db.session.query(SigningKey).filter(
            SigningKey.is_active.is_(True)
        ).update(
            {
                "is_active": False,
                "rotated_at": utcnow(),
            },
            synchronize_session=False,
        )

        # Génère la nouvelle clé
        new_key = SigningKey.generate_new(algorithm=algorithm, key_size=key_size)
        new_key.is_active = True

        db.session.add(new_key)
        db.session.commit()

        return new_key

    # -------------------------------------------------------------------------
    # Méthodes — Récupération de la clé privée déchiffrée
    # -------------------------------------------------------------------------

    def load_private_key(self):
        """
        Déchiffre et retourne la clé privée.

        Returns:
            La clé privée (objet cryptography).

        Raises:
            ValueError: Si le déchiffrement échoue.
        """
        from cryptography.hazmat.primitives import serialization

        # Déchiffre le PEM
        private_pem = decrypt(self.private_key_encrypted)

        # Charge l'objet clé
        private_key = serialization.load_pem_private_key(
            private_pem.encode("utf-8"),
            password=None,
        )

        return private_key

    def load_public_key(self):
        """
        Charge et retourne la clé publique.

        Returns:
            La clé publique (objet cryptography).
        """
        from cryptography.hazmat.primitives import serialization

        return serialization.load_pem_public_key(
            self.public_key_pem.encode("utf-8"),
        )

    # -------------------------------------------------------------------------
    # Méthodes — JWKS
    # -------------------------------------------------------------------------

    def get_jwk(self) -> dict:
        """
        Retourne la clé publique au format JWK (RFC 7517).

        Format :
            {
                "kty": "RSA",
                "use": "sig",
                "kid": "key-a1b2c3d4",
                "alg": "RS256",
                "n": "...",   # Modulus (base64url)
                "e": "AQAB",  # Exponent (base64url)
            }

        Returns:
            Dictionnaire JWK.
        """
        import base64

        if not self.public_key_pem:
            return {}

        # Charge la clé publique
        public_key = self.load_public_key()

        # Récupère les nombres RSA
        public_numbers = public_key.public_numbers()

        def int_to_base64url(n: int) -> str:
            """Convertit un entier en base64url sans padding."""
            # Convertit en bytes (big-endian)
            byte_length = (n.bit_length() + 7) // 8
            n_bytes = n.to_bytes(byte_length, byteorder="big")
            # Encode en base64url sans padding
            return base64.urlsafe_b64encode(n_bytes).rstrip(b"=").decode("ascii")

        return {
            "kty": "RSA",
            "use": "sig",
            "kid": self.kid,
            "alg": self.algorithm,
            "n": int_to_base64url(public_numbers.n),
            "e": int_to_base64url(public_numbers.e),
        }

    # -------------------------------------------------------------------------
    # Méthodes — Sérialisation
    # -------------------------------------------------------------------------

    def to_dict(self) -> dict:
        """
        Sérialise la clé en dictionnaire.

        N'inclut JAMAIS la clé privée.
        """
        return {
            "id": self.id,
            "kid": self.kid,
            "algorithm": self.algorithm,
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "rotated_at": self.rotated_at.isoformat() if self.rotated_at else None,
        }

    def __repr__(self) -> str:
        return (
            f"<SigningKey id={self.id} kid={self.kid} "
            f"algorithm={self.algorithm} active={self.is_active}>"
        )


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    "AdminUser",
    "SigningKey",
]
