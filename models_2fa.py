# =============================================================================
# INDPNS AUTH — MODÈLES 2FA (TOTP)
# =============================================================================
# Fichier : models_2fa.py
# Rôle    : Table `user_totp` (secret TOTP chiffré + codes de secours hachés)
# Version : 1.0.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# POURQUOI UNE TABLE SÉPARÉE (et pas des colonnes sur `users`) ?
#
#   `db.create_all()` / `ensure_all_tables()` créent les tables MANQUANTES mais
#   n'ajoutent JAMAIS de colonnes à une table existante. Avec une nouvelle
#   table, rien à migrer : elle est créée automatiquement au prochain
#   démarrage, sans toucher aux comptes existants.
#
# STOCKAGE :
#   - `secret_encrypted`   : secret TOTP chiffré avec Fernet (FERNET_KEY)
#   - `recovery_codes`     : liste JSON de hash SHA-256+pepper des codes de
#                            secours (les codes en clair ne sont JAMAIS stockés)
#   - `last_used_step`     : dernier pas TOTP accepté (anti-rejeu)
#   - `is_enabled`         : False = configuration commencée mais pas confirmée
#
# =============================================================================

import json
from typing import List, Optional

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Integer, Text

from extensions import db
from utils_crypto import decrypt, encrypt
from utils_time import utcnow


# =============================================================================
# TABLE : user_totp
# =============================================================================

class UserTotp(db.Model):
    """Configuration 2FA (TOTP) d'un utilisateur. Un seul enregistrement par user."""

    __tablename__ = "user_totp"

    id = db.Column(Integer, primary_key=True, autoincrement=True)

    user_id = db.Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
        index=True,
    )

    secret_encrypted = db.Column(Text, nullable=False)

    is_enabled = db.Column(Boolean, default=False, nullable=False)
    enabled_at = db.Column(DateTime, nullable=True)

    last_used_step = db.Column(BigInteger, nullable=True)

    recovery_codes = db.Column(Text, nullable=True)

    created_at = db.Column(DateTime, default=utcnow, nullable=False)
    updated_at = db.Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    # -------------------------------------------------------------------------
    # Secret
    # -------------------------------------------------------------------------

    def set_secret(self, secret_plain: str) -> None:
        """Chiffre et stocke le secret TOTP."""
        self.secret_encrypted = encrypt(secret_plain)

    def get_secret(self) -> str:
        """Retourne le secret TOTP en clair (déchiffré à la volée)."""
        return decrypt(self.secret_encrypted)

    # -------------------------------------------------------------------------
    # Codes de secours
    # -------------------------------------------------------------------------

    def get_recovery_hashes(self) -> List[str]:
        """Retourne la liste des hash de codes de secours encore valides."""
        if not self.recovery_codes:
            return []
        try:
            data = json.loads(self.recovery_codes)
            return [h for h in data if isinstance(h, str)] if isinstance(data, list) else []
        except (ValueError, TypeError):
            return []

    def set_recovery_hashes(self, hashes: List[str]) -> None:
        """Remplace la liste des hash de codes de secours."""
        self.recovery_codes = json.dumps(list(hashes))

    @property
    def recovery_remaining(self) -> int:
        """Nombre de codes de secours encore utilisables."""
        return len(self.get_recovery_hashes())

    # -------------------------------------------------------------------------
    # Divers
    # -------------------------------------------------------------------------

    def __repr__(self) -> str:
        return f"<UserTotp user_id={self.user_id} enabled={self.is_enabled}>"


__all__ = ["UserTotp"]
