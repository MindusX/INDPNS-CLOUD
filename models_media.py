# =============================================================================
# INDPNS CLOUD — models_media.py
# Photos de profil et de couverture, stockées EN BASE (le disque de Render est
# éphémère). Les images sont redimensionnées côté navigateur (≈ 100–400 Ko).
# =============================================================================
from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, ForeignKey, Integer, LargeBinary, String, UniqueConstraint

from extensions import db


class UserMedia(db.Model):
    """Une image par (utilisateur, type) : type = 'avatar' ou 'cover'."""

    __tablename__ = "user_media"
    __table_args__ = (UniqueConstraint("user_id", "kind", name="uq_user_media_user_kind"),)

    id = db.Column(Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    kind = db.Column(String(16), nullable=False)          # avatar | cover
    mime = db.Column(String(32), nullable=False)
    size = db.Column(Integer, nullable=False)
    data = db.Column(LargeBinary, nullable=False)
    updated_at = db.Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc),
                           onupdate=lambda: datetime.now(timezone.utc), nullable=False)

    def version(self) -> int:
        """Entier utilisé pour invalider le cache (?v=...)."""
        try:
            return int(self.updated_at.timestamp())
        except Exception:
            return 0
