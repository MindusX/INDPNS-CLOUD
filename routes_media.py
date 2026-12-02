# =============================================================================
# INDPNS CLOUD — routes_media.py
#   POST /profile/photo          upload (multipart : kind=avatar|cover, file)
#   POST /profile/photo/remove   suppression (JSON ou form : kind)
#   GET  /media/avatar/<id>      avatar (public : sert aussi la claim OIDC « picture »)
#   GET  /media/cover/<id>       couverture (visible uniquement par son propriétaire)
# =============================================================================
import io
import logging
from datetime import datetime, timezone

from flask import Blueprint, Response, abort, current_app, jsonify, request, session

from extensions import db
from handlers_auth import get_current_user_from_session, login_required
from models_media import UserMedia

logger = logging.getLogger(__name__)

media_bp = Blueprint("media", __name__)

MAX_BYTES = 3 * 1024 * 1024          # 3 Mo (le navigateur envoie ≈ 100–400 Ko après recadrage)
KINDS = ("avatar", "cover")
LIMITS = {"avatar": (512, 512), "cover": (1600, 600)}   # dimension max conservée côté serveur


def _detect_mime(data: bytes):
    if data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def _sanitize(data: bytes, kind: str):
    """Ré-encode via Pillow si disponible (retire EXIF / contenus parasites). Sinon garde l'original validé."""
    mime = _detect_mime(data)
    if not mime:
        return None, None
    try:
        from PIL import Image  # optionnel
        img = Image.open(io.BytesIO(data))
        img.load()
        if img.mode not in ("RGB", "L"):
            img = img.convert("RGB")
        img.thumbnail(LIMITS[kind])
        out = io.BytesIO()
        img.save(out, "JPEG", quality=88, optimize=True)
        return out.getvalue(), "image/jpeg"
    except ImportError:
        return data, mime
    except Exception as e:
        logger.warning(f"Image invalide ({kind}) : {e}")
        return None, None


def _base_url() -> str:
    return (current_app.config.get("BASE_URL") or "").rstrip("/")


def media_url(kind: str, user_id: int, version: int) -> str:
    return f"{_base_url()}/media/{kind}/{user_id}?v={version}"


def get_cover_url(user_id: int):
    """URL de la couverture de l'utilisateur ou None (utilisé par la page profil)."""
    try:
        m = UserMedia.query.with_entities(UserMedia.updated_at).filter_by(user_id=user_id, kind="cover").first()
        if not m:
            return None
        return f"/media/cover/{user_id}?v={int(m[0].timestamp())}"
    except Exception:
        return None


@media_bp.route("/profile/photo", methods=["POST"])
@login_required
def upload_photo():
    user = get_current_user_from_session()
    if not user:
        return jsonify({"error": "Non connecté."}), 401

    kind = (request.form.get("kind") or "").strip().lower()
    if kind not in KINDS:
        return jsonify({"error": "Type d'image invalide."}), 400

    f = request.files.get("file")
    if not f:
        return jsonify({"error": "Aucun fichier reçu."}), 400

    raw = f.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        return jsonify({"error": "Image trop lourde (3 Mo maximum)."}), 413
    if not raw:
        return jsonify({"error": "Fichier vide."}), 400

    data, mime = _sanitize(raw, kind)
    if not data:
        return jsonify({"error": "Format non pris en charge. Utilisez JPG, PNG ou WebP."}), 400

    try:
        row = UserMedia.query.filter_by(user_id=user.id, kind=kind).first()
        now = datetime.now(timezone.utc)
        if row:
            row.data, row.mime, row.size, row.updated_at = data, mime, len(data), now
        else:
            row = UserMedia(user_id=user.id, kind=kind, mime=mime, size=len(data), data=data, updated_at=now)
            db.session.add(row)
        version = int(now.timestamp())
        url = media_url(kind, user.id, version)
        if kind == "avatar":
            user.avatar_url = url
            session["user_avatar"] = url
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        logger.exception(f"Échec enregistrement photo : {e}")
        return jsonify({"error": "Enregistrement impossible. Réessayez."}), 500

    rel = f"/media/{kind}/{user.id}?v={version}"
    return jsonify({"success": True, "kind": kind, "url": rel if kind == "cover" else url}), 200


@media_bp.route("/profile/photo/remove", methods=["POST"])
@login_required
def remove_photo():
    user = get_current_user_from_session()
    if not user:
        return jsonify({"error": "Non connecté."}), 401
    payload = request.get_json(silent=True) or {}
    kind = (payload.get("kind") or request.form.get("kind") or "").strip().lower()
    if kind not in KINDS:
        return jsonify({"error": "Type d'image invalide."}), 400
    try:
        UserMedia.query.filter_by(user_id=user.id, kind=kind).delete()
        if kind == "avatar":
            user.avatar_url = None
            session["user_avatar"] = None
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        logger.exception(f"Échec suppression photo : {e}")
        return jsonify({"error": "Suppression impossible."}), 500
    return jsonify({"success": True, "kind": kind}), 200


@media_bp.route("/media/<kind>/<int:user_id>", methods=["GET"])
def serve_media(kind, user_id):
    if kind not in KINDS:
        abort(404)
    if kind == "cover":
        me = get_current_user_from_session()
        if not me or me.id != user_id:
            abort(404)
    row = UserMedia.query.filter_by(user_id=user_id, kind=kind).first()
    if not row:
        abort(404)
    resp = Response(row.data, mimetype=row.mime)
    resp.headers["Content-Length"] = str(len(row.data))
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
    resp.headers["Cache-Control"] = ("public" if kind == "avatar" else "private") + ", max-age=31536000, immutable"
    return resp


__all__ = ["media_bp", "get_cover_url", "media_url"]
