"""Sécurité de l'AI Center : accès propriétaire, CSRF, chiffrement, validation d'URL."""
import hashlib
import hmac
import ipaddress
import logging
import secrets
import socket
from functools import wraps
from urllib.parse import urlparse

from cryptography.fernet import Fernet, InvalidToken
from flask import abort, current_app, redirect, request, session

from extensions import db
from models_ai import AIAdminLog, AISetting

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------- accès ----
def is_ai_owner(user) -> bool:
    """Accès AI Center = compte administrateur, c'est-à-dire dont l'email figure dans la
    variable Render ADMIN_EMAILS (aucun email codé en dur).
    Restriction optionnelle : si AI_CENTER_OWNER_EMAIL est défini, seul cet email y accède."""
    if not user:
        return False
    try:
        if not user.is_admin():
            return False
    except Exception:
        return False
    only = (current_app.config.get("AI_CENTER_OWNER_EMAIL") or "").strip().lower()
    if only and (getattr(user, "primary_email", "") or "").strip().lower() != only:
        return False
    return True


def owner_required(f):
    """Pages AI Center : non connecté → /signin ; autre compte → redirigé en silence
    (la page n'existe pas pour lui)."""
    @wraps(f)
    def wrapper(*args, **kwargs):
        from handlers_auth import get_current_user_from_session
        if not session.get("user_id"):
            return redirect("/signin")
        user = get_current_user_from_session()
        if not is_ai_owner(user):
            logger.warning("AI Center : accès refusé user_id=%s path=%s", session.get("user_id"), request.path)
            # 403 explicite (et non 404) : l'application transforme les 404 en redirection
            # vers /cloud/, ce qui masquerait la vraie raison du refus.
            abort(403, description="Accès réservé aux administrateurs autorisés pour l'AI Center "
                                   "(email présent dans ADMIN_EMAILS).")
        return f(*args, **kwargs)
    return wrapper


# ----------------------------------------------------------------- CSRF ----
def csrf_token() -> str:
    if "ai_csrf" not in session:
        session["ai_csrf"] = secrets.token_urlsafe(32)
    return session["ai_csrf"]


def check_csrf():
    expected = session.get("ai_csrf")
    supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    if not expected or not supplied or not secrets.compare_digest(expected, supplied):
        abort(400, description="Jeton CSRF invalide. Rechargez la page puis réessayez.")


# ----------------------------------------------------------- chiffrement ----
def _fernet() -> Fernet:
    key = current_app.config.get("FERNET_KEY")
    if not key:
        raise RuntimeError("FERNET_KEY manquante : impossible de chiffrer les clés API.")
    return Fernet(key.encode() if isinstance(key, str) else key)


def encrypt_secret(value: str) -> str:
    return _fernet().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_secret(token: str):
    try:
        return _fernet().decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return None


def hash_platform_key(raw: str) -> str:
    pepper = (current_app.config.get("SECRET_KEY") or "").encode()
    return hmac.new(pepper, raw.encode(), hashlib.sha256).hexdigest()


def new_platform_key():
    raw = "aic_" + secrets.token_urlsafe(36)
    return raw, hash_platform_key(raw), raw[:10]


# --------------------------------------------------------- URL / anti-SSRF ----
def validate_provider_url(url: str):
    """Retourne (url_nettoyée, erreur). HTTPS obligatoire, pas d'adresse interne."""
    url = (url or "").strip().rstrip("/")
    p = urlparse(url)
    allow_private = bool(current_app.config.get("AI_CENTER_ALLOW_PRIVATE_URLS"))
    if p.scheme != "https" and not (allow_private and p.scheme == "http"):
        return None, "L’URL de l’API doit commencer par https://"
    if not p.hostname or p.username or p.password:
        return None, "URL invalide (hôte manquant ou identifiants dans l’URL)."
    if not allow_private:
        try:
            infos = socket.getaddrinfo(p.hostname, p.port or 443, proto=socket.IPPROTO_TCP)
        except socket.gaierror:
            return None, "Nom de domaine introuvable."
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return None, "Adresse interne ou privée refusée."
    return url, None


# ------------------------------------------------------ journal & réglages ----
def client_ip() -> str:
    return (request.remote_addr or "unknown")[:64]


def audit(action: str, detail: str = ""):
    db.session.add(AIAdminLog(user_id=session.get("user_id"), action=action[:60],
                              detail=(detail or "")[:300], ip=client_ip()))


def get_setting(key: str, default: str = "") -> str:
    row = db.session.get(AISetting, key)
    return row.value if row else default


def set_setting(key: str, value: str):
    row = db.session.get(AISetting, key)
    if row:
        row.value = value
    else:
        db.session.add(AISetting(key=key, value=value))


def free_only() -> bool:
    return get_setting("free_only", "1") == "1"   # mode économique activé par défaut
