# =============================================================================
# INDPNS AUTH — HANDLERS RATE LIMITING CUSTOM
# =============================================================================
# Fichier : handlers_rate_limit.py
# Rôle    : Rate limiting custom (complète Flask-Limiter)
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# CE FICHIER COMPLÈTE Flask-Limiter POUR LES CAS OÙ LA CLÉ N'EST PAS L'IP :
#
#   - Rate limit par email (ex: /forgot-password anti-spam)
#   - Rate limit par user_id (ex: actions sensibles)
#   - Rate limit par client_id (ex: /oauth/token)
#   - Rate limit par combinaison (ex: email + IP)
#
# ALGORITHME : Fixed-window (fenêtre fixe) via la table
#              `rate_limit_buckets` en DB.
#
# ⚠️ Pourquoi pas Redis ?
#   Flask-Limiter utilise Redis pour le rate limiting PAR IP.
#   Pour les clés NON-IP (email, user_id), on utilise cette table DB
#   car Redis ne sait pas gérer facilement les clés dynamiques
#   avec des fenêtres différentes.
#
# UTILISATION TYPE :
#   allowed, retry_after, count = check_rate_limit(
#       key=f"forgot_password:email:{email}",
#       max_requests=3,
#       window_seconds=3600,
#   )
#   if not allowed:
#       return jsonify({"error": "Trop de requêtes"}), 429
#
# =============================================================================

import logging
from typing import Optional, Tuple

from extensions import db
from utils_time import utcnow, seconds_until
from utils_constants import ErrorMessages


logger = logging.getLogger(__name__)


# =============================================================================
# 1. FONCTION PRINCIPALE
# =============================================================================

def check_rate_limit(
    key: str,
    max_requests: int,
    window_seconds: int,
    increment: bool = True,
) -> Tuple[bool, int, int]:
    """
    Vérifie et incrémente un bucket de rate limiting.

    Algorithme fixed-window :
      - Si le bucket n'existe pas OU est expiré → créer (counter=1)
      - Sinon → incrémenter
      - Si counter > max_requests → refuser

    Args:
        key: Clé unique du bucket (ex: "forgot_password:email:user@ex.com").
        max_requests: Nombre max de requêtes autorisées.
        window_seconds: Durée de la fenêtre en secondes.
        increment: Si True, incrémente le compteur. Si False, vérifie seulement.

    Returns:
        Tuple (allowed, retry_after, current_count).
        - allowed: True si la requête est autorisée.
        - retry_after: Secondes avant réessai (0 si autorisé).
        - current_count: Nombre actuel de hits.
    """
    from models_audit import RateLimitBucket

    if not key or max_requests <= 0 or window_seconds <= 0:
        # Configuration invalide → autoriser (fail-open)
        logger.warning(f"check_rate_limit : paramètres invalides pour key={key}")
        return True, 0, 0

    try:
        now = utcnow()

        # Cherche le bucket existant
        bucket = (
            db.session.query(RateLimitBucket)
            .filter(RateLimitBucket.bucket_key == key)
            .first()
        )

        # --- Bucket inexistant ou expiré → en créer un ---
        if bucket is None or bucket.expires_at < now:
            if increment:
                bucket = RateLimitBucket(
                    bucket_key=key,
                    counter=1,
                    window_start=now,
                    expires_at=now + __import__("datetime").timedelta(
                        seconds=window_seconds
                    ),
                )
                db.session.add(bucket)
                db.session.commit()
            return True, 0, 1 if increment else 0

        # --- Bucket actif ---
        if increment:
            bucket.counter += 1

        # --- Vérifie la limite ---
        if bucket.counter > max_requests:
            if increment:
                db.session.commit()
            retry_after = seconds_until(bucket.expires_at)
            return False, retry_after, bucket.counter

        if increment:
            db.session.commit()

        return True, 0, bucket.counter

    except Exception as e:
        logger.exception(f"Erreur check_rate_limit (fail-open) : {e}")
        try:
            db.session.rollback()
        except Exception:
            pass
        # ⚠️ Fail-open : en cas d'erreur, on autorise
        return True, 0, 0


# =============================================================================
# 2. FONCTIONS SPÉCIALISÉES PAR CAS D'USAGE
# =============================================================================

def check_signin_rate_limit(
    ip_address: str,
    email: str = None,
) -> Tuple[bool, int]:
    """
    Vérifie le rate limit de /signin.

    Limites :
      - 5 tentatives / 15 min / IP (config RATELIMIT_SIGNIN)
      - (optionnel) 10 tentatives / 15 min / email

    Args:
        ip_address: IP du client.
        email: Email tenté (optionnel).

    Returns:
        Tuple (allowed, retry_after).
    """
    if not ip_address:
        return True, 0

    # Config
    max_requests, window = _parse_ratelimit_config("RATELIMIT_SIGNIN", 5, 900)

    # Vérifie par IP
    key_ip = f"signin:ip:{ip_address}"
    allowed, retry_after, _ = check_rate_limit(
        key=key_ip,
        max_requests=max_requests,
        window_seconds=window,
    )

    if not allowed:
        logger.warning(f"Rate limit signin dépassé : ip={ip_address}")
        return False, retry_after

    # Vérifie par email (anti-énumération/bruteforce ciblé)
    if email:
        key_email = f"signin:email:{email.lower()}"
        allowed, retry_after, _ = check_rate_limit(
            key=key_email,
            max_requests=max_requests * 2,  # 10/15min par email
            window_seconds=window,
        )

        if not allowed:
            logger.warning(f"Rate limit signin dépassé : email={email}")
            return False, retry_after

    return True, 0


def _signup_limit_enabled() -> bool:
    """⭐ v3.2.2 : limite d'inscription DÉSACTIVÉE par défaut (SIGNUP_RATELIMIT_ENABLED=true pour la réactiver)."""
    try:
        from flask import current_app
        return bool(current_app.config.get("SIGNUP_RATELIMIT_ENABLED", False))
    except RuntimeError:
        return False


def check_signup_rate_limit(ip_address: str, increment: bool = False) -> Tuple[bool, int]:
    """
    Vérifie le rate limit de /signup.

    ⭐ v3.2.1 : par défaut on VÉRIFIE seulement (increment=False). Le compteur
    n'est incrémenté (record_signup_success) qu'après une inscription RÉUSSIE :
    les erreurs de saisie / email déjà utilisé ne consomment plus le quota.

    Limite par défaut : 10 inscriptions réussies / 1h / IP (RATELIMIT_SIGNUP).
    """
    if not ip_address or not _signup_limit_enabled():
        return True, 0

    max_requests, window = _parse_ratelimit_config("RATELIMIT_SIGNUP", 10, 3600)

    key = f"signup:ip:{ip_address}"
    # Vérification « à blanc » : bloqué si le quota est déjà atteint.
    allowed, retry_after, count = check_rate_limit(
        key=key,
        max_requests=max_requests,
        window_seconds=window,
        increment=increment,
    )
    if not increment and allowed:
        # check_rate_limit(increment=False) autorise tant que counter <= max ;
        # on bloque dès que le quota est atteint (counter >= max).
        if count >= max_requests:
            allowed = False
            from models_audit import RateLimitBucket
            try:
                b = db.session.query(RateLimitBucket).filter(RateLimitBucket.bucket_key == key).first()
                retry_after = seconds_until(b.expires_at) if b else window
            except Exception:
                retry_after = window

    if not allowed:
        logger.warning(f"Rate limit signup dépassé : ip={ip_address}")

    return allowed, retry_after


def record_signup_success(ip_address: str) -> None:
    """Incrémente le quota d'inscriptions de l'IP (appelé après un succès)."""
    if not ip_address or not _signup_limit_enabled():
        return
    max_requests, window = _parse_ratelimit_config("RATELIMIT_SIGNUP", 10, 3600)
    check_rate_limit(
        key=f"signup:ip:{ip_address}",
        max_requests=max_requests,
        window_seconds=window,
        increment=True,
    )


def check_forgot_password_rate_limit(
    email: str,
    ip_address: str = None,
) -> Tuple[bool, int]:
    """
    Vérifie le rate limit de /forgot-password.

    Limites :
      - 3 demandes / 1h / email
      - 5 demandes / 1h / IP

    Args:
        email: Email ciblé.
        ip_address: IP du client (optionnel).

    Returns:
        Tuple (allowed, retry_after).
    """
    if not email:
        return True, 0

    max_requests, window = _parse_ratelimit_config(
        "RATELIMIT_FORGOT_PASSWORD", 3, 3600
    )

    # Par email
    key_email = f"forgot_password:email:{email.lower()}"
    allowed, retry_after, _ = check_rate_limit(
        key=key_email,
        max_requests=max_requests,
        window_seconds=window,
    )

    if not allowed:
        logger.warning(f"Rate limit forgot_password dépassé : email={email}")
        return False, retry_after

    # Par IP
    if ip_address:
        key_ip = f"forgot_password:ip:{ip_address}"
        allowed, retry_after, _ = check_rate_limit(
            key=key_ip,
            max_requests=max_requests * 2,
            window_seconds=window,
        )

        if not allowed:
            logger.warning(f"Rate limit forgot_password dépassé : ip={ip_address}")
            return False, retry_after

    return True, 0


def check_reset_password_rate_limit(
    ip_address: str,
    token: str = None,
) -> Tuple[bool, int]:
    """
    Vérifie le rate limit de /reset-password.

    Limites : 5 tentatives / 1h / IP.

    Args:
        ip_address: IP du client.
        token: Token (non utilisé pour la clé, juste pour logs).

    Returns:
        Tuple (allowed, retry_after).
    """
    if not ip_address:
        return True, 0

    key = f"reset_password:ip:{ip_address}"
    allowed, retry_after, _ = check_rate_limit(
        key=key,
        max_requests=5,
        window_seconds=3600,
    )

    return allowed, retry_after


def check_oauth_token_rate_limit(client_id: str) -> Tuple[bool, int]:
    """
    Vérifie le rate limit de /oauth/token.

    Limites : 30 requêtes / 1 min / client_id.

    Args:
        client_id: ID du client OAuth.

    Returns:
        Tuple (allowed, retry_after).
    """
    if not client_id:
        return True, 0

    max_requests, window = _parse_ratelimit_config(
        "RATELIMIT_OAUTH_TOKEN", 30, 60
    )

    key = f"oauth_token:client:{client_id}"
    allowed, retry_after, _ = check_rate_limit(
        key=key,
        max_requests=max_requests,
        window_seconds=window,
    )

    if not allowed:
        logger.warning(f"Rate limit oauth_token dépassé : client={client_id}")

    return allowed, retry_after


def check_oauth_authorize_rate_limit(
    client_id: str,
    ip_address: str = None,
) -> Tuple[bool, int]:
    """
    Vérifie le rate limit de /oauth/authorize.

    Limites : 60 requêtes / 1 min / client_id.

    Args:
        client_id: ID du client.
        ip_address: IP du client (optionnel).

    Returns:
        Tuple (allowed, retry_after).
    """
    if not client_id:
        return True, 0

    max_requests, window = _parse_ratelimit_config(
        "RATELIMIT_OAUTH_AUTHORIZE", 60, 60
    )

    key = f"oauth_authorize:client:{client_id}"
    allowed, retry_after, _ = check_rate_limit(
        key=key,
        max_requests=max_requests,
        window_seconds=window,
    )

    return allowed, retry_after


def check_email_verification_rate_limit(user_id: int) -> Tuple[bool, int]:
    """
    Vérifie le rate limit d'envoi d'emails de vérification.

    Limites : 3 envois / 1h / user.

    Args:
        user_id: ID du user.

    Returns:
        Tuple (allowed, retry_after).
    """
    if not user_id:
        return True, 0

    key = f"email_verification:user:{user_id}"
    allowed, retry_after, _ = check_rate_limit(
        key=key,
        max_requests=3,
        window_seconds=3600,
    )

    return allowed, retry_after


def check_provider_login_rate_limit(
    provider: str,
    ip_address: str,
) -> Tuple[bool, int]:
    """
    Vérifie le rate limit des logins OAuth externes.

    Limites : 10 tentatives / 15 min / IP.

    Args:
        provider: "github", "google", etc.
        ip_address: IP du client.

    Returns:
        Tuple (allowed, retry_after).
    """
    if not ip_address or not provider:
        return True, 0

    key = f"provider_login:{provider}:ip:{ip_address}"
    allowed, retry_after, _ = check_rate_limit(
        key=key,
        max_requests=10,
        window_seconds=900,
    )

    return allowed, retry_after


def check_api_rate_limit(
    identifier: str,
    max_requests: int = 100,
    window_seconds: int = 60,
) -> Tuple[bool, int]:
    """
    Vérifie le rate limit générique d'une API.

    Args:
        identifier: Identifiant (IP, API key, user_id, etc.).
        max_requests: Nombre max de requêtes.
        window_seconds: Durée de la fenêtre.

    Returns:
        Tuple (allowed, retry_after).
    """
    if not identifier:
        return True, 0

    key = f"api:{identifier}"
    allowed, retry_after, _ = check_rate_limit(
        key=key,
        max_requests=max_requests,
        window_seconds=window_seconds,
    )

    return allowed, retry_after


# =============================================================================
# 3. RESET DE BUCKETS
# =============================================================================

def reset_rate_limit(key: str) -> bool:
    """
    Réinitialise un bucket de rate limiting.

    Utile pour les admins qui veulent débloquer un user.

    Args:
        key: Clé du bucket.

    Returns:
        True si un bucket a été supprimé.
    """
    from models_audit import RateLimitBucket

    try:
        deleted = (
            db.session.query(RateLimitBucket)
            .filter(RateLimitBucket.bucket_key == key)
            .delete(synchronize_session=False)
        )
        db.session.commit()

        if deleted > 0:
            logger.info(f"Rate limit reset : key={key}")

        return deleted > 0

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur reset_rate_limit : {e}")
        return False


def reset_rate_limit_by_prefix(prefix: str) -> int:
    """
    Réinitialise tous les buckets dont la clé commence par un préfixe.

    Exemple : reset_rate_limit_by_prefix("signin:ip:1.2.3.4")

    Args:
        prefix: Préfixe de la clé.

    Returns:
        Nombre de buckets supprimés.
    """
    from models_audit import RateLimitBucket

    try:
        deleted = (
            db.session.query(RateLimitBucket)
            .filter(RateLimitBucket.bucket_key.like(f"{prefix}%"))
            .delete(synchronize_session=False)
        )
        db.session.commit()

        if deleted > 0:
            logger.info(f"Rate limit reset par préfixe : prefix={prefix} count={deleted}")

        return deleted

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur reset_rate_limit_by_prefix : {e}")
        return 0


def unlock_user_signin(email: str, ip_address: str = None) -> int:
    """
    Débloque un user après trop d'échecs de connexion.

    Réinitialise :
      - Le bucket signin par email
      - Le bucket signin par IP (si fourni)

    Args:
        email: Email du user.
        ip_address: IP du user (optionnel).

    Returns:
        Nombre de buckets supprimés.
    """
    count = 0

    if email:
        count += reset_rate_limit_by_prefix(f"signin:email:{email.lower()}")

    if ip_address:
        count += reset_rate_limit_by_prefix(f"signin:ip:{ip_address}")

    if count > 0:
        logger.info(f"Rate limit signin reset : email={email} ip={ip_address}")

    return count


# =============================================================================
# 4. NETTOYAGE
# =============================================================================

def cleanup_expired_buckets() -> int:
    """
    Supprime tous les buckets expirés.

    Appelé par le cron horaire via /internal/cleanup.

    Returns:
        Nombre de buckets supprimés.
    """
    from models_audit import RateLimitBucket

    try:
        now = utcnow()

        deleted = (
            db.session.query(RateLimitBucket)
            .filter(RateLimitBucket.expires_at < now)
            .delete(synchronize_session=False)
        )

        db.session.commit()

        if deleted > 0:
            logger.info(f"Buckets expirés supprimés : {deleted}")

        return deleted

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur cleanup_expired_buckets : {e}")
        return 0


# =============================================================================
# 5. STATISTIQUES
# =============================================================================

def get_rate_limit_stats() -> dict:
    """
    Récupère des statistiques sur les buckets actifs.

    Returns:
        Dictionnaire avec compteurs.
    """
    from models_audit import RateLimitBucket

    try:
        now = utcnow()

        total = db.session.query(RateLimitBucket).count()
        active = (
            db.session.query(RateLimitBucket)
            .filter(RateLimitBucket.expires_at >= now)
            .count()
        )

        # Top buckets actifs (par counter)
        top_buckets = (
            db.session.query(
                RateLimitBucket.bucket_key,
                RateLimitBucket.counter,
            )
            .filter(RateLimitBucket.expires_at >= now)
            .order_by(RateLimitBucket.counter.desc())
            .limit(10)
            .all()
        )

        return {
            "total": total,
            "active": active,
            "expired": total - active,
            "top_active_buckets": [
                {"key": row[0], "counter": row[1]}
                for row in top_buckets
            ],
        }

    except Exception as e:
        logger.exception(f"Erreur get_rate_limit_stats : {e}")
        return {
            "total": 0,
            "active": 0,
            "expired": 0,
            "top_active_buckets": [],
        }


# =============================================================================
# 6. HELPERS INTERNES
# =============================================================================

def _parse_ratelimit_config(
    config_key: str,
    default_max: int,
    default_window: int,
) -> Tuple[int, int]:
    """
    Parse une config de rate limit (format "N per T").

    Exemple : "5 per 15 minutes" → (5, 900)

    Args:
        config_key: Clé dans la config Flask (ex: "RATELIMIT_SIGNIN").
        default_max: Valeur par défaut si non trouvée.
        default_window: Fenêtre par défaut.

    Returns:
        Tuple (max_requests, window_seconds).
    """
    try:
        from flask import current_app
        if current_app:
            config_value = current_app.config.get(config_key)
            if config_value:
                return _parse_ratelimit_string(config_value)
    except RuntimeError:
        pass

    return default_max, default_window


def _parse_ratelimit_string(value: str) -> Tuple[int, int]:
    """
    Parse une chaîne "N per T" en (N, T_secondes).

    Exemples :
      "5 per 15 minutes"  → (5, 900)
      "30 per 1 minute"   → (30, 60)
      "3 per 1 hour"      → (3, 3600)
      "100 per 1 day"     → (100, 86400)

    Args:
        value: Chaîne de config.

    Returns:
        Tuple (max_requests, window_seconds).
    """
    import re

    # Pattern : "N per T unit"
    pattern = r"(\d+)\s+per\s+(\d+)?\s*(second|minute|hour|day)s?"
    match = re.match(pattern, value.strip().lower())

    if not match:
        return 60, 60  # Fallback

    max_requests = int(match.group(1))
    count = int(match.group(2)) if match.group(2) else 1
    unit = match.group(3)

    unit_seconds = {
        "second": 1,
        "minute": 60,
        "hour": 3600,
        "day": 86400,
    }

    window_seconds = count * unit_seconds.get(unit, 60)

    return max_requests, window_seconds


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    # Générique
    "check_rate_limit",
    # Spécifiques
    "check_signin_rate_limit",
    "check_signup_rate_limit",
    "record_signup_success",
    "check_forgot_password_rate_limit",
    "check_reset_password_rate_limit",
    "check_oauth_token_rate_limit",
    "check_oauth_authorize_rate_limit",
    "check_email_verification_rate_limit",
    "check_provider_login_rate_limit",
    "check_api_rate_limit",
    # Reset
    "reset_rate_limit",
    "reset_rate_limit_by_prefix",
    "unlock_user_signin",
    # Cleanup
    "cleanup_expired_buckets",
    # Stats
    "get_rate_limit_stats",
]
