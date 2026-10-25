# =============================================================================
# INDPNS AUTH — UTILITAIRES DE GESTION DU TEMPS
# =============================================================================
# Fichier : utils_time.py
# Rôle    : Gestion des dates/heures UTC, expiration, formatage
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# RÈGLE ABSOLUE : TOUTES les dates sont stockées en UTC en DB.
# La conversion en timezone locale se fait uniquement à l'affichage.
#
# Ce fichier fournit :
#   - utcnow() : datetime UTC naive (compatible SQLAlchemy)
#   - to_iso() / from_iso() : conversion ISO 8601
#   - is_expired() : vérification d'expiration
#   - seconds_until() : temps restant
#   - format_duration() : "1h 30min"
#   - add_seconds() / add_days() : arithmétique
#
# =============================================================================

from datetime import datetime, timedelta, timezone
from typing import Optional


# =============================================================================
# 1. DATETIME UTC
# =============================================================================

def utcnow() -> datetime:
    """
    Retourne la datetime actuelle en UTC (naive, sans tzinfo).

    POURQUOI NAIVE ?
        SQLAlchemy stocke les datetime naive en DB (TIMESTAMP WITHOUT TIME ZONE).
        Utiliser des datetime aware causerait des erreurs de comparaison.
        On stocke donc en UTC naive, et on convertit à l'affichage.

    Returns:
        datetime UTC naive.
    """
    return datetime.now(timezone.utc).replace(tzinfo=None)


def utcnow_aware() -> datetime:
    """
    Retourne la datetime actuelle en UTC (aware, avec tzinfo).

    Utile pour les comparaisons avec des datetime externes (JWT, etc.).

    Returns:
        datetime UTC aware.
    """
    return datetime.now(timezone.utc)


# =============================================================================
# 2. CONVERSION ISO 8601
# =============================================================================

def to_iso(dt: Optional[datetime]) -> Optional[str]:
    """
    Convertit une datetime en chaîne ISO 8601 (UTC).

    Args:
        dt: datetime à convertir.

    Returns:
        Chaîne ISO 8601 avec "Z" final, ou None si dt est None.
    """
    if dt is None:
        return None

    # Si naive, on suppose UTC
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)

    # Format ISO avec "Z"
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def from_iso(iso_string: Optional[str]) -> Optional[datetime]:
    """
    Parse une chaîne ISO 8601 en datetime UTC naive.

    Args:
        iso_string: Chaîne ISO 8601.

    Returns:
        datetime UTC naive, ou None si invalide.
    """
    if not iso_string:
        return None

    try:
        # Remplace "Z" par "+00:00" pour fromisoformat
        normalized = iso_string.replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalized)
        # Convertit en UTC naive
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except (ValueError, AttributeError, TypeError):
        return None


# =============================================================================
# 3. VÉRIFICATION D'EXPIRATION
# =============================================================================

def is_expired(expires_at: Optional[datetime]) -> bool:
    """
    Vérifie si une datetime est expirée (dans le passé).

    Args:
        expires_at: Datetime d'expiration.

    Returns:
        True si expirée ou None, False sinon.
    """
    if expires_at is None:
        return True
    return utcnow() >= expires_at


def is_not_expired(expires_at: Optional[datetime]) -> bool:
    """Inverse de is_expired()."""
    return not is_expired(expires_at)


def seconds_until(expires_at: Optional[datetime]) -> int:
    """
    Retourne le nombre de secondes restantes avant expiration.

    Args:
        expires_at: Datetime d'expiration.

    Returns:
        Secondes restantes (0 si expirée, -1 si None).
    """
    if expires_at is None:
        return -1
    delta = expires_at - utcnow()
    return max(0, int(delta.total_seconds()))


def seconds_since(past: Optional[datetime]) -> int:
    """
    Retourne le nombre de secondes écoulées depuis une datetime.

    Args:
        past: Datetime passée.

    Returns:
        Secondes écoulées (0 si dans le futur, -1 si None).
    """
    if past is None:
        return -1
    delta = utcnow() - past
    return max(0, int(delta.total_seconds()))


# =============================================================================
# 4. ARITHMÉTIQUE
# =============================================================================

def add_seconds(dt: Optional[datetime], seconds: int) -> Optional[datetime]:
    """Ajoute des secondes à une datetime."""
    if dt is None:
        return None
    return dt + timedelta(seconds=seconds)


def add_minutes(dt: Optional[datetime], minutes: int) -> Optional[datetime]:
    """Ajoute des minutes à une datetime."""
    if dt is None:
        return None
    return dt + timedelta(minutes=minutes)


def add_hours(dt: Optional[datetime], hours: int) -> Optional[datetime]:
    """Ajoute des heures à une datetime."""
    if dt is None:
        return None
    return dt + timedelta(hours=hours)


def add_days(dt: Optional[datetime], days: int) -> Optional[datetime]:
    """Ajoute des jours à une datetime."""
    if dt is None:
        return None
    return dt + timedelta(days=days)


def now_plus_seconds(seconds: int) -> datetime:
    """Retourne utcnow() + N secondes."""
    return utcnow() + timedelta(seconds=seconds)


def now_plus_minutes(minutes: int) -> datetime:
    """Retourne utcnow() + N minutes."""
    return utcnow() + timedelta(minutes=minutes)


def now_plus_hours(hours: int) -> datetime:
    """Retourne utcnow() + N heures."""
    return utcnow() + timedelta(hours=hours)


def now_plus_days(days: int) -> datetime:
    """Retourne utcnow() + N jours."""
    return utcnow() + timedelta(days=days)


# =============================================================================
# 5. FORMATAGE LISIBLE
# =============================================================================

def format_duration(seconds: int) -> str:
    """
    Formate une durée en secondes en texte lisible.

    Exemples :
        45        → "45s"
        90        → "1min 30s"
        3661      → "1h 1min"
        90000     → "1j 1h"

    Args:
        seconds: Durée en secondes.

    Returns:
        Chaîne lisible.
    """
    if seconds < 0:
        return "—"
    if seconds < 60:
        return f"{seconds}s"

    minutes, secs = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}min {secs}s" if secs else f"{minutes}min"

    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours}h {minutes}min" if minutes else f"{hours}h"

    days, hours = divmod(hours, 24)
    return f"{days}j {hours}h" if hours else f"{days}j"


def format_datetime_local(dt: Optional[datetime], format: str = "%d/%m/%Y %H:%M") -> str:
    """
    Formate une datetime UTC en chaîne locale (pour affichage).

    Args:
        dt: Datetime UTC.
        format: Format strftime.

    Returns:
        Chaîne formatée, ou "—" si None.
    """
    if dt is None:
        return "—"
    return dt.strftime(format)


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    # UTC now
    "utcnow",
    "utcnow_aware",
    # ISO conversion
    "to_iso",
    "from_iso",
    # Expiration
    "is_expired",
    "is_not_expired",
    "seconds_until",
    "seconds_since",
    # Arithmetic
    "add_seconds",
    "add_minutes",
    "add_hours",
    "add_days",
    "now_plus_seconds",
    "now_plus_minutes",
    "now_plus_hours",
    "now_plus_days",
    # Formatting
    "format_duration",
    "format_datetime_local",
]
