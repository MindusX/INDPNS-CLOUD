# =============================================================================
# INDPNS AUTH — HANDLERS CONSENTEMENT
# =============================================================================
# Fichier : handlers_consent.py
# Rôle    : Gestion des consentements utilisateur (page /consent)
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier gère les CONSENTEMENTS utilisateur :
#   - Vérifier si un user a déjà consenti à un client
#   - Enregistrer un nouveau consentement
#   - Révoquer un consentement
#   - Lister tous les consentements d'un user
#   - Enrichir les scopes avec descriptions (pour l'UI)
#
# RÈGLES :
#   - UNIQUE (user_id, client_id) : un user = un consentement par client
#   - Scopes CUMULATIFS : les nouveaux scopes s'ajoutent aux anciens
#   - Révocation par MARQUAGE (revoked_at) — historique conservé
#   - Affichage : seulement les scopes autorisés par le client
#
# =============================================================================

import logging
from typing import Optional, Tuple

from extensions import db
from utils_time import utcnow
from utils_constants import (
    AuditEvent,
    ErrorMessages,
    SUPPORTED_SCOPES,
)


logger = logging.getLogger(__name__)


# =============================================================================
# 1. VÉRIFICATION DE CONSENTEMENT
# =============================================================================

def has_consented(
    user_id: int,
    client_id: int,
    scopes: list = None,
) -> bool:
    """
    Vérifie si un user a déjà consenti à un client pour les scopes donnés.

    Si `scopes` est None, vérifie juste qu'un consentement actif existe.

    Args:
        user_id: ID du user.
        client_id: ID du client OAuth.
        scopes: Liste de scopes à vérifier (optionnel).

    Returns:
        True si l'user a consenti ET que les scopes sont couverts.
    """
    consent = get_consent(user_id, client_id)

    if not consent or not consent.is_active():
        return False

    if scopes is None:
        return True

    return consent.covers_scopes(scopes)


def get_consent(user_id: int, client_id: int) -> Optional["OAuthAuthorization"]:
    """
    Récupère le consentement d'un user pour un client.

    Args:
        user_id: ID du user.
        client_id: ID du client.

    Returns:
        Le consentement ou None.
    """
    from models_oauth import OAuthAuthorization

    if not user_id or not client_id:
        return None

    return (
        db.session.query(OAuthAuthorization)
        .filter(
            OAuthAuthorization.user_id == user_id,
            OAuthAuthorization.client_id == client_id,
        )
        .first()
    )


def get_active_consent(user_id: int, client_id: int) -> Optional["OAuthAuthorization"]:
    """
    Récupère le consentement ACTIF d'un user pour un client.

    Args:
        user_id: ID du user.
        client_id: ID du client.

    Returns:
        Le consentement actif ou None.
    """
    consent = get_consent(user_id, client_id)
    if consent and consent.is_active():
        return consent
    return None


# =============================================================================
# 2. ENREGISTREMENT DE CONSENTEMENT
# =============================================================================

def record_consent(
    user_id: int,
    client_id: int,
    scopes: list,
) -> Tuple[Optional["OAuthAuthorization"], Optional[str]]:
    """
    Enregistre ou met à jour un consentement utilisateur.

    Si un consentement existe déjà :
      - Fusionne les scopes (CUMULATIF)
      - Réactive si révoqué
    Sinon :
      - Crée un nouveau consentement

    Args:
        user_id: ID du user.
        client_id: ID du client OAuth.
        scopes: Liste de scopes consentis.

    Returns:
        Tuple (consent, error).
    """
    from models_oauth import OAuthAuthorization

    if not user_id or not client_id:
        return None, "Paramètres manquants."

    if not scopes:
        return None, "Au moins un scope est requis."

    try:
        existing = get_consent(user_id, client_id)

        if existing:
            # --- Mise à jour ---
            # Fusionne les scopes (CUMULATIF)
            current_scopes = set(existing.scopes or [])
            new_scopes = set(scopes)
            merged = sorted(current_scopes | new_scopes)

            existing.scopes = merged

            # Réactive si révoqué
            if not existing.is_active():
                existing.revoked_at = None
                existing.granted_at = utcnow()

            existing.last_used_at = utcnow()

            db.session.commit()

            logger.info(
                f"Consentement mis à jour : user_id={user_id} "
                f"client_id={client_id} scopes={merged}"
            )

            _audit(
                AuditEvent.OAUTH_CONSENT_GRANTED,
                user_id=user_id,
                client_id=client_id,
                success=True,
                scopes=merged,
                is_update=True,
            )

            return existing, None

        else:
            # --- Création ---
            consent = OAuthAuthorization(
                user_id=user_id,
                client_id=client_id,
                scopes=sorted(set(scopes)),
                granted_at=utcnow(),
                last_used_at=utcnow(),
            )

            db.session.add(consent)
            db.session.commit()

            logger.info(
                f"Consentement créé : user_id={user_id} "
                f"client_id={client_id} scopes={scopes}"
            )

            _audit(
                AuditEvent.OAUTH_CONSENT_GRANTED,
                user_id=user_id,
                client_id=client_id,
                success=True,
                scopes=scopes,
                is_update=False,
            )

            return consent, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur record_consent : {e}")
        return None, ErrorMessages.INTERNAL_ERROR


# =============================================================================
# 3. RÉVOCATION DE CONSENTEMENT
# =============================================================================

def revoke_consent(
    user_id: int,
    client_id: int,
) -> Tuple[bool, Optional[str]]:
    """
    Révoque un consentement utilisateur.

    ⚠️ Révoque AUSSI tous les tokens OAuth associés (access + refresh).

    Args:
        user_id: ID du user.
        client_id: ID du client.

    Returns:
        Tuple (success, error).
    """
    if not user_id or not client_id:
        return False, "Paramètres manquants."

    try:
        consent = get_consent(user_id, client_id)

        if not consent:
            return False, "Consentement introuvable."

        if not consent.is_active():
            return False, "Consentement déjà révoqué."

        # Marque le consentement comme révoqué
        consent.revoke()
        db.session.commit()

        # Révoque TOUS les tokens de ce user pour ce client
        from handlers_token import revoke_user_client_tokens
        revoked_count = revoke_user_client_tokens(user_id, client_id)

        logger.info(
            f"Consentement révoqué : user_id={user_id} client_id={client_id} "
            f"tokens_révoqués={revoked_count}"
        )

        _audit(
            AuditEvent.OAUTH_CONSENT_REVOKED,
            user_id=user_id,
            client_id=client_id,
            success=True,
            tokens_revoked=revoked_count,
        )

        return True, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur revoke_consent : {e}")
        return False, ErrorMessages.INTERNAL_ERROR


def revoke_all_user_consents(user_id: int) -> int:
    """
    Révoque TOUS les consentements d'un user (tous clients confondus).

    ⚠️ Révoque AUSSI tous les tokens OAuth associés.

    Args:
        user_id: ID du user.

    Returns:
        Nombre de consentements révoqués.
    """
    from models_oauth import OAuthAuthorization

    if not user_id:
        return 0

    try:
        now = utcnow()

        # Récupère les consentements actifs
        consents = (
            db.session.query(OAuthAuthorization)
            .filter(
                OAuthAuthorization.user_id == user_id,
                OAuthAuthorization.revoked_at.is_(None),
            )
            .all()
        )

        # Marque tous comme révoqués
        for consent in consents:
            consent.revoke()

        db.session.commit()

        # Révoque TOUS les tokens du user
        from handlers_token import revoke_all_user_tokens
        tokens_revoked = revoke_all_user_tokens(user_id)

        logger.info(
            f"Tous les consentements révoqués : user_id={user_id} "
            f"consents={len(consents)} tokens={tokens_revoked}"
        )

        return len(consents)

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur revoke_all_user_consents : {e}")
        return 0


# =============================================================================
# 4. LISTE DES CONSENTEMENTS
# =============================================================================

def get_user_consents(
    user_id: int,
    active_only: bool = True,
    with_client_data: bool = True,
) -> list:
    """
    Récupère tous les consentements d'un user.

    Args:
        user_id: ID du user.
        active_only: Si True, ne retourne que les consentements actifs.
        with_client_data: Si True, inclut les infos du client.

    Returns:
        Liste de OAuthAuthorization.
    """
    from models_oauth import OAuthAuthorization

    if not user_id:
        return []

    query = db.session.query(OAuthAuthorization).filter(
        OAuthAuthorization.user_id == user_id
    )

    if active_only:
        query = query.filter(OAuthAuthorization.revoked_at.is_(None))

    consents = (
        query.order_by(OAuthAuthorization.granted_at.desc())
        .all()
    )

    return consents


def get_consent_count(user_id: int, active_only: bool = True) -> int:
    """
    Compte les consentements d'un user.

    Args:
        user_id: ID du user.
        active_only: Si True, compte seulement les actifs.

    Returns:
        Nombre de consentements.
    """
    from models_oauth import OAuthAuthorization

    if not user_id:
        return 0

    query = db.session.query(OAuthAuthorization).filter(
        OAuthAuthorization.user_id == user_id
    )

    if active_only:
        query = query.filter(OAuthAuthorization.revoked_at.is_(None))

    return query.count()


def get_client_consent_count(client_id: int) -> int:
    """
    Compte les consentements actifs pour un client.

    Utile pour les statistiques admin.

    Args:
        client_id: ID du client.

    Returns:
        Nombre de consentements actifs.
    """
    from models_oauth import OAuthAuthorization

    if not client_id:
        return 0

    return (
        db.session.query(OAuthAuthorization)
        .filter(
            OAuthAuthorization.client_id == client_id,
            OAuthAuthorization.revoked_at.is_(None),
        )
        .count()
    )


# =============================================================================
# 5. MISE À JOUR D'USAGE
# =============================================================================

def record_consent_usage(user_id: int, client_id: int) -> None:
    """
    Met à jour `last_used_at` d'un consentement.

    Appelé lors d'une nouvelle autorisation réussie.

    Args:
        user_id: ID du user.
        client_id: ID du client.
    """
    try:
        consent = get_active_consent(user_id, client_id)
        if consent:
            consent.record_usage()
            db.session.commit()
    except Exception as e:
        db.session.rollback()
        logger.warning(f"Erreur record_consent_usage (non bloquant) : {e}")


# =============================================================================
# 6. ENRICHISSEMENT DES SCOPES (pour UI)
# =============================================================================

def get_consent_scopes_with_descriptions(scopes: list) -> list:
    """
    Enrichit une liste de scopes avec leurs descriptions.

    Utilisé par la page /consent pour afficher les scopes de manière lisible.

    Args:
        scopes: Liste de scopes (ex: ["openid", "profile", "email"]).

    Returns:
        Liste de dicts [{scope, description, required}].
    """
    if not scopes:
        return []

    result = []
    for scope in scopes:
        info = SUPPORTED_SCOPES.get(scope, {})
        result.append({
            "scope": scope,
            "description": info.get("description", "Accès inconnu"),
            "required": info.get("required", False),
        })

    return result


def get_client_scopes_for_consent(
    client: "OAuthClient",
    requested_scopes: list,
) -> list:
    """
    Prépare les scopes à afficher sur la page /consent.

    Filtre les scopes pour ne montrer que ceux que le client peut demander
    (présents dans `client.allowed_scopes`).

    Args:
        client: Le client OAuth.
        requested_scopes: Scopes demandés dans la requête.

    Returns:
        Liste de dicts enrichis.
    """
    if not client or not requested_scopes:
        return []

    # Filtre les scopes autorisés par le client
    allowed = set(client.get_allowed_scopes())
    filtered = [s for s in requested_scopes if s in allowed]

    # Enrichit avec descriptions
    return get_consent_scopes_with_descriptions(filtered)


# =============================================================================
# 7. AUDIT (helper interne)
# =============================================================================

def _audit(event_type: str, user_id: int = None, **kwargs) -> None:
    """Helper interne d'audit (non bloquant)."""
    try:
        from models_audit import AuditLog

        client_id = kwargs.pop("client_id", None)
        ip_address = kwargs.pop("ip_address", None)
        user_agent = kwargs.pop("user_agent", None)
        success = kwargs.pop("success", True)
        error_message = kwargs.pop("error_message", None)

        AuditLog.log(
            event_type=event_type,
            user_id=user_id,
            client_id=client_id,
            ip_address=ip_address,
            user_agent=user_agent,
            success=success,
            error_message=error_message,
            **kwargs,
        )
        db.session.commit()

    except Exception as e:
        logger.exception(f"Erreur _audit (non bloquant) : {e}")
        try:
            db.session.rollback()
        except Exception:
            pass


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    # Vérification
    "has_consented",
    "get_consent",
    "get_active_consent",
    # Enregistrement
    "record_consent",
    # Révocation
    "revoke_consent",
    "revoke_all_user_consents",
    # Liste
    "get_user_consents",
    "get_consent_count",
    "get_client_consent_count",
    # Usage
    "record_consent_usage",
    # UI
    "get_consent_scopes_with_descriptions",
    "get_client_scopes_for_consent",
]
