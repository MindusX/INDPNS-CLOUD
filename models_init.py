# =============================================================================
# INDPNS AUTH — INITIALISATION DES MODÈLES (SQLAlchemy)
# =============================================================================
# Fichier : models_init.py
# Rôle    : Force l'import de TOUS les modèles pour SQLAlchemy
# Version : 1.0.0 (PRODUCTION)
# Auteur  : MindusX / Indpns
# =============================================================================
#
# POURQUOI CE FICHIER EXISTE :
#
#   SQLAlchemy résout les relations (`relationship("OAuthToken")`) par nom
#   de classe. Pour qu'il trouve la classe, il faut que celle-ci soit
#   DÉJÀ IMPORTÉE au moment où SQLAlchemy configure les mappers.
#
#   Le problème classique :
#     - `User` a `relationship("OAuthToken")`
#     - SQLAlchemy essaie de mapper `User` AVANT que `OAuthToken` soit importé
#     - → InvalidRequestError: expression 'OAuthToken' failed to locate a name
#
#   La solution :
#     - Importer TOUS les modèles AVANT que SQLAlchemy ne configure les mappers
#     - C'est le rôle de ce fichier : importer tout, dans le bon ordre
#
# UTILISATION :
#   Dans `app.py`, après `db.init_app(app)`, ajouter :
#     from models_init import init_models
#     init_models()
#
#   OU plus simple : dans `app.py`, importer `models_init` au lieu de `models`.
#
# =============================================================================

import logging

logger = logging.getLogger(__name__)


def init_models():
    """
    Force l'import de TOUS les modèles SQLAlchemy.

    Cette fonction doit être appelée UNE SEULE FOIS, après que l'application
    Flask ait été créée et que `db.init_app(app)` ait été exécuté.

    Elle importe tous les modèles dans le bon ordre pour que SQLAlchemy
    puisse résoudre TOUTES les relations.

    Returns:
        Dict avec les classes importées (utile pour debug).
    """
    logger.debug("Initialisation des modèles SQLAlchemy...")

    # -------------------------------------------------------------------------
    # Import de TOUS les modèles
    # -------------------------------------------------------------------------
    # L'ordre n'a PAS d'importance ici car on importe TOUT d'un coup.
    # SQLAlchemy fera sa propre résolution interne.
    # -------------------------------------------------------------------------

    from models_core import User, UserEmail, UserIdentity
    from models_oauth import (
        OAuthClient,
        OAuthAuthorization,
        OAuthAuthorizationCode,
        OAuthToken,
    )
    from models_session import (
        Session,
        EmailVerificationToken,
        PasswordResetToken,
    )
    from models_audit import AuditLog, RateLimitBucket
    from models_admin import AdminUser, SigningKey
    from models_cloud import CloudProject, CloudResource
    from models_media import UserMedia

    logger.debug("Tous les modèles SQLAlchemy importés.")

    # -------------------------------------------------------------------------
    # Force SQLAlchemy à configurer les mappers
    # -------------------------------------------------------------------------
    # `configure_mappers()` déclenche la résolution de TOUTES les relations.
    # Si une classe manque, on aura l'erreur AVANT de servir la première requête.
    # -------------------------------------------------------------------------

    from sqlalchemy.orm import configure_mappers
    configure_mappers()

    logger.info("Tous les mappers SQLAlchemy configurés avec succès.")

    # -------------------------------------------------------------------------
    # Retourne les classes pour debug
    # -------------------------------------------------------------------------

    return {
        "User": User,
        "UserEmail": UserEmail,
        "UserIdentity": UserIdentity,
        "OAuthClient": OAuthClient,
        "OAuthAuthorization": OAuthAuthorization,
        "OAuthAuthorizationCode": OAuthAuthorizationCode,
        "OAuthToken": OAuthToken,
        "Session": Session,
        "EmailVerificationToken": EmailVerificationToken,
        "PasswordResetToken": PasswordResetToken,
        "AuditLog": AuditLog,
        "RateLimitBucket": RateLimitBucket,
        "AdminUser": AdminUser,
        "SigningKey": SigningKey,
        "CloudProject": CloudProject,
        "CloudResource": CloudResource,
    }


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    "init_models",
]
