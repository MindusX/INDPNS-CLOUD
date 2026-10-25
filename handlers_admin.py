# =============================================================================
# INDPNS AUTH — HANDLERS ADMIN
# =============================================================================
# Fichier : handlers_admin.py
# Rôle    : Actions administratives (CRUD users, clients, stats, audit)
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier gère TOUTES les actions administratives :
#
#   CLIENTS OAUTH :
#     - create_auth_client()       → Créer un nouveau client
#     - update_auth_client()       → Modifier un client
#     - rotate_client_secret()     → Régénérer le secret
#     - delete_auth_client()       → Supprimer un client
#     - list_clients_paginated()   → Lister avec pagination
#
#   USERS :
#     - list_users_paginated()     → Lister avec pagination + recherche
#     - admin_update_user()        → Modifier un user
#     - admin_delete_user()        → Supprimer un user
#     - admin_lock_user()          → Verrouiller un compte
#     - admin_unlock_user()        → Déverrouiller un compte
#     - admin_verify_user_email()  → Forcer la vérification email
#
#   ADMINS :
#     - is_admin_user()            → Vérifier si un user est admin
#     - grant_admin()              → Accorder le rôle admin
#     - revoke_admin()             → Retirer le rôle admin
#     - list_admins()              → Lister les admins
#
#   STATISTIQUES :
#     - get_global_stats()         → Stats globales du système
#     - get_client_stats()         → Stats d'un client
#     - get_user_stats()           → Stats d'un user
#
#   AUDIT :
#     - list_audit_logs_paginated() → Lister les logs avec filtres
#
# =============================================================================

import logging
from typing import Optional, Tuple

from extensions import db
from utils_time import utcnow
from utils_tokens import generate_client_id, generate_client_secret
from utils_crypto import hash_token
from utils_validators import (
    is_valid_url,
    is_valid_email,
    normalize_email,
    is_valid_scope,
    parse_scope_string,
)
from utils_constants import (
    AuditEvent,
    AdminRole,
    ErrorMessages,
    SUPPORTED_SCOPES,
)


logger = logging.getLogger(__name__)


# =============================================================================
# 1. CLIENTS OAUTH — CRUD
# =============================================================================

def create_auth_client(
    name: str,
    redirect_uris: list,
    scopes: list,
    description: str = None,
    logo_url: str = None,
    homepage_url: str = None,
    is_confidential: bool = True,
    owner_email: str = None,
    created_by_user_id: int = None,
) -> Tuple[Optional["OAuthClient"], Optional[str], Optional[str]]:
    """
    Crée un nouveau client OAuth.

    ⚠️ Le client_secret est retourné EN CLAIR une seule fois.

    Args:
        name: Nom du client (ex: "Mindus Data").
        redirect_uris: Liste des URIs de redirection autorisées.
        scopes: Liste des scopes autorisés.
        description: Description (optionnel).
        logo_url: URL du logo (optionnel).
        homepage_url: URL du site (optionnel).
        is_confidential: True = server-side, False = SPA/mobile.
        owner_email: Email du responsable (optionnel).
        created_by_user_id: ID de l'admin créateur.

    Returns:
        Tuple (client, client_secret_clear, error).
    """
    from models_oauth import OAuthClient

    # --- Validations ---
    if not name or not name.strip():
        return None, None, "Le nom du client est requis."

    if not redirect_uris or not isinstance(redirect_uris, list):
        return None, None, "Au moins une redirect_uri est requise."

    # Valide chaque redirect_uri
    for uri in redirect_uris:
        if not is_valid_url(uri):
            return None, None, f"redirect_uri invalide : {uri}"

    if not scopes or not isinstance(scopes, list):
        return None, None, "Au moins un scope est requis."

    # Valide chaque scope
    for scope in scopes:
        if not is_valid_scope(scope):
            return None, None, f"Scope invalide : {scope}"

    if owner_email and not is_valid_email(owner_email):
        return None, None, "Email du propriétaire invalide."

    # --- Génération ---
    try:
        client_id = generate_client_id(name)
        client_secret_clear = generate_client_secret()

        client = OAuthClient(
            client_id=client_id,
            name=name.strip()[:255],
            description=description.strip() if description else None,
            logo_url=logo_url,
            homepage_url=homepage_url,
            redirect_uris=list(set(redirect_uris)),  # déduplique
            allowed_scopes=sorted(set(scopes)),
            is_confidential=is_confidential,
            is_active=True,
            owner_email=normalize_email(owner_email) if owner_email else None,
        )

        # Hash le secret
        client.set_secret(client_secret_clear)

        db.session.add(client)
        db.session.commit()

        logger.info(f"Client OAuth créé : client_id={client_id} name={name}")

        # Audit
        _audit(
            AuditEvent.ADMIN_CLIENT_CREATED,
            user_id=created_by_user_id,
            success=True,
            client_id=client.id,
            client_name=name,
        )

        return client, client_secret_clear, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur create_auth_client : {e}")
        return None, None, ErrorMessages.INTERNAL_ERROR


def update_auth_client(
    client_id: int,
    name: str = None,
    redirect_uris: list = None,
    scopes: list = None,
    description: str = None,
    logo_url: str = None,
    homepage_url: str = None,
    is_active: bool = None,
    admin_user_id: int = None,
) -> Tuple[Optional["OAuthClient"], Optional[str]]:
    """
    Met à jour un client OAuth.

    Args:
        client_id: ID du client.
        name: Nouveau nom (optionnel).
        redirect_uris: Nouvelles URIs (optionnel).
        scopes: Nouveaux scopes (optionnel).
        description: Nouvelle description.
        logo_url: Nouveau logo.
        homepage_url: Nouvelle URL.
        is_active: Activer/désactiver.
        admin_user_id: ID de l'admin.

    Returns:
        Tuple (client, error).
    """
    from models_oauth import OAuthClient

    if not client_id:
        return None, "client_id requis."

    client = (
        db.session.query(OAuthClient)
        .filter(OAuthClient.id == client_id)
        .first()
    )

    if not client:
        return None, "Client introuvable."

    try:
        if name is not None:
            if not name.strip():
                return None, "Le nom ne peut pas être vide."
            client.name = name.strip()[:255]

        if redirect_uris is not None:
            if not redirect_uris:
                return None, "Au moins une redirect_uri requise."
            for uri in redirect_uris:
                if not is_valid_url(uri):
                    return None, f"redirect_uri invalide : {uri}"
            client.redirect_uris = list(set(redirect_uris))

        if scopes is not None:
            if not scopes:
                return None, "Au moins un scope requis."
            for scope in scopes:
                if not is_valid_scope(scope):
                    return None, f"Scope invalide : {scope}"
            client.allowed_scopes = sorted(set(scopes))

        if description is not None:
            client.description = description.strip() if description else None

        if logo_url is not None:
            client.logo_url = logo_url

        if homepage_url is not None:
            client.homepage_url = homepage_url

        if is_active is not None:
            client.is_active = bool(is_active)

        client.updated_at = utcnow()
        db.session.commit()

        logger.info(f"Client OAuth mis à jour : client_id={client.client_id}")

        _audit(
            AuditEvent.ADMIN_CLIENT_UPDATED,
            user_id=admin_user_id,
            success=True,
            client_id=client.id,
        )

        return client, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur update_auth_client : {e}")
        return None, ErrorMessages.INTERNAL_ERROR


def rotate_client_secret(
    client_id: int,
    admin_user_id: int = None,
) -> Tuple[Optional[str], Optional[str]]:
    """
    Régénère le client_secret d'un client.

    ⚠️ Le nouveau secret est retourné EN CLAIR une seule fois.
    ⚠️ L'ancien secret ne fonctionne plus.

    Args:
        client_id: ID du client.
        admin_user_id: ID de l'admin.

    Returns:
        Tuple (new_secret_clear, error).
    """
    from models_oauth import OAuthClient

    if not client_id:
        return None, "client_id requis."

    client = (
        db.session.query(OAuthClient)
        .filter(OAuthClient.id == client_id)
        .first()
    )

    if not client:
        return None, "Client introuvable."

    try:
        new_secret = generate_client_secret()
        client.set_secret(new_secret)
        client.updated_at = utcnow()
        db.session.commit()

        logger.warning(
            f"Secret client régénéré : client_id={client.client_id}"
        )

        _audit(
            AuditEvent.ADMIN_CLIENT_SECRET_ROTATED,
            user_id=admin_user_id,
            success=True,
            client_id=client.id,
        )

        return new_secret, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur rotate_client_secret : {e}")
        return None, ErrorMessages.INTERNAL_ERROR


def delete_auth_client(
    client_id: int,
    admin_user_id: int = None,
) -> Tuple[bool, Optional[str]]:
    """
    Supprime un client OAuth.

    ⚠️ CASCADE : tokens, consentements associés sont supprimés.

    Args:
        client_id: ID du client.
        admin_user_id: ID de l'admin.

    Returns:
        Tuple (success, error).
    """
    from models_oauth import OAuthClient

    if not client_id:
        return False, "client_id requis."

    client = (
        db.session.query(OAuthClient)
        .filter(OAuthClient.id == client_id)
        .first()
    )

    if not client:
        return False, "Client introuvable."

    try:
        client_name = client.name
        client_id_str = client.client_id

        db.session.delete(client)
        db.session.commit()

        logger.warning(
            f"Client OAuth supprimé : client_id={client_id_str} name={client_name}"
        )

        _audit(
            AuditEvent.ADMIN_CLIENT_DELETED,
            user_id=admin_user_id,
            success=True,
            deleted_client_id=client_id_str,
            deleted_client_name=client_name,
        )

        return True, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur delete_auth_client : {e}")
        return False, ErrorMessages.INTERNAL_ERROR


# =============================================================================
# 2. CLIENTS OAUTH — LISTE
# =============================================================================

def list_clients_paginated(
    page: int = 1,
    per_page: int = 25,
    search: str = None,
    active_only: bool = False,
) -> dict:
    """
    Liste les clients OAuth avec pagination.

    Args:
        page: Numéro de page (1-indexed).
        per_page: Éléments par page.
        search: Recherche par nom ou client_id.
        active_only: Ne retourner que les actifs.

    Returns:
        Dictionnaire de pagination.
    """
    from models_oauth import OAuthClient

    try:
        query = db.session.query(OAuthClient)

        if search:
            search_pattern = f"%{search.strip()}%"
            query = query.filter(
                db.or_(
                    OAuthClient.name.ilike(search_pattern),
                    OAuthClient.client_id.ilike(search_pattern),
                )
            )

        if active_only:
            query = query.filter(OAuthClient.is_active.is_(True))

        query = query.order_by(OAuthClient.created_at.desc())

        # Pagination
        pagination = query.paginate(
            page=max(1, page),
            per_page=min(100, max(1, per_page)),
            error_out=False,
        )

        return {
            "items": [c.to_dict_admin() for c in pagination.items],
            "total": pagination.total,
            "page": pagination.page,
            "per_page": pagination.per_page,
            "pages": pagination.pages,
            "has_next": pagination.has_next,
            "has_prev": pagination.has_prev,
        }

    except Exception as e:
        logger.exception(f"Erreur list_clients_paginated : {e}")
        return {
            "items": [], "total": 0, "page": 1, "per_page": per_page,
            "pages": 0, "has_next": False, "has_prev": False,
        }


# =============================================================================
# 3. USERS — LISTE & MODIFICATION
# =============================================================================

def list_users_paginated(
    page: int = 1,
    per_page: int = 25,
    search: str = None,
    active_only: bool = False,
    verified_only: bool = False,
) -> dict:
    """
    Liste les users avec pagination.

    Args:
        page: Numéro de page.
        per_page: Éléments par page.
        search: Recherche par email, username ou display_name.
        active_only: Ne retourner que les actifs.
        verified_only: Ne retourner que les emails vérifiés.

    Returns:
        Dictionnaire de pagination.
    """
    from models_core import User

    try:
        query = db.session.query(User)

        if search:
            search_pattern = f"%{search.strip().lower()}%"
            query = query.filter(
                db.or_(
                    User.primary_email_lower.ilike(search_pattern),
                    User.username.ilike(search_pattern),
                    User.display_name.ilike(search_pattern),
                )
            )

        if active_only:
            query = query.filter(User.is_active.is_(True))

        if verified_only:
            query = query.filter(User.email_verified.is_(True))

        query = query.order_by(User.created_at.desc())

        pagination = query.paginate(
            page=max(1, page),
            per_page=min(100, max(1, per_page)),
            error_out=False,
        )

        return {
            "items": [u.to_dict_full() for u in pagination.items],
            "total": pagination.total,
            "page": pagination.page,
            "per_page": pagination.per_page,
            "pages": pagination.pages,
            "has_next": pagination.has_next,
            "has_prev": pagination.has_prev,
        }

    except Exception as e:
        logger.exception(f"Erreur list_users_paginated : {e}")
        return {
            "items": [], "total": 0, "page": 1, "per_page": per_page,
            "pages": 0, "has_next": False, "has_prev": False,
        }


def admin_update_user(
    user_id: int,
    is_active: bool = None,
    email_verified: bool = None,
    display_name: str = None,
    admin_user_id: int = None,
) -> Tuple[Optional["User"], Optional[str]]:
    """
    Modifie un user (admin).

    Args:
        user_id: ID du user.
        is_active: Activer/désactiver.
        email_verified: Forcer la vérification email.
        display_name: Nouveau nom.
        admin_user_id: ID de l'admin.

    Returns:
        Tuple (user, error).
    """
    from models_core import User

    if not user_id:
        return None, "user_id requis."

    user = db.session.query(User).filter(User.id == user_id).first()
    if not user:
        return None, "Utilisateur introuvable."

    try:
        if is_active is not None:
            user.is_active = bool(is_active)

        if email_verified is not None and email_verified and not user.email_verified:
            user.mark_email_verified()

        if display_name is not None and display_name.strip():
            user.display_name = display_name.strip()[:255]

        user.updated_at = utcnow()
        db.session.commit()

        logger.info(f"User mis à jour (admin) : user_id={user_id}")

        _audit(
            AuditEvent.ADMIN_USER_UPDATED,
            user_id=admin_user_id,
            success=True,
            target_user_id=user_id,
        )

        return user, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur admin_update_user : {e}")
        return None, ErrorMessages.INTERNAL_ERROR


def admin_delete_user(
    user_id: int,
    admin_user_id: int = None,
) -> Tuple[bool, Optional[str]]:
    """
    Supprime un user (admin).

    Args:
        user_id: ID du user.
        admin_user_id: ID de l'admin.

    Returns:
        Tuple (success, error).
    """
    from models_core import User

    if not user_id:
        return False, "user_id requis."

    user = db.session.query(User).filter(User.id == user_id).first()
    if not user:
        return False, "Utilisateur introuvable."

    try:
        email = user.primary_email
        db.session.delete(user)
        db.session.commit()

        logger.warning(f"User supprimé (admin) : user_id={user_id} email={email}")

        _audit(
            AuditEvent.ADMIN_USER_DELETED,
            user_id=admin_user_id,
            success=True,
            deleted_user_id=user_id,
            deleted_email=email,
        )

        return True, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur admin_delete_user : {e}")
        return False, ErrorMessages.INTERNAL_ERROR


def admin_lock_user(
    user_id: int,
    duration_seconds: int = 900,
    admin_user_id: int = None,
) -> Tuple[bool, Optional[str]]:
    """
    Verrouille un compte user (admin).

    Args:
        user_id: ID du user.
        duration_seconds: Durée du verrouillage.
        admin_user_id: ID de l'admin.

    Returns:
        Tuple (success, error).
    """
    from models_core import User

    if not user_id:
        return False, "user_id requis."

    user = db.session.query(User).filter(User.id == user_id).first()
    if not user:
        return False, "Utilisateur introuvable."

    try:
        user.lock_account(duration_seconds)
        db.session.commit()

        logger.warning(f"User verrouillé (admin) : user_id={user_id}")

        _audit(
            AuditEvent.ACCOUNT_LOCKED,
            user_id=admin_user_id,
            success=True,
            target_user_id=user_id,
            duration=duration_seconds,
        )

        return True, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur admin_lock_user : {e}")
        return False, ErrorMessages.INTERNAL_ERROR


def admin_unlock_user(
    user_id: int,
    admin_user_id: int = None,
) -> Tuple[bool, Optional[str]]:
    """
    Déverrouille un compte user (admin).

    Args:
        user_id: ID du user.
        admin_user_id: ID de l'admin.

    Returns:
        Tuple (success, error).
    """
    from models_core import User

    if not user_id:
        return False, "user_id requis."

    user = db.session.query(User).filter(User.id == user_id).first()
    if not user:
        return False, "Utilisateur introuvable."

    try:
        user.unlock_account()
        db.session.commit()

        logger.info(f"User déverrouillé (admin) : user_id={user_id}")

        _audit(
            AuditEvent.ACCOUNT_UNLOCKED,
            user_id=admin_user_id,
            success=True,
            target_user_id=user_id,
        )

        return True, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur admin_unlock_user : {e}")
        return False, ErrorMessages.INTERNAL_ERROR


# =============================================================================
# 4. ADMINS — GESTION DES RÔLES
# =============================================================================

def is_admin_user(user_id: int) -> bool:
    """
    Vérifie si un user est administrateur.

    Args:
        user_id: ID du user.

    Returns:
        True si admin.
    """
    from models_admin import AdminUser

    if not user_id:
        return False

    return (
        db.session.query(AdminUser.id)
        .filter(AdminUser.user_id == user_id)
        .first()
        is not None
    )


def is_super_admin_user(user_id: int) -> bool:
    """Vérifie si un user est super_admin."""
    from models_admin import AdminUser

    if not user_id:
        return False

    admin = (
        db.session.query(AdminUser)
        .filter(AdminUser.user_id == user_id)
        .first()
    )
    return admin is not None and admin.role == AdminRole.SUPER_ADMIN


def get_admin_role(user_id: int) -> Optional[str]:
    """
    Récupère le rôle admin d'un user.

    Args:
        user_id: ID du user.

    Returns:
        "admin", "super_admin" ou None.
    """
    from models_admin import AdminUser

    if not user_id:
        return None

    admin = (
        db.session.query(AdminUser)
        .filter(AdminUser.user_id == user_id)
        .first()
    )
    return admin.role if admin else None


def grant_admin(
    user_id: int,
    role: str = "admin",
    granted_by_user_id: int = None,
) -> Tuple[bool, Optional[str]]:
    """
    Accorde le rôle admin à un user.

    Args:
        user_id: ID du user.
        role: "admin" ou "super_admin".
        granted_by_user_id: ID de l'admin qui accorde.

    Returns:
        Tuple (success, error).
    """
    from models_core import User
    from models_admin import AdminUser

    if not user_id:
        return False, "user_id requis."

    if role not in AdminRole.ALL:
        return False, f"Rôle invalide : {role}"

    user = db.session.query(User).filter(User.id == user_id).first()
    if not user:
        return False, "Utilisateur introuvable."

    try:
        existing = (
            db.session.query(AdminUser)
            .filter(AdminUser.user_id == user_id)
            .first()
        )

        if existing:
            # Met à jour le rôle
            existing.role = role
            existing.granted_by = granted_by_user_id
            existing.granted_at = utcnow()
        else:
            # Crée
            admin = AdminUser(
                user_id=user_id,
                role=role,
                granted_by=granted_by_user_id,
            )
            db.session.add(admin)

        db.session.commit()

        logger.warning(
            f"Rôle admin accordé : user_id={user_id} role={role} "
            f"by={granted_by_user_id}"
        )

        _audit(
            AuditEvent.ADMIN_GRANTED,
            user_id=granted_by_user_id,
            success=True,
            target_user_id=user_id,
            role=role,
        )

        return True, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur grant_admin : {e}")
        return False, ErrorMessages.INTERNAL_ERROR


def revoke_admin(
    user_id: int,
    revoked_by_user_id: int = None,
) -> Tuple[bool, Optional[str]]:
    """
    Retire le rôle admin d'un user.

    Args:
        user_id: ID du user.
        revoked_by_user_id: ID de l'admin qui révoque.

    Returns:
        Tuple (success, error).
    """
    from models_admin import AdminUser

    if not user_id:
        return False, "user_id requis."

    admin = (
        db.session.query(AdminUser)
        .filter(AdminUser.user_id == user_id)
        .first()
    )

    if not admin:
        return False, "Cet utilisateur n'est pas admin."

    try:
        # Empêche de révoquer le dernier super_admin
        if admin.role == AdminRole.SUPER_ADMIN:
            super_admin_count = (
                db.session.query(AdminUser)
                .filter(AdminUser.role == AdminRole.SUPER_ADMIN)
                .count()
            )
            if super_admin_count <= 1:
                return False, "Impossible de révoquer le dernier super_admin."

        db.session.delete(admin)
        db.session.commit()

        logger.warning(
            f"Rôle admin révoqué : user_id={user_id} by={revoked_by_user_id}"
        )

        _audit(
            AuditEvent.ADMIN_REVOKED,
            user_id=revoked_by_user_id,
            success=True,
            target_user_id=user_id,
        )

        return True, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur revoke_admin : {e}")
        return False, ErrorMessages.INTERNAL_ERROR


def list_admins() -> list:
    """
    Liste tous les admins.

    Returns:
        Liste de AdminUser.
    """
    from models_admin import AdminUser

    try:
        return (
            db.session.query(AdminUser)
            .order_by(AdminUser.granted_at.desc())
            .all()
        )
    except Exception as e:
        logger.exception(f"Erreur list_admins : {e}")
        return []


# =============================================================================
# 5. STATISTIQUES
# =============================================================================

def get_global_stats(days: int = 30) -> dict:
    """
    Récupère les statistiques globales du système.

    Args:
        days: Période d'analyse en jours.

    Returns:
        Dictionnaire de statistiques.
    """
    from models_core import User
    from models_oauth import (
        OAuthClient,
        OAuthToken,
        OAuthAuthorization,
    )
    from models_session import Session
    from models_audit import AuditLog
    from utils_time import now_plus_days

    try:
        cutoff = now_plus_days(-days)
        now = utcnow()

        # Users
        total_users = db.session.query(User).count()
        active_users = (
            db.session.query(User)
            .filter(User.is_active.is_(True))
            .count()
        )
        verified_users = (
            db.session.query(User)
            .filter(User.email_verified.is_(True))
            .count()
        )
        new_users = (
            db.session.query(User)
            .filter(User.created_at >= cutoff)
            .count()
        )

        # Clients OAuth
        total_clients = db.session.query(OAuthClient).count()
        active_clients = (
            db.session.query(OAuthClient)
            .filter(OAuthClient.is_active.is_(True))
            .count()
        )

        # Tokens
        active_tokens = (
            db.session.query(OAuthToken)
            .filter(
                OAuthToken.revoked.is_(False),
                OAuthToken.access_expires_at > now,
            )
            .count()
        )
        total_consents = (
            db.session.query(OAuthAuthorization)
            .filter(OAuthAuthorization.revoked_at.is_(None))
            .count()
        )

        # Sessions
        active_sessions = (
            db.session.query(Session)
            .filter(
                Session.revoked.is_(False),
                Session.expires_at > now,
            )
            .count()
        )

        # Audit
        total_events = (
            db.session.query(AuditLog)
            .filter(AuditLog.created_at >= cutoff)
            .count()
        )
        failed_events = (
            db.session.query(AuditLog)
            .filter(
                AuditLog.created_at >= cutoff,
                AuditLog.success.is_(False),
            )
            .count()
        )

        return {
            "period_days": days,
            "users": {
                "total": total_users,
                "active": active_users,
                "verified": verified_users,
                "new": new_users,
            },
            "clients": {
                "total": total_clients,
                "active": active_clients,
            },
            "tokens": {
                "active": active_tokens,
                "consents": total_consents,
            },
            "sessions": {
                "active": active_sessions,
            },
            "audit": {
                "total_events": total_events,
                "failed_events": failed_events,
                "success_rate": round(
                    (total_events - failed_events) / total_events * 100, 2
                ) if total_events > 0 else 0,
            },
        }

    except Exception as e:
        logger.exception(f"Erreur get_global_stats : {e}")
        return {}


def get_client_stats(client_id: int, days: int = 30) -> dict:
    """
    Récupère les statistiques d'un client OAuth.

    Args:
        client_id: ID du client.
        days: Période d'analyse.

    Returns:
        Dictionnaire de statistiques.
    """
    from models_oauth import OAuthToken, OAuthAuthorization
    from models_audit import AuditLog
    from utils_time import now_plus_days

    if not client_id:
        return {}

    try:
        cutoff = now_plus_days(-days)
        now = utcnow()

        # Tokens actifs
        active_tokens = (
            db.session.query(OAuthToken)
            .filter(
                OAuthToken.client_id == client_id,
                OAuthToken.revoked.is_(False),
                OAuthToken.access_expires_at > now,
            )
            .count()
        )

        # Consentements actifs
        active_consents = (
            db.session.query(OAuthAuthorization)
            .filter(
                OAuthAuthorization.client_id == client_id,
                OAuthAuthorization.revoked_at.is_(None),
            )
            .count()
        )

        # Événements
        events = (
            db.session.query(AuditLog)
            .filter(
                AuditLog.client_id == client_id,
                AuditLog.created_at >= cutoff,
            )
            .count()
        )

        return {
            "client_id": client_id,
            "period_days": days,
            "active_tokens": active_tokens,
            "active_consents": active_consents,
            "events": events,
        }

    except Exception as e:
        logger.exception(f"Erreur get_client_stats : {e}")
        return {}


def get_user_stats(user_id: int, days: int = 30) -> dict:
    """
    Récupère les statistiques d'un user.

    Args:
        user_id: ID du user.
        days: Période d'analyse.

    Returns:
        Dictionnaire de statistiques.
    """
    from models_oauth import OAuthToken, OAuthAuthorization
    from models_session import Session
    from models_audit import AuditLog
    from utils_time import now_plus_days

    if not user_id:
        return {}

    try:
        cutoff = now_plus_days(-days)
        now = utcnow()

        active_sessions = (
            db.session.query(Session)
            .filter(
                Session.user_id == user_id,
                Session.revoked.is_(False),
                Session.expires_at > now,
            )
            .count()
        )

        active_tokens = (
            db.session.query(OAuthToken)
            .filter(
                OAuthToken.user_id == user_id,
                OAuthToken.revoked.is_(False),
                OAuthToken.access_expires_at > now,
            )
            .count()
        )

        active_consents = (
            db.session.query(OAuthAuthorization)
            .filter(
                OAuthAuthorization.user_id == user_id,
                OAuthAuthorization.revoked_at.is_(None),
            )
            .count()
        )

        events = (
            db.session.query(AuditLog)
            .filter(
                AuditLog.user_id == user_id,
                AuditLog.created_at >= cutoff,
            )
            .count()
        )

        return {
            "user_id": user_id,
            "period_days": days,
            "active_sessions": active_sessions,
            "active_tokens": active_tokens,
            "active_consents": active_consents,
            "events": events,
        }

    except Exception as e:
        logger.exception(f"Erreur get_user_stats : {e}")
        return {}


# =============================================================================
# 6. AUDIT LOGS (pagination + filtres)
# =============================================================================

def list_audit_logs_paginated(
    page: int = 1,
    per_page: int = 50,
    event_types: list = None,
    user_id: int = None,
    client_id: int = None,
    success_only: bool = False,
    failures_only: bool = False,
    start_date=None,
    end_date=None,
) -> dict:
    """
    Liste les logs d'audit avec pagination et filtres.

    Args:
        page: Numéro de page.
        per_page: Éléments par page.
        event_types: Filtre par types.
        user_id: Filtre par user.
        client_id: Filtre par client.
        success_only: Ne retourner que les succès.
        failures_only: Ne retourner que les échecs.
        start_date: Date de début.
        end_date: Date de fin.

    Returns:
        Dictionnaire de pagination.
    """
    from models_audit import AuditLog

    try:
        query = db.session.query(AuditLog)

        if event_types:
            query = query.filter(AuditLog.event_type.in_(event_types))

        if user_id:
            query = query.filter(AuditLog.user_id == user_id)

        if client_id:
            query = query.filter(AuditLog.client_id == client_id)

        if success_only:
            query = query.filter(AuditLog.success.is_(True))
        elif failures_only:
            query = query.filter(AuditLog.success.is_(False))

        if start_date:
            query = query.filter(AuditLog.created_at >= start_date)

        if end_date:
            query = query.filter(AuditLog.created_at <= end_date)

        query = query.order_by(AuditLog.created_at.desc())

        pagination = query.paginate(
            page=max(1, page),
            per_page=min(200, max(1, per_page)),
            error_out=False,
        )

        return {
            "items": [log.to_dict() for log in pagination.items],
            "total": pagination.total,
            "page": pagination.page,
            "per_page": pagination.per_page,
            "pages": pagination.pages,
            "has_next": pagination.has_next,
            "has_prev": pagination.has_prev,
        }

    except Exception as e:
        logger.exception(f"Erreur list_audit_logs_paginated : {e}")
        return {
            "items": [], "total": 0, "page": 1, "per_page": per_page,
            "pages": 0, "has_next": False, "has_prev": False,
        }


# =============================================================================
# 7. HELPERS INTERNES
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
    # Clients OAuth
    "create_auth_client",
    "update_auth_client",
    "rotate_client_secret",
    "delete_auth_client",
    "list_clients_paginated",
    # Users
    "list_users_paginated",
    "admin_update_user",
    "admin_delete_user",
    "admin_lock_user",
    "admin_unlock_user",
    # Admins
    "is_admin_user",
    "is_super_admin_user",
    "get_admin_role",
    "grant_admin",
    "revoke_admin",
    "list_admins",
    # Stats
    "get_global_stats",
    "get_client_stats",
    "get_user_stats",
    # Audit
    "list_audit_logs_paginated",
]
