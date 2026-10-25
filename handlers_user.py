# =============================================================================
# INDPNS AUTH — HANDLERS UTILISATEUR
# =============================================================================
# Fichier : handlers_user.py
# Rôle    : Logique métier CRUD utilisateur, password, email, OAuth liaison
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier contient TOUTE la logique métier liée aux utilisateurs :
#   - Création de compte (email/password + OAuth)
#   - Recherche (par email, ID, provider)
#   - Gestion du mot de passe (changement, reset)
#   - Vérification email
#   - Liaison OAuth (upsert_user_from_identity)
#   - Gestion des identités externes (GitHub, Google, GitLab, Bitbucket)
#
# RÈGLES IMPORTANTES :
#   - Anti-énumération : ne jamais révéler si un email existe (sauf signup)
#   - Auto-vérification : un user OAuth est auto-vérifié si le provider
#     confirme l'email
#   - Username : généré depuis l'email si non fourni, avec suffixe si collision
#   - Liaison automatique : si un user existe avec le même email vérifié,
#     on lie l'identité OAuth au lieu de créer un doublon
#   - Toutes les fonctions retournent (result, error) — pas d'exceptions
#
# =============================================================================

import logging
import re
import secrets
from datetime import datetime
from typing import Optional, Tuple

from sqlalchemy.exc import IntegrityError

from extensions import db
from utils_crypto import (
    hash_password,
    verify_password,
    hash_token,
    verify_token_hash,
)
from utils_time import (
    utcnow,
    now_plus_days,
    now_plus_hours,
    now_plus_seconds,
    is_expired,
)
from utils_validators import (
    is_valid_email,
    normalize_email,
    validate_password_strength,
    is_valid_username,
    generate_username_from_email,
)
from utils_tokens import (
    generate_email_verification_token,
    generate_password_reset_token,
)
from utils_constants import AuditEvent, ErrorMessages


logger = logging.getLogger(__name__)


# =============================================================================
# 1. RECHERCHE UTILISATEUR
# =============================================================================

def find_user_by_id(user_id: int) -> Optional["User"]:
    """
    Recherche un utilisateur par son ID.

    Args:
        user_id: ID de l'utilisateur.

    Returns:
        L'utilisateur ou None.
    """
    from models_core import User

    if not user_id:
        return None

    return db.session.query(User).filter(User.id == user_id).first()


def find_user_by_email(email: str) -> Optional["User"]:
    """
    Recherche un utilisateur par email (case-insensitive).

    Args:
        email: Adresse email.

    Returns:
        L'utilisateur ou None.
    """
    from models_core import User

    if not email:
        return None

    normalized = normalize_email(email)
    return (
        db.session.query(User)
        .filter(User.primary_email_lower == normalized)
        .first()
    )


def find_user_by_username(username: str) -> Optional["User"]:
    """
    Recherche un utilisateur par username (case-insensitive).

    Args:
        username: Nom d'utilisateur.

    Returns:
        L'utilisateur ou None.
    """
    from models_core import User

    if not username:
        return None

    return (
        db.session.query(User)
        .filter(db.func.lower(User.username) == username.lower())
        .first()
    )


def find_user_by_provider(
    provider: str, provider_user_id: str
) -> Optional["User"]:
    """
    Recherche un utilisateur via son identité OAuth externe.

    Args:
        provider: "github", "google", "gitlab", "bitbucket".
        provider_user_id: ID unique chez le provider.

    Returns:
        L'utilisateur ou None.
    """
    from models_core import User, UserIdentity

    if not provider or not provider_user_id:
        return None

    identity = (
        db.session.query(UserIdentity)
        .filter(
            UserIdentity.provider == provider,
            UserIdentity.provider_user_id == str(provider_user_id),
        )
        .first()
    )

    if not identity:
        return None

    return db.session.query(User).filter(User.id == identity.user_id).first()


def find_identity(user_id: int, provider: str) -> Optional["UserIdentity"]:
    """
    Recherche une identité OAuth pour un user + provider.

    Args:
        user_id: ID de l'utilisateur.
        provider: Nom du provider.

    Returns:
        L'identité ou None.
    """
    from models_core import UserIdentity

    return (
        db.session.query(UserIdentity)
        .filter(
            UserIdentity.user_id == user_id,
            UserIdentity.provider == provider,
        )
        .first()
    )


# =============================================================================
# 2. CRÉATION UTILISATEUR
# =============================================================================

def create_user(
    email: str,
    password: str,
    name: str = None,
    email_verified: bool = False,
    locale: str = "fr",
    timezone: str = "UTC",
) -> Tuple[Optional["User"], Optional[str]]:
    """
    Crée un nouvel utilisateur avec email + mot de passe.

    Étapes :
      1. Valide l'email
      2. Vérifie que l'email n'existe pas déjà
      3. Valide la force du mot de passe
      4. Génère un username unique
      5. Crée le User
      6. Crée le UserEmail (is_primary=True)
      7. Commit

    Args:
        email: Email de l'utilisateur.
        password: Mot de passe en clair.
        name: Nom affiché (optionnel, dérivé de l'email sinon).
        email_verified: True si l'email est déjà vérifié (OAuth).
        locale: Langue (fr par défaut).
        timezone: Timezone IANA (UTC par défaut).

    Returns:
        Tuple (user, error). Si succès : (User, None).
                               Si échec : (None, message_erreur).
    """
    from models_core import User, UserEmail

    # --- Validation de l'email ---
    if not email or not is_valid_email(email):
        return None, ErrorMessages.INVALID_EMAIL

    normalized_email = normalize_email(email)

    # --- Vérification anti-doublon ---
    if find_user_by_email(normalized_email):
        return None, ErrorMessages.EMAIL_ALREADY_EXISTS

    # --- Validation du mot de passe ---
    if password:
        is_valid, errors = validate_password_strength(password)
        if not is_valid:
            return None, errors[0] if errors else ErrorMessages.WEAK_PASSWORD

    # --- Génération du username ---
    username = _generate_unique_username(
        name or normalized_email.split("@")[0]
    )

    # --- Génération du display_name ---
    display_name = (name or normalized_email.split("@")[0]).strip()[:255]
    if not display_name:
        display_name = normalized_email.split("@")[0][:255]

    # --- Création du User ---
    user = User(
        primary_email=email.strip(),
        primary_email_lower=normalized_email,
        display_name=display_name,
        username=username,
        locale=locale,
        timezone=timezone,
        email_verified=email_verified,
        email_verified_at=utcnow() if email_verified else None,
    )

    if password:
        user.set_password(password)

    try:
        db.session.add(user)
        db.session.flush()  # Récupère l'ID sans commit

        # --- Création du UserEmail primaire ---
        user_email = UserEmail(
            user_id=user.id,
            email=email.strip(),
            email_lower=normalized_email,
            is_primary=True,
            is_verified=email_verified,
            verified_at=utcnow() if email_verified else None,
        )
        db.session.add(user_email)

        db.session.commit()
        logger.info(f"User créé : {user.id} ({normalized_email})")

        # --- Log d'audit ---
        _audit(
            AuditEvent.SIGNUP,
            user_id=user.id,
            success=True,
            email=normalized_email,
            provider="email" if password else "oauth",
        )

        return user, None

    except IntegrityError as e:
        db.session.rollback()
        logger.error(f"IntegrityError création user : {e}")

        # Détecte la collision spécifique
        error_str = str(e).lower()
        if "primary_email" in error_str or "email" in error_str:
            return None, ErrorMessages.EMAIL_ALREADY_EXISTS
        if "username" in error_str:
            return None, ErrorMessages.USERNAME_ALREADY_EXISTS

        return None, ErrorMessages.INTERNAL_ERROR

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur création user : {e}")
        return None, ErrorMessages.INTERNAL_ERROR


def _generate_unique_username(base: str, max_attempts: int = 10) -> str:
    """
    Génère un username unique à partir d'une base.

    Exemple : "jean.dupont" → "jean.dupont"
              Si pris → "jean.dupont_a1b2"
              Si toujours pris → "jean.dupont_c3d4"
              ...

    Args:
        base: Base du username (ex: partie locale de l'email).
        max_attempts: Nombre max de tentatives.

    Returns:
        Username unique valide (3-32 chars).

    Raises:
        RuntimeError: Si aucun username n'a pu être généré.
    """
    # Nettoie la base
    base = re.sub(r"[^a-zA-Z0-9_-]", "_", base).strip("_")[:24]
    if len(base) < 3:
        base = f"user_{base}" if base else "user"

    # Essaye la base telle quelle
    if is_valid_username(base) and not find_user_by_username(base):
        return base

    # Essaye avec suffixe aléatoire
    for _ in range(max_attempts):
        suffix = secrets.token_hex(2)  # 4 chars hex
        candidate = f"{base}_{suffix}"
        if len(candidate) > 32:
            candidate = candidate[:32]

        if is_valid_username(candidate) and not find_user_by_username(candidate):
            return candidate

    # Fallback : username purement aléatoire
    for _ in range(max_attempts):
        candidate = f"user_{secrets.token_hex(6)}"  # 12 chars hex
        if is_valid_username(candidate) and not find_user_by_username(candidate):
            return candidate

    raise RuntimeError("Impossible de générer un username unique.")


# =============================================================================
# 3. MOT DE PASSE
# =============================================================================

def update_password(
    user: "User", new_password: str
) -> Tuple[bool, Optional[str]]:
    """
    Met à jour le mot de passe d'un utilisateur.

    ⚠️ Ne révoque PAS les sessions (à faire par le caller si nécessaire).

    Args:
        user: L'utilisateur.
        new_password: Nouveau mot de passe en clair.

    Returns:
        Tuple (success, error).
    """
    if not user:
        return False, "Utilisateur introuvable."

    # Valide la force du mot de passe
    is_valid, errors = validate_password_strength(new_password)
    if not is_valid:
        return False, errors[0] if errors else ErrorMessages.WEAK_PASSWORD

    try:
        user.set_password(new_password)
        user.updated_at = utcnow()
        db.session.commit()

        logger.info(f"Mot de passe mis à jour : user_id={user.id}")

        _audit(
            AuditEvent.PASSWORD_CHANGED,
            user_id=user.id,
            success=True,
        )

        return True, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur update_password : {e}")
        return False, ErrorMessages.INTERNAL_ERROR


def change_user_password(
    user: "User", old_password: str, new_password: str
) -> Tuple[bool, Optional[str]]:
    """
    Change le mot de passe avec vérification de l'ancien.

    Args:
        user: L'utilisateur.
        old_password: Ancien mot de passe en clair.
        new_password: Nouveau mot de passe en clair.

    Returns:
        Tuple (success, error).
    """
    if not user:
        return False, "Utilisateur introuvable."

    # Vérifie que l'ancien mot de passe est correct
    if not user.has_password():
        return False, "Aucun mot de passe défini sur ce compte."

    if not user.check_password(old_password):
        _audit(
            AuditEvent.PASSWORD_CHANGED,
            user_id=user.id,
            success=False,
            error_message="Ancien mot de passe incorrect",
        )
        return False, ErrorMessages.INVALID_CREDENTIALS

    # Vérifie que le nouveau est différent
    if old_password == new_password:
        return False, "Le nouveau mot de passe doit être différent de l'ancien."

    # Met à jour
    return update_password(user, new_password)


# =============================================================================
# 4. VÉRIFICATION EMAIL
# =============================================================================

def create_email_verification_token(
    user: "User", email: str = None
) -> Tuple[Optional[str], Optional[str]]:
    """
    Crée un token de vérification email et le persiste.

    ⚠️ Le token EN CLAIR est retourné UNE SEULE FOIS (pour envoi par email).
    Seul son hash est stocké en DB.

    Args:
        user: L'utilisateur.
        email: Email à vérifier (par défaut : email primaire).

    Returns:
        Tuple (token_clair, error).
    """
    from models_session import EmailVerificationToken

    if not user:
        return None, "Utilisateur introuvable."

    target_email = email or user.primary_email
    if not target_email:
        return None, "Aucun email à vérifier."

    try:
        # Invalide les anciens tokens pour cet email
        db.session.query(EmailVerificationToken).filter(
            EmailVerificationToken.user_id == user.id,
            EmailVerificationToken.email == target_email,
            EmailVerificationToken.used.is_(False),
        ).update({"used": True, "used_at": utcnow()}, synchronize_session=False)

        # Génère un nouveau token
        token_clear = generate_email_verification_token()
        token_hash_value = hash_token(token_clear)

        # Durée : 24h
        ttl = 24 * 3600
        from flask import current_app
        if current_app:
            ttl = current_app.config.get("EMAIL_VERIFY_TTL", ttl)

        verification = EmailVerificationToken(
            token_hash=token_hash_value,
            user_id=user.id,
            email=target_email,
            expires_at=now_plus_seconds(ttl),
        )

        db.session.add(verification)
        db.session.commit()

        logger.info(f"Token vérification email créé : user_id={user.id}")

        _audit(
            AuditEvent.EMAIL_VERIFICATION_SENT,
            user_id=user.id,
            success=True,
            email=target_email,
        )

        return token_clear, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur create_email_verification_token : {e}")
        return None, ErrorMessages.INTERNAL_ERROR


def verify_user_email(
    user: "User", token_clear: str
) -> Tuple[bool, Optional[str]]:
    """
    Vérifie l'email d'un utilisateur à partir d'un token.

    Args:
        user: L'utilisateur.
        token_clear: Token en clair reçu par email.

    Returns:
        Tuple (success, error).
    """
    from models_session import EmailVerificationToken
    from models_core import UserEmail

    if not user or not token_clear:
        return False, ErrorMessages.INVALID_TOKEN

    token_hash_value = hash_token(token_clear)

    # Recherche le token
    verification = (
        db.session.query(EmailVerificationToken)
        .filter(
            EmailVerificationToken.token_hash == token_hash_value,
            EmailVerificationToken.user_id == user.id,
        )
        .first()
    )

    if not verification:
        return False, ErrorMessages.INVALID_TOKEN

    if not verification.is_valid():
        return False, ErrorMessages.TOKEN_EXPIRED

    try:
        # Marque le token comme utilisé
        verification.use()

        # Marque l'email comme vérifié dans UserEmail
        user_email = (
            db.session.query(UserEmail)
            .filter(
                UserEmail.user_id == user.id,
                UserEmail.email_lower == verification.email.lower(),
            )
            .first()
        )
        if user_email:
            user_email.mark_verified()

        # Si c'est l'email primaire, met à jour le User
        if verification.email.lower() == user.primary_email_lower:
            user.mark_email_verified()

        user.updated_at = utcnow()
        db.session.commit()

        logger.info(f"Email vérifié : user_id={user.id}")

        _audit(
            AuditEvent.EMAIL_VERIFIED,
            user_id=user.id,
            success=True,
            email=verification.email,
        )

        return True, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur verify_user_email : {e}")
        return False, ErrorMessages.INTERNAL_ERROR


# =============================================================================
# 5. RESET MOT DE PASSE
# =============================================================================

def create_password_reset_token(
    user: "User", ip_address: str = None
) -> Tuple[Optional[str], Optional[str]]:
    """
    Crée un token de reset password et le persiste.

    ⚠️ Le token EN CLAIR est retourné UNE SEULE FOIS.

    Args:
        user: L'utilisateur.
        ip_address: IP de la demande (traçabilité).

    Returns:
        Tuple (token_clair, error).
    """
    from models_session import PasswordResetToken

    if not user:
        return None, "Utilisateur introuvable."

    try:
        # Invalide les anciens tokens de reset pour ce user
        db.session.query(PasswordResetToken).filter(
            PasswordResetToken.user_id == user.id,
            PasswordResetToken.used.is_(False),
        ).update({"used": True, "used_at": utcnow()}, synchronize_session=False)

        # Génère un nouveau token
        token_clear = generate_password_reset_token()
        token_hash_value = hash_token(token_clear)

        # Durée : 1h
        ttl = 3600
        from flask import current_app
        if current_app:
            ttl = current_app.config.get("PASSWORD_RESET_TTL", ttl)

        reset_token = PasswordResetToken(
            token_hash=token_hash_value,
            user_id=user.id,
            expires_at=now_plus_seconds(ttl),
            ip_address=ip_address,
        )

        db.session.add(reset_token)
        db.session.commit()

        logger.info(f"Token reset password créé : user_id={user.id}")

        _audit(
            AuditEvent.PASSWORD_RESET_REQUESTED,
            user_id=user.id,
            success=True,
            ip_address=ip_address,
        )

        return token_clear, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur create_password_reset_token : {e}")
        return None, ErrorMessages.INTERNAL_ERROR


def reset_password_with_token(
    token_clear: str, new_password: str
) -> Tuple[Optional["User"], Optional[str]]:
    """
    Réinitialise le mot de passe via un token.

    ⚠️ Révoque TOUTES les sessions et TOUS les tokens OAuth du user
    (par sécurité).

    Args:
        token_clear: Token en clair reçu par email.
        new_password: Nouveau mot de passe.

    Returns:
        Tuple (user, error).
    """
    from models_session import PasswordResetToken

    if not token_clear:
        return None, ErrorMessages.INVALID_TOKEN

    # Valide le nouveau mot de passe AVANT de chercher le token
    is_valid, errors = validate_password_strength(new_password)
    if not is_valid:
        return None, errors[0] if errors else ErrorMessages.WEAK_PASSWORD

    token_hash_value = hash_token(token_clear)

    # Recherche le token
    reset_token = (
        db.session.query(PasswordResetToken)
        .filter(PasswordResetToken.token_hash == token_hash_value)
        .first()
    )

    if not reset_token:
        return None, ErrorMessages.INVALID_TOKEN

    if not reset_token.is_valid():
        return None, ErrorMessages.TOKEN_EXPIRED

    try:
        user = find_user_by_id(reset_token.user_id)
        if not user:
            return None, "Utilisateur introuvable."

        # Marque le token comme utilisé
        reset_token.use()

        # Met à jour le mot de passe
        user.set_password(new_password)
        user.updated_at = utcnow()

        # Déverrouille le compte
        user.unlock_account()

        db.session.commit()

        # Révoque TOUTES les sessions et tokens OAuth
        _revoke_all_user_tokens(user.id)

        logger.info(f"Mot de passe réinitialisé : user_id={user.id}")

        _audit(
            AuditEvent.PASSWORD_RESET_COMPLETED,
            user_id=user.id,
            success=True,
        )

        return user, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur reset_password_with_token : {e}")
        return None, ErrorMessages.INTERNAL_ERROR


def _revoke_all_user_tokens(user_id: int) -> None:
    """
    Révoque TOUTES les sessions + tokens OAuth d'un user.

    Appelé après un reset password.

    Args:
        user_id: ID du user.
    """
    from models_session import Session
    from models_oauth import OAuthToken

    try:
        now = utcnow()

        # Révoque les sessions
        db.session.query(Session).filter(
            Session.user_id == user_id,
            Session.revoked.is_(False),
        ).update(
            {"revoked": True, "revoked_at": now},
            synchronize_session=False,
        )

        # Révoque les tokens OAuth
        db.session.query(OAuthToken).filter(
            OAuthToken.user_id == user_id,
            OAuthToken.revoked.is_(False),
        ).update(
            {"revoked": True, "revoked_at": now},
            synchronize_session=False,
        )

        db.session.commit()
        logger.info(f"Tous les tokens révoqués pour user_id={user_id}")

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur _revoke_all_user_tokens : {e}")


# =============================================================================
# 6. OAUTH — CRÉATION / LIAISON
# =============================================================================

def create_user_from_oauth(
    provider: str,
    provider_data: dict,
    email: str,
    name: str = None,
) -> Tuple[Optional["User"], Optional[str]]:
    """
    Crée un utilisateur à partir d'une authentification OAuth externe.

    L'email est considéré comme VÉRIFIÉ si le provider le confirme.

    Args:
        provider: "github", "google", "gitlab", "bitbucket".
        provider_data: Données brutes du provider (user info).
        email: Email fourni par le provider.
        name: Nom fourni par le provider.

    Returns:
        Tuple (user, error).
    """
    if not provider or not email:
        return None, "Données OAuth incomplètes."

    # Crée le user (email auto-vérifié car fourni par OAuth)
    user, error = create_user(
        email=email,
        password=None,  # Pas de mot de passe pour OAuth
        name=name,
        email_verified=True,  # Le provider confirme l'email
    )

    if error:
        return None, error

    # Lie l'identité OAuth
    success, link_error = link_identity_to_user(
        user=user,
        provider=provider,
        provider_data=provider_data,
    )

    if not success:
        # Rollback la création du user
        db.session.delete(user)
        db.session.commit()
        return None, link_error or ErrorMessages.INTERNAL_ERROR

    _audit(
        AuditEvent.SIGNUP,
        user_id=user.id,
        success=True,
        provider=provider,
    )

    return user, None


def link_identity_to_user(
    user: "User",
    provider: str,
    provider_data: dict,
) -> Tuple[bool, Optional[str]]:
    """
    Lie une identité OAuth externe à un utilisateur Indpns.

    Args:
        user: L'utilisateur.
        provider: "github", "google", "gitlab", "bitbucket".
        provider_data: Données brutes du provider.

    Returns:
        Tuple (success, error).
    """
    from models_core import UserIdentity

    if not user or not provider or not provider_data:
        return False, "Données de liaison incomplètes."

    provider_user_id = str(
        provider_data.get("id") or provider_data.get("sub") or ""
    )
    if not provider_user_id:
        return False, "provider_user_id manquant."

    # Vérifie si l'identité existe déjà pour un AUTRE user
    existing = find_user_by_provider(provider, provider_user_id)
    if existing and existing.id != user.id:
        return False, "Cette identité est déjà liée à un autre compte."

    # Vérifie si l'user a déjà une identité pour ce provider
    current = find_identity(user.id, provider)
    if current:
        # Met à jour les données
        current.provider_data = provider_data
        current.updated_at = utcnow()
        db.session.commit()
        return True, None

    # Crée l'identité
    try:
        identity = UserIdentity(
            user_id=user.id,
            provider=provider,
            provider_user_id=provider_user_id,
            provider_data=provider_data,
        )
        db.session.add(identity)
        db.session.commit()

        logger.info(
            f"Identité {provider} liée : user_id={user.id} "
            f"provider_user_id={provider_user_id}"
        )

        _audit(
            AuditEvent.PROVIDER_LINKED,
            user_id=user.id,
            success=True,
            provider=provider,
        )

        return True, None

    except IntegrityError:
        db.session.rollback()
        return False, "Cette identité est déjà liée à un autre compte."

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur link_identity_to_user : {e}")
        return False, ErrorMessages.INTERNAL_ERROR


def upsert_user_from_identity(
    provider: str,
    provider_data: dict,
) -> Tuple[Optional["User"], Optional[str], bool]:
    """
    Crée ou récupère un user à partir d'une identité OAuth.

    Logique :
      1. Cherche un user par (provider, provider_user_id)
      2. Si trouvé → retourne (user, None, is_new=False)
      3. Sinon, cherche un user par email
      4. Si trouvé ET email vérifié → lie l'identité → (user, None, False)
      5. Sinon → crée un nouveau user → (user, None, True)

    Args:
        provider: Nom du provider.
        provider_data: Données brutes du provider.

    Returns:
        Tuple (user, error, is_new).
    """
    if not provider or not provider_data:
        return None, "Données OAuth incomplètes.", False

    # --- Étape 1 : cherche par (provider, provider_user_id) ---
    provider_user_id = str(
        provider_data.get("id") or provider_data.get("sub") or ""
    )
    if not provider_user_id:
        return None, "provider_user_id manquant.", False

    existing_user = find_user_by_provider(provider, provider_user_id)
    if existing_user:
        logger.info(
            f"User existant trouvé via {provider} : user_id={existing_user.id}"
        )
        _audit(
            AuditEvent.PROVIDER_LOGIN,
            user_id=existing_user.id,
            success=True,
            provider=provider,
        )
        return existing_user, None, False

    # --- Étape 2 : cherche par email ---
    email = (
        provider_data.get("email")
        or provider_data.get("mail")
        or ""
    ).strip().lower()

    if not email or not is_valid_email(email):
        return None, "Email invalide fourni par le provider.", False

    existing_by_email = find_user_by_email(email)

    # --- Étape 3 : lie l'identité au user existant ---
    if existing_by_email:
        # Vérifie que l'email est vérifié avant liaison automatique
        if existing_by_email.email_verified:
            success, error = link_identity_to_user(
                user=existing_by_email,
                provider=provider,
                provider_data=provider_data,
            )
            if not success:
                return None, error, False

            _audit(
                AuditEvent.PROVIDER_LOGIN,
                user_id=existing_by_email.id,
                success=True,
                provider=provider,
            )
            return existing_by_email, None, False
        else:
            return (
                None,
                "Un compte existe déjà avec cet email mais n'est pas vérifié.",
                False,
            )

    # --- Étape 4 : crée un nouveau user ---
    name = (
        provider_data.get("name")
        or provider_data.get("display_name")
        or provider_data.get("login")
        or provider_data.get("username")
        or email.split("@")[0]
    )

    user, error = create_user_from_oauth(
        provider=provider,
        provider_data=provider_data,
        email=email,
        name=name,
    )

    if error:
        return None, error, False

    return user, None, True


# =============================================================================
# 7. DIVERS
# =============================================================================

def update_user_profile(
    user: "User",
    display_name: str = None,
    locale: str = None,
    timezone: str = None,
    avatar_url: str = None,
) -> Tuple[bool, Optional[str]]:
    """
    Met à jour le profil d'un utilisateur.

    Args:
        user: L'utilisateur.
        display_name: Nouveau nom affiché (optionnel).
        locale: Nouvelle langue (optionnel).
        timezone: Nouvelle timezone (optionnel).
        avatar_url: Nouvel avatar (optionnel).

    Returns:
        Tuple (success, error).
    """
    if not user:
        return False, "Utilisateur introuvable."

    try:
        if display_name is not None:
            user.display_name = display_name.strip()[:255] or user.display_name

        if locale is not None and locale:
            user.locale = locale[:10]

        if timezone is not None and timezone:
            user.timezone = timezone[:50]

        if avatar_url is not None:
            user.avatar_url = avatar_url

        user.updated_at = utcnow()
        db.session.commit()

        logger.info(f"Profil mis à jour : user_id={user.id}")

        _audit(
            AuditEvent.PROFILE_UPDATED,
            user_id=user.id,
            success=True,
        )

        return True, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur update_user_profile : {e}")
        return False, ErrorMessages.INTERNAL_ERROR


def delete_user(user: "User") -> Tuple[bool, Optional[str]]:
    """
    Supprime un utilisateur et TOUTES ses données associées.

    ⚠️ CASCADE : sessions, tokens, identités, emails, consentements.

    Args:
        user: L'utilisateur à supprimer.

    Returns:
        Tuple (success, error).
    """
    if not user:
        return False, "Utilisateur introuvable."

    try:
        user_id = user.id
        email = user.primary_email

        db.session.delete(user)
        db.session.commit()

        logger.warning(f"User supprimé : user_id={user_id} ({email})")

        # Le user_id devient NULL dans les logs (SET NULL), donc on ne peut
        # pas logger avec user_id après suppression
        _audit(
            AuditEvent.ACCOUNT_DELETED,
            user_id=None,  # Le user n'existe plus
            success=True,
            deleted_email=email,
        )

        return True, None

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur delete_user : {e}")
        return False, ErrorMessages.INTERNAL_ERROR


# =============================================================================
# 8. AUDIT (helper interne)
# =============================================================================

def _audit(event_type: str, user_id: int = None, **kwargs) -> None:
    """
    Helper interne pour créer un log d'audit.

    Ne commit PAS (le commit est fait par la fonction appelante).
    Attrape toutes les exceptions pour ne jamais casser la logique métier.

    Args:
        event_type: Type d'événement.
        user_id: ID du user (optionnel).
        **kwargs: Données additionnelles.
    """
    try:
        from models_audit import AuditLog

        # Extrait les kwargs spéciaux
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
    # Recherche
    "find_user_by_id",
    "find_user_by_email",
    "find_user_by_username",
    "find_user_by_provider",
    "find_identity",
    # Création
    "create_user",
    "create_user_from_oauth",
    # Mot de passe
    "update_password",
    "change_user_password",
    "reset_password_with_token",
    # Vérification email
    "create_email_verification_token",
    "verify_user_email",
    # Reset password
    "create_password_reset_token",
    # OAuth
    "link_identity_to_user",
    "upsert_user_from_identity",
    # Divers
    "update_user_profile",
    "delete_user",
]
