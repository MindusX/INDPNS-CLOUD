# =============================================================================
# INDPNS AUTH — POINT D'ENTRÉE DES MODÈLES
# =============================================================================
# Fichier : models.py
# Rôle    : Point d'entrée unique qui importe TOUS les modèles SQLAlchemy
# Version : 1.0.1 (PRODUCTION — CORRIGÉ)
# Auteur  : MindusX / Indpns
# =============================================================================
#
# CORRECTION v1.0.1 :
#   - Ordre d'import corrigé : `models_oauth` et `models_session` importés
#     AVANT `models_core`, pour que SQLAlchemy puisse résoudre les relations
#     cross-modules (User → OAuthToken, User → Session, etc.)
#
# POURQUOI CET ORDRE EST CRITIQUE :
#
#   SQLAlchemy résout les relations (`relationship("OAuthToken")`) en
#   cherchant la classe dans son registre. Si la classe n'est pas encore
#   importée au moment où le mapper est initialisé, on obtient :
#
#     InvalidRequestError: expression 'OAuthToken' failed to locate a name
#
#   En important d'abord les modèles "feuilles" (OAuth, Session) puis
#   les modèles "racines" (Core, Admin), on garantit que toutes les
#   classes sont connues avant leur utilisation.
#
# =============================================================================


# =============================================================================
# 1. MODÈLES OAUTH (définis en premier car référencés par User)
# =============================================================================
# Doit être importé AVANT models_core car User a des relations vers
# OAuthToken, OAuthAuthorization, etc.
# =============================================================================

from models_oauth import (
    OAuthClient,
    OAuthAuthorization,
    OAuthAuthorizationCode,
    OAuthToken,
)


# =============================================================================
# 2. MODÈLES SESSION (définis en premier car référencés par User)
# =============================================================================
# Doit être importé AVANT models_core car User a des relations vers Session.
# =============================================================================

from models_session import (
    Session,
    EmailVerificationToken,
    PasswordResetToken,
)


# =============================================================================
# 3. MODÈLES ADMIN (SigningKey, AdminUser)
# =============================================================================
# Doit être importé AVANT models_core car User a une méthode qui référence
# AdminUser (via `is_admin()`).
# =============================================================================

from models_admin import (
    AdminUser,
    SigningKey,
)


# =============================================================================
# 4. MODÈLES AUDIT (AuditLog, RateLimitBucket)
# =============================================================================
# Peut être importé à tout moment (pas de relation entrante).
# =============================================================================

from models_audit import (
    AuditLog,
    RateLimitBucket,
)


# =============================================================================
# 5. MODÈLES CORE (User, UserEmail, UserIdentity)
# =============================================================================
# Importé en DERNIER car il référence toutes les autres classes via
# ses relations (`relationship("OAuthToken")`, `relationship("Session")`, etc.).
# =============================================================================

from models_core import (
    User,
    UserEmail,
    UserIdentity,
)


# =============================================================================
# 6. MODÈLES 2FA (UserTotp)
# =============================================================================
# Table `user_totp` : secret TOTP chiffré + codes de secours hachés.
# Importé APRÈS models_core (clé étrangère vers `users`).
# =============================================================================

from models_2fa import UserTotp


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================
# Liste EXHAUSTIVE de tous les modèles.
# Permet `from models import *` de manière contrôlée.
# =============================================================================

__all__ = [
    # --- OAuth (4) ---
    "OAuthClient",
    "OAuthAuthorization",
    "OAuthAuthorizationCode",
    "OAuthToken",

    # --- Session (3) ---
    "Session",
    "EmailVerificationToken",
    "PasswordResetToken",

    # --- Admin (2) ---
    "AdminUser",
    "SigningKey",

    # --- Audit (2) ---
    "AuditLog",
    "RateLimitBucket",

    # --- Core (3) ---
    "User",
    "UserEmail",
    "UserIdentity",

    # --- 2FA (1) ---
    "UserTotp",
    "CloudProject",
    "CloudResource",
]


# =============================================================================
# MÉTADONNÉES DU MODULE
# =============================================================================

# Nombre total de modèles
MODELS_COUNT = len(__all__)

# Catégories
MODELS_BY_CATEGORY = {
    "oauth": [
        "OAuthClient",
        "OAuthAuthorization",
        "OAuthAuthorizationCode",
        "OAuthToken",
    ],
    "session": ["Session", "EmailVerificationToken", "PasswordResetToken"],
    "admin": ["AdminUser", "SigningKey"],
    "audit": ["AuditLog", "RateLimitBucket"],
    "core": ["User", "UserEmail", "UserIdentity"],
    "two_factor": ["UserTotp"],
}


# INDPNS Cloud control-plane models
from models_cloud import CloudProject, CloudResource
from models_media import UserMedia

# INDPNS AI Center (passerelle IA centralisée)
from models_ai import (
    AIProvider, AICredential, AIModel, AIPlatform,
    AIRequestLog, AIAdminLog, AISetting,
)
