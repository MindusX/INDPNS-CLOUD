# =============================================================================
# INDPNS AUTH — HANDLERS AUTHENTIFICATION (MÉTHODE MINDUS FORGE)
# =============================================================================
# Fichier : handlers_auth.py
# Rôle    : Décorateur login_required simple (session Flask natif)
# Version : 2.2.0 (SANS ?next= — MÉTHODE MINDUS FORGE)
# Auteur  : MindusX / Indpns
# =============================================================================
#
# MÉTHODE MINDUS FORGE :
#   - Utilise UNIQUEMENT session.get('user_id')
#   - PAS de JWT
#   - PAS de token dans header
#   - PAS de cookie custom
#   - ⭐ PAS de `?next=` dans l'URL (Méthode Mindus Forge)
#
# =============================================================================

import logging
from functools import wraps

from flask import session, redirect, url_for, request, jsonify

logger = logging.getLogger(__name__)


# =============================================================================
# DÉCORATEUR PRINCIPAL — login_required
# =============================================================================

def login_required(f):
    """
    Décorateur : exige une session utilisateur valide.
    
    MÉTHODE MINDUS FORGE :
        - Vérifie session.get('user_id')
        - Si absent : redirige vers /signin (SANS ?next=)
        - ⭐ PAS de session['next_url'] (cause de boucle)
        - ⭐ PAS de ?next= dans l'URL
    
    Utilisation :
        @app.route('/profile')
        @login_required
        def profile():
            user_id = session.get('user_id')
            ...
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('user_id'):
            logger.info(
                f"🔒 Accès refusé (non authentifié) : {request.method} {request.path}"
            )

            # Si requête AJAX/JSON → 401 JSON
            if _wants_json():
                return jsonify({
                    "error": "unauthorized",
                    "error_description": "Authentification requise.",
                    "status": 401,
                }), 401

            # ⭐ SIMPLE REDIRECT vers /signin (SANS ?next=)
            # ⚠️ PAS de session['next_url'] = request.url
            # ⚠️ PAS de redirect(f"/signin?next={request.path}")
            return redirect('/signin')

        return f(*args, **kwargs)

    return decorated_function


# =============================================================================
# HELPERS
# =============================================================================

def _wants_json() -> bool:
    """Vérifie si le client attend du JSON."""
    if request.is_json:
        return True
    if request.path.startswith(("/api/", "/oauth/", "/internal/")):
        return True
    accept = request.headers.get("Accept", "")
    if "application/json" in accept and "text/html" not in accept:
        return True
    if request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return True
    return False


def get_current_user_id():
    """Retourne l'ID du user connecté (ou None)."""
    return session.get('user_id')


def get_current_user_from_session():
    """
    Retourne l'objet User connecté (ou None).
    
    MÉTHODE MINDUS FORGE :
        Utilise session['user_id'] pour récupérer le User depuis la DB.
    """
    user_id = session.get('user_id')
    if not user_id:
        return None

    try:
        from models_core import User
        return User.query.get(user_id)
    except Exception as e:
        logger.error(f"Erreur récupération user: {e}")
        return None


def is_authenticated() -> bool:
    """Vérifie si l'utilisateur est authentifié."""
    return bool(session.get('user_id'))


# =============================================================================
# HELPERS DE SESSION (MÉTHODE MINDUS FORGE)
# =============================================================================

def login_user(user):
    """
    Connecte un utilisateur (remplit la session).
    
    MÉTHODE MINDUS FORGE :
        - Utilise directement session['user_id']
        - Pas de cookie custom
        - Pas de token
    """
    session['user_id'] = user.id
    session['user_email'] = user.primary_email
    session['user_name'] = user.display_name
    session['user_platform'] = 'email'
    session['user_avatar'] = user.avatar_url
    session['logged_in'] = True
    session.permanent = True

    logger.info(f"✅ Session créée pour user {user.id} ({user.primary_email})")


def logout_user():
    """Déconnecte l'utilisateur (vide la session)."""
    user_id = session.get('user_id')
    session.clear()
    logger.info(f"👋 Session supprimée pour user {user_id}")


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    "login_required",
    "get_current_user_id",
    "get_current_user_from_session",
    "is_authenticated",
    "login_user",
    "logout_user",
]
