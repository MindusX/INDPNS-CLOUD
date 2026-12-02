# =============================================================================
# INDPNS AUTH — ROUTES UI (MÉTHODE MINDUS FORGE)
# =============================================================================
# Fichier : routes_ui.py
# Rôle    : Pages HTML publiques + espace dev + OAuth clients
# Version : 2.6.0 (2FA TOTP + gestion ?next= via session pour OAuth Indpns)
# Auteur  : MindusX / Indpns
# =============================================================================
#
# CORRECTIONS v2.6.0 :
#   - ⭐ 2FA (TOTP) : dans `signin()`, après vérification du mot de passe, si le
#     compte a le 2FA actif on NE connecte PAS : on mémorise l'étape en session
#     et on redirige vers /signin/2fa (voir routes_2fa.py / handlers_2fa.py).
#
# MÉTHODE MINDUS FORGE :
#   - Session Flask NATIF (pas de JWT)
#   - Pas de CSRF (désactivé dans extensions.py)
#   - Pas de Talisman (désactivé dans extensions.py)
#   - login_user() remplit la session
#   - redirect() crée le cookie automatiquement
#
# CORRECTIONS v2.5.0 :
#   - ⭐ FIX CRITIQUE : dans `signin()`, après connexion réussie, on vérifie
#     s'il y a une URL OAuth en attente dans `session['oauth_next_url']`
#     (défini par `routes_oauth.py` → `authorize()` quand l'user n'est pas connecté).
#   - ⭐ Cela permet au flow OAuth de reprendre CORRECTEMENT après login,
#     SANS double encodage de `?next=` (qui causait la redirection vers /profile).
#
# CORRECTIONS v2.3.0 :
#   - ⭐ `is_admin` est maintenant TOUJOURS passé aux templates
#     qui en ont besoin (developer.html, oauth_clients.html, etc.)
#   - ⭐ Ajout de `_compute_is_admin(user)` : helper UNIQUE pour calculer
#     is_admin de manière fiable (avec try/except + logs)
#
# =============================================================================

import logging
from datetime import datetime
from urllib.parse import urlencode, urlparse

from flask import (
    Blueprint,
    current_app,
    flash,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

# Import des handlers
from handlers_user import (
    find_user_by_email,
    create_user,
    create_email_verification_token,
    verify_user_email,
    create_password_reset_token,
    reset_password_with_token,
)
from handlers_session import (
    create_session,
    get_user_sessions,
    revoke_all_sessions,
    count_active_sessions,
)
from handlers_oauth import (
    validate_authorize_request,
    create_authorization_code,
)
from handlers_consent import (
    record_consent,
    get_client_scopes_for_consent,
    has_consented,
)
from handlers_email import (
    send_verification_email,
    send_welcome_email,
    send_password_reset_email,
)
from handlers_provider import get_configured_providers
from handlers_2fa import (
    begin_two_factor_challenge,
    user_requires_two_factor,
)
from handlers_audit import (
    log_signin,
    log_signup,
    log_signout,
    log_password_reset_requested,
    log_password_reset_completed,
)
from handlers_rate_limit import (
    check_signin_rate_limit,
    check_signup_rate_limit,
    record_signup_success,
    check_forgot_password_rate_limit,
    check_reset_password_rate_limit,
)
from handlers_security import (
    get_client_ip,
    get_user_agent,
    is_safe_redirect_url,
)

# ⭐ MÉTHODE MINDUS FORGE : import depuis handlers_auth
from handlers_auth import (
    login_required,
    login_user,
    logout_user,
    get_current_user_from_session,
    is_authenticated,
)

# Constantes
from utils_constants import (
    AuditEvent,
    ErrorMessages,
    OAuthProvider,
    REQUIRED_SCOPE,
    SUPPORTED_SCOPES,
)

# Utils
from utils_time import utcnow


from extensions import limiter

logger = logging.getLogger(__name__)


# =============================================================================
# BLUEPRINT
# =============================================================================

ui_bp = Blueprint(
    "ui",
    __name__,
    url_prefix="",
)


# =============================================================================
# ⭐ CONSTANTES DE SESSION
# =============================================================================
# Clé de session partagée avec `routes_oauth.py` (Indpns) pour stocker
# l'URL OAuth en attente de connexion.
# =============================================================================

SESSION_KEY_OAUTH_NEXT = "oauth_next_url"


def _normalize_resume_url(url):
    """
    Normalise l'URL de reprise OAuth stockée en session.

    - Chemin relatif ("/oauth/authorize?...")  → accepté tel quel.
    - URL absolue pointant vers CET hôte (ancien format http://host/...)
      → convertie en chemin relatif (évite http vs https et whitelist).
    - Tout le reste → None (anti open-redirect).
    """
    from urllib.parse import urlparse

    if not url or not isinstance(url, str):
        return None

    if url.startswith("/") and not url.startswith("//") and "\\" not in url:
        return url

    try:
        parsed = urlparse(url)
        if parsed.hostname and parsed.hostname == (request.host or "").split(":")[0]:
            path = parsed.path or "/"
            if parsed.query:
                path = f"{path}?{parsed.query}"
            return path
    except Exception:
        pass

    return None


def _pop_oauth_next():
    """Retire et retourne l'URL OAuth en attente (ou None si absente/invalide)."""
    return _normalize_resume_url(session.pop(SESSION_KEY_OAUTH_NEXT, None))


# =============================================================================
# ⭐ HELPER CENTRAL : Calcul de is_admin (v2.3.0)
# =============================================================================

def _compute_is_admin(user) -> bool:
    """
    Calcule de manière FIABLE si un user est admin.

    ⭐ v2.3.0 : helper unique pour éviter la duplication.

    Args:
        user: Instance User (peut être None).

    Returns:
        True si admin, False sinon (jamais d'exception).
    """
    if not user:
        return False

    try:
        result = bool(user.is_admin())
        logger.debug(
            f"🔍 _compute_is_admin : user_id={getattr(user, 'id', '?')} "
            f"email={getattr(user, 'primary_email', '?')!r} "
            f"→ is_admin={result}"
        )
        return result
    except Exception as e:
        logger.exception(f"❌ Erreur _compute_is_admin : {e}")
        return False


# =============================================================================
# HELPERS GÉNÉRIQUES
# =============================================================================

def _get_next_url(default: str = "/cloud/") -> str:
    """
    Récupère l'URL de redirection après action (?next=...).

    ⭐ v2.5.0 :
        - Vérifie d'abord `session['oauth_next_url']` (flow OAuth en cours)
        - Sinon, lit `?next=` dans les query params (flow classique)
        - Validation anti-open-redirect
    """
    # ⭐ Priorité 1 : URL OAuth en attente (stockée par routes_oauth.py)
    oauth_next = _normalize_resume_url(session.get(SESSION_KEY_OAUTH_NEXT))
    if oauth_next:
        logger.info(f"🔗 URL OAuth en attente trouvée : {oauth_next[:100]}...")
        return oauth_next

    # Priorité 2 : ?next= dans les query params ou le formulaire
    next_url = request.args.get("next") or request.form.get("next")

    if next_url and is_safe_redirect_url(next_url):
        return next_url

    return default


def _get_providers_for_template() -> list:
    """Récupère la liste des providers configurés."""
    try:
        configured = get_configured_providers()
        return [
            {
                "id": p,
                "name": OAuthProvider.DISPLAY_NAMES.get(p, p),
                "configured": p in configured,
            }
            for p in OAuthProvider.ALL
        ]
    except Exception as e:
        logger.warning(f"Erreur get_configured_providers : {e}")
        return []


def _render_error(code: int, message: str, description: str = ""):
    """Rend une page d'erreur."""
    return render_template(
        "error.html",
        error_code=code,
        error_message=message,
        error_description=description,
    ), code


# =============================================================================
# HELPER : Récupérer les tokens API d'un utilisateur
# =============================================================================

def _get_user_api_keys(user_id):
    """
    Récupère la liste des tokens API d'un utilisateur.

    Returns:
        Liste de dicts avec les infos du token (sans le hash).
    """
    try:
        from models_core import ApiKey

        tokens = (
            ApiKey.query
            .filter_by(user_id=user_id)
            .order_by(ApiKey.created_at.desc())
            .all()
        )

        result = []
        for token in tokens:
            preview = "indpns_" + "•" * 32

            result.append({
                "id": token.id,
                "name": token.name,
                "token_preview": preview,
                "scopes": (
                    token.get_scopes()
                    if hasattr(token, "get_scopes")
                    else (token.scopes or "").split(",")
                ),
                "revoked": token.status == "revoked",
                "created_at": token.created_at,
                "last_used_at": getattr(token, "last_used", None),
                "expires_at": getattr(token, "expires_at", None),
            })

        return result

    except Exception as e:
        logger.exception(f"Erreur _get_user_api_keys : {e}")
        return []


# =============================================================================
# ROUTE 1 : GET /
# =============================================================================

@ui_bp.route("/", methods=["GET"])
@ui_bp.route("/home", methods=["GET"])
@ui_bp.route("/index", methods=["GET"])
@ui_bp.route("/index.html", methods=["GET"])
def index():
    """Landing publique INDPNS Cloud (ne renvoie JAMAIS 404, même si la DB est HS)."""
    try:
        user = get_current_user_from_session()
    except Exception as e:
        logger.warning(f"Accueil : session/DB indisponible ({e})")
        user = None

    return render_template(
        "index.html",
        user=user,
        providers=_get_providers_for_template(),
        is_admin=_compute_is_admin(user),
    )


@ui_bp.route("/healthz", methods=["GET"])
def healthz():
    """Sonde de santé publique (Render / uptime)."""
    return {"status": "ok", "service": "indpns-cloud"}, 200


# =============================================================================
# ROUTE 2 : GET/POST /signin
# =============================================================================

@ui_bp.route("/signin", methods=["GET", "POST"])
def signin():
    """
    Page de connexion email/password.

    ⭐ v2.5.0 : FIX CRITIQUE
    
    À la fin du login réussi :
      1. Vérifie `session['oauth_next_url']` (défini par routes_oauth.py)
      2. Si présent → redirige vers l'URL OAuth complète
      3. Sinon → redirection normale vers /profile
    
    Cela permet au flow OAuth de REPRENDRE correctement après login,
    SANS double encodage (cause du bug de redirection vers /profile).
    """
    # =========================================================================
    # Si déjà connecté → vérifier s'il y a une URL OAuth en attente
    # =========================================================================
    current_user = get_current_user_from_session()
    if current_user and request.method == "GET":
        # ⭐ Vérifie d'abord s'il y a une URL OAuth en attente
        oauth_next = _pop_oauth_next()
        
        if oauth_next:
            logger.info(f"✅ User déjà connecté → reprise OAuth vers {oauth_next[:100]}...")
            return redirect(oauth_next, code=302)
        
        logger.info(f"✅ User déjà connecté → redirect /profile")
        return redirect("/cloud/", code=302)

    # --- Récupération du contexte ---
    next_url = _get_next_url(default="/cloud/")

    # Récupère le nom du client OAuth si `client_id` dans ?next=
    client_name = None
    if "client_id=" in next_url:
        try:
            from urllib.parse import parse_qs, urlparse
            query = urlparse(next_url).query
            params = parse_qs(query)
            client_id = params.get("client_id", [None])[0]
            if client_id:
                from models_oauth import OAuthClient
                client = OAuthClient.query.filter_by(client_id=client_id).first()
                if client:
                    client_name = client.name
        except Exception as e:
            logger.warning(f"Erreur récupération client_name : {e}")

    # --- GET : affiche le formulaire ---
    if request.method == "GET":
        error = request.args.get("error")
        error_description = request.args.get("error_description")

        return render_template(
            "signin.html",
            next_url=next_url,
            client_name=client_name,
            providers=_get_providers_for_template(),
            error=error,
            error_description=error_description,
        )

    # --- POST : traite la connexion ---
    ip_address = get_client_ip()
    user_agent = get_user_agent()

    email = (request.form.get("email") or "").strip().lower()
    password = request.form.get("password") or ""

    # --- Validation basique ---
    if not email or not password:
        flash(ErrorMessages.INVALID_CREDENTIALS, "error")
        log_signin(
            user_id=None,
            success=False,
            email=email,
            provider="email",
            error_message="Champs manquants",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        return render_template(
            "signin.html",
            next_url=next_url,
            client_name=client_name,
            providers=_get_providers_for_template(),
            error="missing_fields",
        ), 400

    # --- Rate limiting ---
    allowed, retry_after = check_signin_rate_limit(ip_address, email)
    if not allowed:
        logger.warning(f"Rate limit signin : ip={ip_address} email={email}")
        log_signin(
            user_id=None,
            success=False,
            email=email,
            provider="email",
            error_message=f"Rate limit dépassé (retry_after={retry_after})",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        flash(
            f"Trop de tentatives. Réessayez dans {retry_after // 60} minute(s).",
            "error",
        )
        return render_template(
            "signin.html",
            next_url=next_url,
            client_name=client_name,
            providers=_get_providers_for_template(),
            error="rate_limited",
            retry_after=retry_after,
        ), 429

    # --- Recherche du user ---
    user = find_user_by_email(email)

    if not user:
        log_signin(
            user_id=None,
            success=False,
            email=email,
            provider="email",
            error_message="Email inconnu",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        flash(ErrorMessages.INVALID_CREDENTIALS, "error")
        return render_template(
            "signin.html",
            next_url=next_url,
            client_name=client_name,
            providers=_get_providers_for_template(),
            error="invalid_credentials",
        ), 401

    # --- Compte verrouillé ? ---
    if user.is_account_locked():
        log_signin(
            user_id=user.id,
            success=False,
            email=email,
            provider="email",
            error_message="Compte verrouillé",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        flash(ErrorMessages.ACCOUNT_LOCKED, "error")
        return render_template(
            "signin.html",
            next_url=next_url,
            client_name=client_name,
            providers=_get_providers_for_template(),
            error="account_locked",
        ), 423

    # --- Compte inactif ? ---
    if not user.is_active:
        log_signin(
            user_id=user.id,
            success=False,
            email=email,
            provider="email",
            error_message="Compte désactivé",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        flash(ErrorMessages.ACCOUNT_DISABLED, "error")
        return render_template(
            "signin.html",
            next_url=next_url,
            client_name=client_name,
            providers=_get_providers_for_template(),
            error="account_disabled",
        ), 403

    # --- Vérification du mot de passe ---
    if not user.check_password(password):
        was_locked = user.record_failed_login(
            max_attempts=current_app.config.get("MAX_FAILED_LOGIN_ATTEMPTS", 5),
            lockout_seconds=current_app.config.get("ACCOUNT_LOCKOUT_DURATION", 900),
        )

        from extensions import db
        db.session.commit()

        log_signin(
            user_id=user.id,
            success=False,
            email=email,
            provider="email",
            error_message="Mot de passe incorrect",
            ip_address=ip_address,
            user_agent=user_agent,
        )

        if was_locked:
            flash(ErrorMessages.ACCOUNT_LOCKED, "error")
            return render_template(
                "signin.html",
                next_url=next_url,
                client_name=client_name,
                providers=_get_providers_for_template(),
                error="account_locked",
            ), 423

        flash(ErrorMessages.INVALID_CREDENTIALS, "error")
        return render_template(
            "signin.html",
            next_url=next_url,
            client_name=client_name,
            providers=_get_providers_for_template(),
            error="invalid_credentials",
        ), 401

    # --- Vérification email ---
    if current_app.config.get("REQUIRE_EMAIL_VERIFICATION", False) and not user.email_verified:
        log_signin(
            user_id=user.id,
            success=False,
            email=email,
            provider="email",
            error_message="Email non vérifié",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        flash(ErrorMessages.EMAIL_NOT_VERIFIED, "warning")
        return render_template(
            "signin.html",
            next_url=next_url,
            client_name=client_name,
            providers=_get_providers_for_template(),
            error="email_not_verified",
        ), 403

    # =========================================================================
    # 🔐 2FA (TOTP) : si activé, la connexion n'est PAS finalisée ici.
    # On mémorise l'étape en session puis on demande le code à 6 chiffres.
    # La suite (record_login, login_user, audit, redirection) est exécutée par
    # routes_2fa.py une fois le code validé.
    # =========================================================================

    if user_requires_two_factor(user):
        begin_two_factor_challenge(
            user,
            provider="email",
            next_url=request.form.get("next") or request.args.get("next"),
        )
        logger.info(f"🔐 2FA requis : user_id={user.id} → /signin/2fa")
        return redirect("/signin/2fa", code=302)

    # =========================================================================
    # CONNEXION RÉUSSIE (MÉTHODE MINDUS FORGE)
    # =========================================================================

    user.record_login(ip_address=ip_address)

    from extensions import db
    db.session.commit()

    login_user(user)

    log_signin(
        user_id=user.id,
        success=True,
        email=email,
        provider="email",
        ip_address=ip_address,
        user_agent=user_agent,
    )

    # =========================================================================
    # ⭐ FIX v2.5.0 : Redirection intelligente
    # =========================================================================
    # Priorité 1 : URL OAuth en attente (flow OAuth en cours)
    # Priorité 2 : ?next= (flow classique)
    # Priorité 3 : /profile (défaut)
    # =========================================================================

    oauth_next = _pop_oauth_next()

    if oauth_next:
        logger.info(
            f"✅ Connexion réussie : user_id={user.id} "
            f"→ reprise OAuth vers {oauth_next[:150]}..."
        )
        return redirect(oauth_next, code=302)

    # Vérifie aussi ?next= classique
    form_next = request.form.get("next") or request.args.get("next")
    if form_next and is_safe_redirect_url(form_next):
        logger.info(
            f"✅ Connexion réussie : user_id={user.id} "
            f"→ redirection vers ?next= {form_next[:150]}..."
        )
        return redirect(form_next, code=302)

    logger.info(f"✅ Connexion réussie : user_id={user.id} → /profile")

    return redirect("/cloud/", code=302)


# =============================================================================
# ROUTE 3 : GET/POST /signup
# =============================================================================

@ui_bp.route("/signup", methods=["GET", "POST"])
@limiter.exempt  # ⭐ v3.2.2 : pas de limite sur les inscriptions
def signup():
    """Page d'inscription."""
    if not current_app.config.get("SIGNUP_ENABLED", True):
        flash("Les inscriptions sont temporairement fermées.", "warning")
        return redirect("/signin", code=302)

    current_user = get_current_user_from_session()
    if current_user and request.method == "GET":
        # ⭐ Vérifie d'abord s'il y a une URL OAuth en attente
        oauth_next = _pop_oauth_next()
        
        if oauth_next:
            logger.info(f"✅ User déjà connecté → reprise OAuth vers {oauth_next[:100]}...")
            return redirect(oauth_next, code=302)
        
        logger.info(f"✅ User déjà connecté → redirect /profile")
        return redirect("/cloud/", code=302)

    if request.method == "GET":
        return render_template(
            "signup.html",
            providers=_get_providers_for_template(),
        )

    # =========================================================================
    # POST : traite l'inscription
    # =========================================================================

    ip_address = get_client_ip()
    user_agent = get_user_agent()

    first_name = (request.form.get("first_name") or "").strip()
    last_name = (request.form.get("last_name") or "").strip()
    name = f"{first_name} {last_name}".strip()

    email = (request.form.get("email") or "").strip().lower()
    password = request.form.get("password") or ""
    password_confirm = request.form.get("password_confirm") or ""
    terms_accepted = request.form.get("terms") == "on"

    errors = []

    if not first_name or len(first_name) < 2:
        errors.append("Le prénom doit contenir au moins 2 caractères.")
    if last_name and len(last_name) < 1:
        errors.append("Le nom est invalide.")
    if not email:
        errors.append("L'email est requis.")
    if not password:
        errors.append("Le mot de passe est requis.")
    if password != password_confirm:
        errors.append("Les mots de passe ne correspondent pas.")
    if not terms_accepted:
        errors.append("Vous devez accepter les conditions d'utilisation.")

    if errors:
        for err in errors:
            flash(err, "error")
        return render_template(
            "signup.html",
            providers=_get_providers_for_template(),
            form_data={
                "first_name": first_name,
                "last_name": last_name,
                "email": email,
            },
        ), 400

    allowed, retry_after = check_signup_rate_limit(ip_address)
    if not allowed:
        logger.warning(f"Rate limit signup : ip={ip_address}")
        log_signup(
            user_id=None,
            success=False,
            email=email,
            provider="email",
            error_message=f"Rate limit dépassé",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        flash(
            f"Trop d'inscriptions depuis votre connexion. Réessayez dans {max(1, -(-retry_after // 60))} minute(s).",
            "error",
        )
        return render_template(
            "signup.html",
            providers=_get_providers_for_template(),
            form_data={"first_name": first_name, "last_name": last_name, "email": email},
            error="rate_limited",
        ), 429

    user, error = create_user(
        email=email,
        password=password,
        name=name,
    )

    if error:
        log_signup(
            user_id=None,
            success=False,
            email=email,
            provider="email",
            error_message=error,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        flash(error, "error")
        return render_template(
            "signup.html",
            providers=_get_providers_for_template(),
            form_data={
                "first_name": first_name,
                "last_name": last_name,
                "email": email,
            },
            error="signup_failed",
        ), 400

    # ⭐ v3.2.1 : seules les inscriptions RÉUSSIES consomment le quota par IP
    record_signup_success(ip_address)

    log_signup(
        user_id=user.id,
        success=True,
        email=email,
        provider="email",
        ip_address=ip_address,
        user_agent=user_agent,
    )

    try:
        token, err = create_email_verification_token(user)
        if token and not err:
            send_verification_email(user, token)
            logger.info(f"Email de vérification envoyé à {email}")
    except Exception as e:
        logger.exception(f"Erreur envoi email vérification : {e}")

    login_user(user)

    # ⭐ FIX v2.5.0 : Vérifie s'il y a une URL OAuth en attente après signup
    oauth_next = _pop_oauth_next()

    if oauth_next:
        logger.info(
            f"✅ Inscription réussie : user_id={user.id} "
            f"→ reprise OAuth vers {oauth_next[:150]}..."
        )
        return redirect(oauth_next, code=302)

    logger.info(f"✅ Inscription réussie : user_id={user.id} → /profile")

    return redirect("/cloud/", code=302)


# =============================================================================
# ROUTE 4 : GET/POST /forgot-password
# =============================================================================

@ui_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    """Page mot de passe oublié."""
    if request.method == "GET":
        return render_template("forgot_password.html")

    ip_address = get_client_ip()
    user_agent = get_user_agent()

    email = (request.form.get("email") or "").strip().lower()

    if not email:
        flash("Veuillez saisir votre adresse email.", "error")
        return render_template("forgot_password.html"), 400

    allowed, retry_after = check_forgot_password_rate_limit(email, ip_address)
    if not allowed:
        logger.warning(f"Rate limit forgot_password : email={email} ip={ip_address}")
        return render_template("forgot_password.html", sent=True)

    user = find_user_by_email(email)

    if user:
        try:
            token, error = create_password_reset_token(user, ip_address=ip_address)
            if token and not error:
                send_password_reset_email(user, token, ip_address=ip_address)
                logger.info(f"Email reset envoyé à {email}")

                log_password_reset_requested(
                    user_id=user.id,
                    email=email,
                    ip_address=ip_address,
                    user_agent=user_agent,
                )
        except Exception as e:
            logger.exception(f"Erreur envoi email reset : {e}")
    else:
        log_password_reset_requested(
            user_id=None,
            email=email,
            ip_address=ip_address,
            user_agent=user_agent,
        )

    return render_template("forgot_password.html", sent=True)


# =============================================================================
# ROUTE 5 : GET/POST /reset-password
# =============================================================================

@ui_bp.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    """Page de réinitialisation de mot de passe."""
    token = request.args.get("token") or request.form.get("token")

    if not token:
        return _render_error(
            400,
            "Lien invalide",
            "Aucun token fourni. Le lien est peut-être incomplet.",
        )

    if request.method == "GET":
        return render_template("reset_password.html", token=token)

    ip_address = get_client_ip()
    user_agent = get_user_agent()

    password = request.form.get("password") or ""
    password_confirm = request.form.get("password_confirm") or ""

    if not password:
        flash("Le mot de passe est requis.", "error")
        return render_template("reset_password.html", token=token), 400

    if password != password_confirm:
        flash("Les mots de passe ne correspondent pas.", "error")
        return render_template("reset_password.html", token=token), 400

    allowed, retry_after = check_reset_password_rate_limit(ip_address, token)
    if not allowed:
        logger.warning(f"Rate limit reset_password : ip={ip_address}")
        flash(f"Trop de tentatives. Réessayez dans {retry_after // 60} minute(s).", "error")
        return render_template("reset_password.html", token=token), 429

    user, error = reset_password_with_token(token, password)

    if error or not user:
        log_password_reset_completed(
            user_id=None,
            success=False,
            error_message=error,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        flash(error or ErrorMessages.INVALID_TOKEN, "error")
        return render_template("reset_password.html", token=token), 400

    log_password_reset_completed(
        user_id=user.id,
        success=True,
        ip_address=ip_address,
        user_agent=user_agent,
    )

    logger.info(f"Mot de passe réinitialisé : user_id={user.id}")

    flash("Mot de passe réinitialisé avec succès. Vous pouvez vous connecter.", "success")
    return redirect("/signin", code=302)


# =============================================================================
# ROUTE 6 : GET /verify-email
# =============================================================================

@ui_bp.route("/verify-email", methods=["GET"])
def verify_email():
    """Vérification d'email via token."""
    token = request.args.get("token")

    if not token:
        return _render_error(
            400,
            "Lien invalide",
            "Aucun token fourni. Le lien est peut-être incomplet.",
        )

    from models_session import EmailVerificationToken
    from utils_crypto import hash_token

    token_hash = hash_token(token)
    verification = EmailVerificationToken.query.filter_by(
        token_hash=token_hash
    ).first()

    if not verification:
        return _render_error(
            400,
            "Lien invalide",
            "Ce lien de vérification est invalide ou a déjà été utilisé.",
        )

    if not verification.is_valid():
        return _render_error(
            400,
            "Lien expiré",
            "Ce lien de vérification a expiré. Demandez-en un nouveau.",
        )

    from models_core import User
    user = User.query.get(verification.user_id)

    if not user:
        return _render_error(404, "Utilisateur introuvable", "")

    success, error = verify_user_email(user, token)

    if not success:
        return _render_error(
            400,
            "Erreur de vérification",
            error or "Une erreur est survenue.",
        )

    logger.info(f"Email vérifié : user_id={user.id}")

    try:
        send_welcome_email(user)
    except Exception as e:
        logger.exception(f"Erreur envoi welcome email : {e}")

    return render_template("verify_email.html", success=True, user=user)


# =============================================================================
# ROUTE 7 : GET/POST /consent
# =============================================================================

@ui_bp.route("/consent", methods=["GET", "POST"])
@login_required
def consent():
    """Page de consentement OAuth."""
    user = get_current_user_from_session()
    if not user:
        return redirect('/signin')

    if request.method == "POST":
        client_id = request.form.get("client_id")
        redirect_uri = request.form.get("redirect_uri")
        scope_str = request.form.get("scope", "")
        state = request.form.get("state")
        code_challenge = request.form.get("code_challenge")
        code_challenge_method = request.form.get("code_challenge_method", "S256")
        decision = request.form.get("decision")
    else:
        client_id = request.args.get("client_id")
        redirect_uri = request.args.get("redirect_uri")
        scope_str = request.args.get("scope", "")
        state = request.args.get("state")
        code_challenge = request.args.get("code_challenge")
        code_challenge_method = request.args.get("code_challenge_method", "S256")
        decision = None

    if not client_id or not redirect_uri:
        return _render_error(400, "Requête invalide", "Paramètres manquants.")

    from models_oauth import OAuthClient
    client = OAuthClient.query.filter_by(client_id=client_id).first()

    if not client or not client.is_active:
        return _render_error(404, "Client inconnu", "Ce client OAuth n'existe pas ou est désactivé.")

    if not client.is_redirect_uri_allowed(redirect_uri):
        return _render_error(400, "URI non autorisée", "L'URI de redirection n'est pas autorisée pour ce client.")

    scopes = [s.strip() for s in scope_str.split() if s.strip()] if scope_str else []

    if decision == "deny":
        params = {
            "error": "access_denied",
            "error_description": "L'utilisateur a refusé l'accès.",
        }
        if state:
            params["state"] = state

        final_url = f"{redirect_uri}?{urlencode(params)}"
        logger.info(f"Consentement refusé : user_id={user.id} client={client_id}")
        return redirect(final_url, code=302)

    if decision == "allow":
        try:
            consent_obj, error = record_consent(
                user_id=user.id,
                client_id=client.id,
                scopes=scopes,
            )

            if error:
                logger.error(f"Erreur record_consent : {error}")
                return _render_error(500, "Erreur", error)

            code_clear, error = create_authorization_code(
                user_id=user.id,
                client_id=client.id,
                redirect_uri=redirect_uri,
                scopes=scopes,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
            )

            if error or not code_clear:
                logger.error(f"Erreur create_authorization_code : {error}")
                params = {
                    "error": "server_error",
                    "error_description": error or "Erreur de génération du code.",
                }
                if state:
                    params["state"] = state

                final_url = f"{redirect_uri}?{urlencode(params)}"
                return redirect(final_url, code=302)

            params = {"code": code_clear}
            if state:
                params["state"] = state

            final_url = f"{redirect_uri}?{urlencode(params)}"
            logger.info(f"Consentement accordé : user_id={user.id} client={client_id}")
            return redirect(final_url, code=302)

        except Exception as e:
            logger.exception(f"Erreur consent allow : {e}")
            return _render_error(500, "Erreur", "Une erreur est survenue.")

    scopes_with_desc = get_client_scopes_for_consent(client, scopes)

    return render_template(
        "consent.html",
        client=client,
        user=user,
        scopes=scopes_with_desc,
        redirect_uri=redirect_uri,
        state=state,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
    )


# =============================================================================
# ROUTE 8 : GET/POST /api-keys
# =============================================================================

@ui_bp.route("/api-keys", methods=["GET", "POST"])
@login_required
def api_keys():
    """Page de gestion des tokens API personnels."""
    user = get_current_user_from_session()
    if not user:
        return redirect('/signin')

    is_admin = _compute_is_admin(user)

    if request.method == "POST":
        from extensions import db
        from utils_tokens import generate_api_key
        from utils_crypto import hash_token
        from datetime import timedelta

        name = (request.form.get("name") or "").strip()
        scopes = request.form.getlist("scopes")
        expires_in_days = request.form.get("expires_in_days", "").strip()

        if not name:
            flash("Le nom du token est requis.", "error")
            return redirect("/api-keys", code=302)

        if not scopes:
            flash("Sélectionnez au moins un scope.", "error")
            return redirect("/api-keys", code=302)

        token_clear = generate_api_key()
        token_hash_value = hash_token(token_clear)

        expires_at = None
        if expires_in_days:
            try:
                days = int(expires_in_days)
                expires_at = datetime.utcnow() + timedelta(days=days)
            except (ValueError, TypeError):
                expires_at = None

        try:
            from models_core import ApiKey

            new_token = ApiKey(
                user_id=user.id,
                name=name[:255],
                hashed_key=token_hash_value,
                scopes=",".join(scopes),
                status="active",
                expires_at=expires_at,
                created_at=datetime.utcnow(),
            )
            db.session.add(new_token)
            db.session.commit()

            logger.info(f"✅ Token API créé : user_id={user.id} name={name}")

            return render_template(
                "api_keys.html",
                user=user,
                is_admin=is_admin,
                tokens=_get_user_api_keys(user.id),
                new_token=token_clear,
                now=datetime.utcnow(),
            )

        except Exception as e:
            db.session.rollback()
            logger.exception(f"Erreur création token API : {e}")
            flash("Erreur lors de la création du token.", "error")
            return redirect("/api-keys", code=302)

    tokens = _get_user_api_keys(user.id)

    return render_template(
        "api_keys.html",
        user=user,
        is_admin=is_admin,
        tokens=tokens,
        now=datetime.utcnow(),
    )


# =============================================================================
# ROUTE 9 : POST /api-keys/<id>/revoke
# =============================================================================

@ui_bp.route("/api-keys/<int:token_id>/revoke", methods=["POST"])
@login_required
def api_keys_revoke(token_id):
    """Révoque un token API spécifique."""
    user = get_current_user_from_session()
    if not user:
        return redirect('/signin')

    from extensions import db

    try:
        from models_core import ApiKey

        token = ApiKey.query.filter_by(id=token_id, user_id=user.id).first()

        if not token:
            flash("Token introuvable.", "error")
            return redirect("/api-keys", code=302)

        token.status = "revoked"
        db.session.commit()

        logger.info(f"✅ Token API révoqué : id={token_id} user_id={user.id}")
        flash("Token révoqué avec succès.", "success")

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur révocation token : {e}")
        flash("Erreur lors de la révocation du token.", "error")

    return redirect("/api-keys", code=302)


# =============================================================================
# ROUTE 10 : GET /developer (Console développeur)
# =============================================================================

@ui_bp.route("/developer", methods=["GET"])
@login_required
def developer_console():
    """Console développeur."""
    user = get_current_user_from_session()
    if not user:
        return redirect('/signin')

    is_admin = _compute_is_admin(user)

    logger.info(
        f"🔍 /developer : user_id={user.id} email={user.primary_email!r} "
        f"is_admin={is_admin}"
    )

    return render_template(
        "developer.html",
        user=user,
        is_admin=is_admin,
    )


# =============================================================================
# ROUTE 11 : GET /oauth-clients (Liste des applications OAuth)
# =============================================================================

@ui_bp.route("/oauth-clients", methods=["GET"])
@login_required
def oauth_clients_list():
    """Liste des applications OAuth de l'utilisateur."""
    user = get_current_user_from_session()
    if not user:
        return redirect('/signin')

    from extensions import db
    from models_oauth import OAuthClient

    is_admin = _compute_is_admin(user)

    logger.info(
        f"🔍 /oauth-clients : user_id={user.id} email={user.primary_email!r} "
        f"is_admin={is_admin}"
    )

    clients = []
    try:
        clients = (
            OAuthClient.query
            .filter_by(owner_user_id=user.id)
            .order_by(OAuthClient.created_at.desc())
            .all()
        )
    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur récupération clients : {e}")
        clients = []

    return render_template(
        "oauth_clients.html",
        user=user,
        clients=clients,
        is_admin=is_admin,
    )


# =============================================================================
# ROUTE 12 : GET/POST /oauth-clients/new
# =============================================================================

@ui_bp.route("/oauth-clients/new", methods=["GET", "POST"])
@login_required
def oauth_client_create():
    """
    Formulaire de création d'une application OAuth.

    GET  : affiche le formulaire
    POST : crée le client OAuth
    """
    user = get_current_user_from_session()
    if not user:
        return redirect('/signin')

    is_admin = _compute_is_admin(user)

    if request.method == "POST":
        from models_oauth import OAuthClient
        from extensions import db
        from utils_validators import is_valid_https_or_custom_scheme

        name = (request.form.get("name") or "").strip()
        description = (request.form.get("description") or "").strip() or None
        logo_url = (request.form.get("logo_url") or "").strip() or None
        homepage_url = (request.form.get("homepage_url") or "").strip() or None
        redirect_uris_raw = (request.form.get("redirect_uris") or "").strip()

        is_confidential = request.form.get("is_confidential") == "1"

        scopes = request.form.getlist("scopes")

        if not scopes:
            scopes_raw = (request.form.get("scopes") or "").strip()
            scopes = [
                s.strip()
                for s in scopes_raw.replace(",", " ").split()
                if s.strip()
            ]

        errors = []

        if not name or len(name) < 2:
            errors.append("Le nom de l'application est requis (min 2 caractères).")

        if len(name) > 255:
            errors.append("Le nom ne doit pas dépasser 255 caractères.")

        if not redirect_uris_raw:
            errors.append("Au moins une redirect_uri est requise.")

        if not scopes:
            errors.append("Sélectionnez au moins un scope.")

        redirect_uris = [
            uri.strip()
            for uri in redirect_uris_raw.replace(",", "\n").split("\n")
            if uri.strip()
        ]

        for uri in redirect_uris:
            if not is_valid_https_or_custom_scheme(uri):
                errors.append(
                    f"URL de redirection invalide : {uri} "
                    f"(HTTPS ou custom scheme requis, pas de localhost)"
                )

        supported_scopes = current_app.config.get("SUPPORTED_SCOPES", {})
        for scope in scopes:
            if scope not in supported_scopes:
                errors.append(f"Scope non supporté : {scope}")

        if errors:
            for err in errors:
                flash(err, "error")

            return render_template(
                "oauth_client_new.html",
                user=user,
                is_admin=is_admin,
                form_data={
                    "name": name,
                    "description": description,
                    "logo_url": logo_url,
                    "homepage_url": homepage_url,
                    "redirect_uris": redirect_uris_raw,
                    "scopes": " ".join(scopes),
                    "is_confidential": is_confidential,
                },
                supported_scopes=supported_scopes,
            ), 400

        try:
            client_id = OAuthClient.generate_client_id(name)
            client_secret = OAuthClient.generate_client_secret()

            unique_uris = list(dict.fromkeys(redirect_uris))
            unique_scopes = sorted(set(scopes))

            new_client = OAuthClient(
                client_id=client_id,
                name=name[:255],
                description=description,
                logo_url=logo_url,
                homepage_url=homepage_url,
                redirect_uris=unique_uris,
                allowed_scopes=unique_scopes,
                is_confidential=is_confidential,
                is_active=True,
                owner_email=user.primary_email,
                owner_user_id=user.id,
            )

            new_client.set_secret(client_secret)

            db.session.add(new_client)
            db.session.commit()

            logger.info(
                f"✅ Client OAuth créé : {client_id} "
                f"(user={user.id}, confidential={is_confidential})"
            )

            return render_template(
                "oauth_client_detail.html",
                user=user,
                is_admin=is_admin,
                client=new_client,
                new_secret=client_secret,
                supported_scopes=supported_scopes,
            )

        except Exception as e:
            db.session.rollback()
            logger.exception(f"❌ Erreur création client : {e}")
            flash("Erreur lors de la création de l'application. Réessayez.", "error")
            return redirect("/oauth-clients/new", code=302)

    supported_scopes = current_app.config.get("SUPPORTED_SCOPES", {})

    return render_template(
        "oauth_client_new.html",
        user=user,
        is_admin=is_admin,
        supported_scopes=supported_scopes,
    )


# =============================================================================
# ROUTE 13 : GET /oauth-clients/<id>
# =============================================================================

@ui_bp.route("/oauth-clients/<int:client_id>", methods=["GET"])
@login_required
def oauth_client_detail(client_id):
    """Page de détails d'une application OAuth."""
    user = get_current_user_from_session()
    if not user:
        return redirect('/signin')

    from models_oauth import OAuthClient

    is_admin = _compute_is_admin(user)

    client = OAuthClient.query.filter_by(
        id=client_id,
        owner_user_id=user.id,
    ).first()

    if not client:
        flash("Application introuvable.", "error")
        return redirect("/oauth-clients", code=302)

    supported_scopes = current_app.config.get("SUPPORTED_SCOPES", {})

    return render_template(
        "oauth_client_detail.html",
        user=user,
        is_admin=is_admin,
        client=client,
        supported_scopes=supported_scopes,
    )


# =============================================================================
# ROUTE 14 : POST /oauth-clients/<id>/rotate
# =============================================================================

@ui_bp.route("/oauth-clients/<int:client_id>/rotate", methods=["POST"])
@login_required
def oauth_client_rotate_secret(client_id):
    """Régénère le client_secret d'une application."""
    user = get_current_user_from_session()
    if not user:
        return redirect('/signin')

    from models_oauth import OAuthClient
    from extensions import db

    is_admin = _compute_is_admin(user)

    client = OAuthClient.query.filter_by(
        id=client_id,
        owner_user_id=user.id,
    ).first()

    if not client:
        flash("Application introuvable.", "error")
        return redirect("/oauth-clients", code=302)

    try:
        new_secret = OAuthClient.generate_client_secret()
        client.set_secret(new_secret)
        client.updated_at = utcnow()

        db.session.commit()

        logger.warning(f"⚠️ Secret régénéré : {client.client_id} par user {user.id}")

        supported_scopes = current_app.config.get("SUPPORTED_SCOPES", {})

        return render_template(
            "oauth_client_detail.html",
            user=user,
            is_admin=is_admin,
            client=client,
            new_secret=new_secret,
            supported_scopes=supported_scopes,
        )

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur rotation secret : {e}")
        flash("Erreur lors de la régénération du secret.", "error")
        return redirect(f"/oauth-clients/{client_id}", code=302)


# =============================================================================
# ROUTE 15 : POST /oauth-clients/<id>/delete
# =============================================================================

@ui_bp.route("/oauth-clients/<int:client_id>/delete", methods=["POST"])
@login_required
def oauth_client_delete(client_id):
    """Supprime une application OAuth."""
    user = get_current_user_from_session()
    if not user:
        return redirect('/signin')

    from models_oauth import OAuthClient
    from extensions import db

    client = OAuthClient.query.filter_by(
        id=client_id,
        owner_user_id=user.id,
    ).first()

    if not client:
        flash("Application introuvable.", "error")
        return redirect("/oauth-clients", code=302)

    try:
        client_name = client.name
        db.session.delete(client)
        db.session.commit()

        logger.warning(f"🗑️ Client OAuth supprimé : {client_name} par user {user.id}")
        flash(f"Application '{client_name}' supprimée.", "success")

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur suppression client : {e}")
        flash("Erreur lors de la suppression.", "error")

    return redirect("/oauth-clients", code=302)


# =============================================================================
# ROUTE 16 : POST /oauth-clients/<id>/toggle
# =============================================================================

@ui_bp.route("/oauth-clients/<int:client_id>/toggle", methods=["POST"])
@login_required
def oauth_client_toggle(client_id):
    """Active/désactive une application OAuth."""
    user = get_current_user_from_session()
    if not user:
        return redirect('/signin')

    from models_oauth import OAuthClient
    from extensions import db

    client = OAuthClient.query.filter_by(
        id=client_id,
        owner_user_id=user.id,
    ).first()

    if not client:
        flash("Application introuvable.", "error")
        return redirect("/oauth-clients", code=302)

    try:
        client.is_active = not client.is_active
        client.updated_at = utcnow()
        db.session.commit()

        status = "activée" if client.is_active else "désactivée"
        logger.info(f"Client {client.client_id} {status}")
        flash(f"Application {status}.", "success")

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur toggle client : {e}")
        flash("Erreur lors de la modification.", "error")

    return redirect(f"/oauth-clients/{client_id}", code=302)


# =============================================================================
# ROUTE 17 : GET /logout
# =============================================================================

@ui_bp.route("/logout", methods=["GET"])
def logout():
    """Déconnexion locale (MÉTHODE MINDUS FORGE)."""
    user_id = session.get('user_id')

    if user_id:
        try:
            log_signout(
                user_id=user_id,
                all_devices=False,
                ip_address=get_client_ip(),
                user_agent=get_user_agent(),
            )
        except Exception as e:
            logger.warning(f"Erreur log_signout : {e}")

    logout_user()

    return redirect("/signin", code=302)


# =============================================================================
# ROUTE 18 : GET /logout/all
# =============================================================================

@ui_bp.route("/logout/all", methods=["GET"])
def logout_all():
    """Déconnexion globale (MÉTHODE MINDUS FORGE)."""
    user_id = session.get('user_id')

    if user_id:
        try:
            count = revoke_all_sessions(user_id=user_id)
            logger.info(f"Déconnexion globale : user_id={user_id} count={count}")
        except Exception as e:
            logger.warning(f"Erreur revoke_all_sessions : {e}")

        try:
            log_signout(
                user_id=user_id,
                all_devices=True,
                ip_address=get_client_ip(),
                user_agent=get_user_agent(),
            )
        except Exception as e:
            logger.warning(f"Erreur log_signout : {e}")

    logout_user()

    return redirect("/signin", code=302)


# =============================================================================
# ROUTE 19 : GET /api/me
# =============================================================================

@ui_bp.route("/api/me", methods=["GET"])
@login_required
def api_me():
    """API : retourne les infos du user connecté (JSON)."""
    user = get_current_user_from_session()

    if not user:
        return jsonify({
            "error": "unauthorized",
            "error_description": "Authentification requise.",
        }), 401

    return jsonify({
        "success": True,
        "user": user.to_dict(),
        "email_verified": user.email_verified,
        "has_password": user.has_password(),
        "is_admin": _compute_is_admin(user),
    }), 200


# =============================================================================
# ROUTES 20-23 : PAGES D'INFORMATION (publiques — layout app_base.html)
# =============================================================================
# /docs, /support, /terms, /privacy : accessibles connecté OU non.
# Le layout affiche automatiquement la bonne barre latérale.
# =============================================================================

@ui_bp.route("/docs", methods=["GET"])
def docs():
    """Documentation développeur (OAuth 2.0 / OIDC / PKCE)."""
    user = get_current_user_from_session()
    return render_template(
        "docs.html",
        user=user,
        is_admin=_compute_is_admin(user),
        scopes=SUPPORTED_SCOPES,
    )


@ui_bp.route("/support", methods=["GET"])
def support():
    """Aide et questions fréquentes."""
    user = get_current_user_from_session()
    return render_template("support.html", user=user, is_admin=_compute_is_admin(user))


@ui_bp.route("/terms", methods=["GET"])
def terms():
    """Conditions d'utilisation."""
    user = get_current_user_from_session()
    return render_template("terms.html", user=user, is_admin=_compute_is_admin(user))


@ui_bp.route("/privacy", methods=["GET"])
def privacy():
    """Politique de confidentialité."""
    user = get_current_user_from_session()
    return render_template("privacy.html", user=user, is_admin=_compute_is_admin(user))


@ui_bp.route("/legal", methods=["GET"])
@ui_bp.route("/cgu", methods=["GET"])
def legal():
    """Page légale unique : /legal#cgu (conditions) et /legal#privacy (confidentialité)."""
    user = get_current_user_from_session()
    return render_template("legal.html", user=user, is_admin=_compute_is_admin(user))


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    "ui_bp",
]
