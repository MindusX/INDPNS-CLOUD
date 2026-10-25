# =============================================================================
# INDPNS AUTH — ROUTES OAUTH 2.0 / OIDC (Version Finale v2)
# =============================================================================
# Solution : Stockage du `next` dans la SESSION (pas en query param)
# → Évite le double encodage qui causait la redirection vers /profile
#
# ⭐ v3 (FIX "le client est redirigé vers notre site après login") :
#   1. L'utilisateur est résolu depuis la session Flask (celle remplie par
#      login_user() lors du /signin). Avant, on utilisait handlers_session
#      (token en base) → jamais reconnu → boucle / retour vers /profile.
#   2. L'URL de reprise est stockée en RELATIF (/oauth/authorize?...) :
#      plus de problème de schéma http/https (pas de ProxyFix sur Render),
#      de host absent de ALLOWED_REDIRECT_HOSTS, ni d'open-redirect.
# =============================================================================

import logging
from base64 import b64decode
from urllib.parse import urlencode

from flask import (
    Blueprint,
    current_app,
    jsonify,
    make_response,
    redirect,
    request,
    session,
)

from handlers_oauth import (
    validate_authorize_request,
    create_authorization_code,
    exchange_code_for_tokens,
    refresh_tokens,
    revoke_token_endpoint,
    introspect_token_endpoint,
)
from handlers_token import decode_access_token, find_token_by_access
from handlers_auth import get_current_user_from_session as _get_flask_session_user
from handlers_session import get_current_user_from_session as _get_token_session_user
from handlers_consent import has_consented
from handlers_security import get_client_ip, get_user_agent
from handlers_rate_limit import check_oauth_token_rate_limit, check_oauth_authorize_rate_limit
from handlers_audit import log_auth_authorize, log_rate_limit_exceeded
from utils_constants import ErrorMessages, Endpoint, GrantType, TokenTypeHint

logger = logging.getLogger(__name__)
oauth_bp = Blueprint("oauth", __name__, url_prefix="/oauth")

# Clé de session pour stocker l'URL de retour OAuth
SESSION_KEY_OAUTH_NEXT = "oauth_next_url"


def _get_current_user():
    """
    Résout l'utilisateur connecté.

    1. Session Flask (session['user_id']) — remplie par login_user() après
       /signin ou /signup (cas email + mot de passe).
    2. Fallback : cookie de session "token" en base (handlers_session).
    """
    try:
        user = _get_flask_session_user()
        if user and getattr(user, "is_active", True):
            return user
    except Exception as e:
        logger.warning(f"Résolution session Flask échouée : {e}")

    try:
        return _get_token_session_user()
    except Exception as e:
        logger.warning(f"Résolution session token échouée : {e}")
        return None


def _no_cache(response):
    """Headers no-store obligatoires OAuth."""
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response


def _oauth_error(error: str, description: str = None, status: int = 400,
                 redirect_uri: str = None, state: str = None):
    """Retourne une erreur OAuth standardisée."""
    if redirect_uri:
        params = {"error": error}
        if description:
            params["error_description"] = description
        if state:
            params["state"] = state
        separator = "&" if "?" in redirect_uri else "?"
        url = f"{redirect_uri}{separator}{urlencode(params)}"
        return _no_cache(make_response(redirect(url, code=302)))

    body = {"error": error}
    if description:
        body["error_description"] = description
    return _no_cache(make_response(jsonify(body), status))


def _extract_client_credentials() -> tuple:
    """Extrait client_id + client_secret (Basic ou POST)."""
    client_id = None
    client_secret = None
    auth_method = None

    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Basic "):
        try:
            decoded = b64decode(auth_header[6:]).decode("utf-8")
            if ":" in decoded:
                client_id, client_secret = decoded.split(":", 1)
                auth_method = "client_secret_basic"
        except Exception as e:
            logger.warning(f"Basic Auth malformé : {e}")

    if not client_id:
        client_id = request.form.get("client_id") or request.values.get("client_id")
        client_secret = request.form.get("client_secret")
        auth_method = "client_secret_post" if client_secret else "none"

    return client_id, client_secret, auth_method


def _get_request_data() -> dict:
    """Fusionne form + query params."""
    data = {}
    data.update(request.args.to_dict())
    data.update(request.form.to_dict())
    return data


# =============================================================================
# ROUTE 1 : GET /oauth/authorize
# =============================================================================

@oauth_bp.route("/authorize", methods=["GET"])
def authorize():
    """
    Endpoint d'autorisation OAuth 2.0.
    
    ⭐ v2 : Stocke l'URL complète dans la session au lieu de la passer en query param.
    """
    ip_address = get_client_ip()
    user_agent = get_user_agent()

    logger.info("=" * 70)
    logger.info("🔐 /oauth/authorize — DÉBUT")
    logger.info("=" * 70)

    try:
        # --- 1. Extraction des paramètres ---
        data = _get_request_data()
        client_id = data.get("client_id")
        redirect_uri = data.get("redirect_uri")
        response_type = data.get("response_type")
        scope_str = data.get("scope", "")
        state = data.get("state")
        code_challenge = data.get("code_challenge")
        code_challenge_method = data.get("code_challenge_method", "S256")
        scopes = [s.strip() for s in scope_str.split() if s.strip()] if scope_str else []

        logger.info(f"📋 client_id={client_id}, redirect_uri={redirect_uri}")
        logger.info(f"   scopes={scopes}, state={state[:20] if state else None}...")

        # --- 2. Rate limiting ---
        if client_id:
            try:
                allowed, retry_after = check_oauth_authorize_rate_limit(client_id, ip_address)
                if not allowed:
                    log_rate_limit_exceeded(bucket_key=f"oauth_authorize:client:{client_id}",
                                            endpoint="/oauth/authorize",
                                            ip_address=ip_address, user_agent=user_agent)
                    response = _oauth_error("temporarily_unavailable",
                                            f"Trop de requêtes. Réessayez dans {retry_after}s.", status=429)
                    response.headers["Retry-After"] = str(retry_after)
                    return response
            except Exception as e:
                logger.warning(f"Erreur rate limiting (non bloquant) : {e}")

        # --- 3. Validation de la requête ---
        try:
            client, validated_scopes, error_dict = validate_authorize_request(
                client_id=client_id, redirect_uri=redirect_uri, response_type=response_type,
                scopes=scopes, state=state, code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
            )
        except Exception as e:
            logger.exception(f"EXCEPTION dans validate_authorize_request : {e}")
            return _oauth_error("server_error", "Erreur validation.", status=500)

        if error_dict:
            logger.error(f"Erreur validation : {error_dict}")
            if error_dict.get("redirect_safe", True) and redirect_uri:
                return _oauth_error(error_dict["error"], error_dict.get("error_description"),
                                    redirect_uri=redirect_uri, state=state)
            return _oauth_error(error_dict["error"], error_dict.get("error_description"), status=400)

        logger.info(f"✅ Requête validée : client={client.name}")

        # --- 4. Vérification de la session utilisateur ---
        try:
            user = _get_current_user()
        except Exception as e:
            logger.exception(f"EXCEPTION dans _get_current_user : {e}")
            user = None

        if not user:
            # ⭐ v3 : STOCKE l'URL en RELATIF (chemin + query) dans la session.
            # request.full_path = "/oauth/authorize?client_id=...&..."
            oauth_return_url = request.full_path if request.query_string else request.path
            if oauth_return_url.endswith("?"):
                oauth_return_url = oauth_return_url[:-1]

            session[SESSION_KEY_OAUTH_NEXT] = oauth_return_url
            session.modified = True
            
            logger.info(f"👤 User NON connecté → stockage de l'URL dans la session")
            logger.info(f"   → URL à revisiter après login : {oauth_return_url[:150]}...")
            logger.info(f"   → Redirection vers /signin (SANS query param)")
            
            # ⭐ Redirection PROPRE vers /signin (pas de query param)
            return redirect("/signin", code=302)

        logger.info(f"👤 User CONNECTÉ : user_id={user.id}")

        # --- 5. Vérification du consentement ---
        logger.info("🔍 Vérification du consentement...")
        consent_ok = False
        try:
            consent_ok = has_consented(user_id=user.id, client_id=client.id, scopes=validated_scopes)
            logger.info(f"   Consentement : {'✅ OUI' if consent_ok else '❌ NON'}")
        except Exception as e:
            logger.exception(f"❌ EXCEPTION dans has_consented : {e}")
            consent_ok = False

        if not consent_ok:
            logger.info("📋 Consentement requis → redirection vers /consent")
            consent_params = {
                "client_id": client.client_id,
                "redirect_uri": redirect_uri,
                "scope": " ".join(validated_scopes),
                "state": state or "",
                "code_challenge": code_challenge or "",
                "code_challenge_method": code_challenge_method or "S256",
            }
            consent_url = f"/consent?{urlencode(consent_params)}"
            logger.info(f"   → Redirection vers : {consent_url[:150]}...")
            return redirect(consent_url, code=302)

        # --- 6. Création du code d'autorisation ---
        logger.info("🎫 Génération du code d'autorisation...")
        code_clear = None
        error = None
        try:
            code_clear, error = create_authorization_code(
                user_id=user.id, client_id=client.id, redirect_uri=redirect_uri,
                scopes=validated_scopes, code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
            )
        except Exception as e:
            logger.exception(f"❌ EXCEPTION dans create_authorization_code : {e}")
            error = str(e)

        if error or not code_clear:
            logger.error(f"❌ Erreur create_authorization_code : {error}")
            log_auth_authorize(user_id=user.id, client_id=client.id, scopes=validated_scopes,
                               success=False, error_message=error,
                               ip_address=ip_address, user_agent=user_agent)
            return _oauth_error("server_error", error or "Erreur génération code.",
                                redirect_uri=redirect_uri, state=state)

        logger.info(f"✅ Code généré : {code_clear[:20]}...")

        # --- 7. Redirection finale vers le client ---
        log_auth_authorize(user_id=user.id, client_id=client.id, scopes=validated_scopes,
                           success=True, ip_address=ip_address, user_agent=user_agent)

        redirect_params = {"code": code_clear, "state": state or ""}
        separator = "&" if "?" in redirect_uri else "?"
        final_url = f"{redirect_uri}{separator}{urlencode(redirect_params)}"

        logger.info("=" * 70)
        logger.info(f"🎯 REDIRECTION FINALE VERS LE CLIENT")
        logger.info(f"   URL : {final_url}")
        logger.info("=" * 70)

        return _no_cache(make_response(redirect(final_url, code=302)))

    except Exception as e:
        logger.exception(f"❌❌❌ EXCEPTION NON GÉRÉE dans /oauth/authorize : {e}")
        return _oauth_error("server_error", "Une erreur interne est survenue.", status=500)


# =============================================================================
# ROUTE 2 : POST /oauth/token
# =============================================================================

@oauth_bp.route("/token", methods=["POST"])
def token():
    """Endpoint d'échange de tokens OAuth 2.0."""
    try:
        client_id, client_secret, auth_method = _extract_client_credentials()
        if not client_id:
            return _oauth_error("invalid_client", "client_id manquant.", status=401)

        allowed, retry_after = check_oauth_token_rate_limit(client_id)
        if not allowed:
            log_rate_limit_exceeded(bucket_key=f"oauth_token:client:{client_id}",
                                    endpoint="/oauth/token",
                                    ip_address=get_client_ip(),
                                    user_agent=get_user_agent())
            response = _oauth_error("temporarily_unavailable",
                                    f"Trop de requêtes. Réessayez dans {retry_after}s.", status=429)
            response.headers["Retry-After"] = str(retry_after)
            return response

        data = _get_request_data()
        grant_type = data.get("grant_type")
        if not grant_type:
            return _oauth_error("invalid_request", "grant_type manquant.")

        response_dict = None
        error_dict = None

        if grant_type == GrantType.AUTHORIZATION_CODE:
            response_dict, error_dict = exchange_code_for_tokens(
                code_clear=data.get("code"),
                redirect_uri=data.get("redirect_uri"),
                client_id=client_id,
                client_secret=client_secret,
                code_verifier=data.get("code_verifier"),
            )
        elif grant_type == GrantType.REFRESH_TOKEN:
            response_dict, error_dict = refresh_tokens(
                refresh_token_clear=data.get("refresh_token"),
                client_id=client_id,
                client_secret=client_secret,
            )
        else:
            return _oauth_error("unsupported_grant_type", f"grant_type '{grant_type}' non supporté.")

        if error_dict:
            status = 401 if error_dict.get("error") == "invalid_client" else 400
            return _oauth_error(error_dict["error"], error_dict.get("error_description"), status=status)

        return _no_cache(make_response(jsonify(response_dict), 200))

    except Exception as e:
        logger.exception(f"❌ EXCEPTION dans /oauth/token : {e}")
        return _oauth_error("server_error", "Une erreur interne est survenue.", status=500)


# =============================================================================
# ROUTE 3 : GET /oauth/userinfo
# =============================================================================

@oauth_bp.route("/userinfo", methods=["GET", "POST"])
def userinfo():
    """Endpoint UserInfo OIDC."""
    try:
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            response = _oauth_error("invalid_token", "Bearer token manquant.", status=401)
            response.headers["WWW-Authenticate"] = 'Bearer realm="Indpns Auth"'
            return response

        access_token = auth_header[7:].strip()
        if not access_token:
            response = _oauth_error("invalid_token", "Token vide.", status=401)
            response.headers["WWW-Authenticate"] = 'Bearer realm="Indpns Auth"'
            return response

        payload, error = decode_access_token(access_token)
        if error:
            response = _oauth_error("invalid_token", error, status=401)
            response.headers["WWW-Authenticate"] = 'Bearer realm="Indpns Auth", error="invalid_token"'
            return response

        from models_oauth import OAuthToken
        oauth_token = find_token_by_access(access_token)
        if not oauth_token or not oauth_token.is_access_valid():
            response = _oauth_error("invalid_token", "Token révoqué ou expiré.", status=401)
            response.headers["WWW-Authenticate"] = 'Bearer realm="Indpns Auth", error="invalid_token"'
            return response

        from models_core import User
        user_id = int(payload.get("sub", 0))
        user = User.query.get(user_id)
        if not user or not user.is_active:
            return _oauth_error("invalid_token", "Utilisateur introuvable ou inactif.", status=401)

        scopes = list(oauth_token.scopes or [])
        claims = user.to_oidc_claims(scopes=scopes)

        try:
            oauth_token.record_usage()
            from extensions import db
            db.session.commit()
        except Exception as e:
            logger.warning(f"Erreur record_usage : {e}")

        return _no_cache(make_response(jsonify(claims), 200))

    except Exception as e:
        logger.exception(f"❌ EXCEPTION dans /oauth/userinfo : {e}")
        return _oauth_error("server_error", "Une erreur interne est survenue.", status=500)


# =============================================================================
# ROUTE 4 : POST /oauth/revoke
# =============================================================================

@oauth_bp.route("/revoke", methods=["POST"])
def revoke():
    """Endpoint de révocation de token (RFC 7009)."""
    try:
        client_id, client_secret, auth_method = _extract_client_credentials()
        if not client_id:
            return _oauth_error("invalid_client", "client_id manquant.", status=401)

        data = _get_request_data()
        token_clear = data.get("token")
        token_type_hint = data.get("token_type_hint")
        if not token_clear:
            return _oauth_error("invalid_request", "token manquant.")

        revoke_token_endpoint(token_clear=token_clear, client_id=client_id,
                              client_secret=client_secret, token_type_hint=token_type_hint)
        return _no_cache(make_response("", 200))
    except Exception as e:
        logger.exception(f"❌ EXCEPTION dans /oauth/revoke : {e}")
        return _no_cache(make_response("", 200))


# =============================================================================
# ROUTE 5 : POST /oauth/introspect
# =============================================================================

@oauth_bp.route("/introspect", methods=["POST"])
def introspect():
    """Endpoint d'introspection de token (RFC 7662)."""
    try:
        client_id, client_secret, auth_method = _extract_client_credentials()
        if not client_id:
            return _oauth_error("invalid_client", "client_id manquant.", status=401)

        data = _get_request_data()
        token_clear = data.get("token")
        token_type_hint = data.get("token_type_hint")
        if not token_clear:
            return _oauth_error("invalid_request", "token manquant.")

        response_dict, error_dict = introspect_token_endpoint(
            token_clear=token_clear, client_id=client_id,
            client_secret=client_secret, token_type_hint=token_type_hint,
        )
        if error_dict:
            status = 401 if error_dict.get("error") == "invalid_client" else 400
            return _oauth_error(error_dict["error"], error_dict.get("error_description"), status=status)

        return _no_cache(make_response(jsonify(response_dict or {"active": False}), 200))
    except Exception as e:
        logger.exception(f"❌ EXCEPTION dans /oauth/introspect : {e}")
        return _oauth_error("server_error", "Une erreur interne est survenue.", status=500)


__all__ = ["oauth_bp"]
