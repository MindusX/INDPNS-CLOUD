# =============================================================================
# INDPNS AUTH — HANDLERS EMAIL
# =============================================================================
# Fichier : handlers_email.py
# Rôle    : Envoi des emails transactionnels (vérification, reset, alertes)
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier gère l'envoi de TOUS les emails transactionnels :
#
#   1. Vérification email (signup)
#   2. Bienvenue (après vérification)
#   3. Reset password (mot de passe oublié)
#   4. Alerte changement de mot de passe
#   5. Alerte nouvelle connexion
#   6. (V1) Alerte nouvelle connexion depuis un nouvel appareil
#
# TECHNIQUE :
#   - Flask-Mail + SendGrid (SMTP)
#   - Templates HTML dans templates/emails/
#   - Version texte plain (fallback)
#   - Suppression en dev/test (MAIL_SUPPRESS_SEND=True)
#   - Non bloquant : ne casse jamais la logique métier
#
# =============================================================================

import logging
from typing import Optional, Tuple

from flask import current_app, render_template
from flask_mail import Message

from extensions import mail
from utils_constants import ErrorMessages


logger = logging.getLogger(__name__)


# =============================================================================
# 1. VÉRIFICATION EMAIL
# =============================================================================

def send_verification_email(
    user: "User",
    token: str,
    base_url: str = None,
) -> bool:
    """
    Envoie l'email de vérification d'adresse email.

    Args:
        user: L'utilisateur.
        token: Token de vérification en clair.
        base_url: URL de base (optionnel, sinon config).

    Returns:
        True si l'email a été envoyé (ou simulé), False sinon.
    """
    if not user or not token:
        logger.warning("send_verification_email : paramètres manquants.")
        return False

    try:
        # Construit l'URL de vérification
        if not base_url:
            base_url = _get_base_url()

        verification_url = f"{base_url}/verify-email?token={token}"

        # Contexte du template
        context = {
            "user": user,
            "display_name": user.display_name or user.primary_email,
            "verification_url": verification_url,
            "expires_in_hours": 24,
            "app_name": _get_app_name(),
            "base_url": base_url,
            "current_year": _get_current_year(),
        }

        # Rendu des templates
        subject, html_body, text_body = render_email_template(
            template_name="verify_email",
            subject=f"Vérifiez votre adresse email — {_get_app_name()}",
            context=context,
        )

        # Envoi
        return _send_email(
            to=user.primary_email,
            subject=subject,
            html=html_body,
            text=text_body,
        )

    except Exception as e:
        logger.exception(f"Erreur send_verification_email : {e}")
        return False


# =============================================================================
# 2. BIENVENUE
# =============================================================================

def send_welcome_email(user: "User") -> bool:
    """
    Envoie l'email de bienvenue (après vérification email).

    Args:
        user: L'utilisateur.

    Returns:
        True si l'email a été envoyé.
    """
    if not user:
        return False

    try:
        context = {
            "user": user,
            "display_name": user.display_name or user.primary_email,
            "login_url": f"{_get_base_url()}/signin",
            "app_name": _get_app_name(),
            "base_url": _get_base_url(),
            "current_year": _get_current_year(),
        }

        subject, html_body, text_body = render_email_template(
            template_name="welcome",
            subject=f"Bienvenue sur {_get_app_name()} !",
            context=context,
        )

        return _send_email(
            to=user.primary_email,
            subject=subject,
            html=html_body,
            text=text_body,
        )

    except Exception as e:
        logger.exception(f"Erreur send_welcome_email : {e}")
        return False


# =============================================================================
# 3. RESET MOT DE PASSE
# =============================================================================

def send_password_reset_email(
    user: "User",
    token: str,
    ip_address: str = None,
) -> bool:
    """
    Envoie l'email de réinitialisation de mot de passe.

    Args:
        user: L'utilisateur.
        token: Token de reset en clair.
        ip_address: IP de la demande (traçabilité).

    Returns:
        True si l'email a été envoyé.
    """
    if not user or not token:
        return False

    try:
        reset_url = f"{_get_base_url()}/reset-password?token={token}"

        context = {
            "user": user,
            "display_name": user.display_name or user.primary_email,
            "reset_url": reset_url,
            "expires_in_minutes": 60,
            "ip_address": ip_address,
            "app_name": _get_app_name(),
            "base_url": _get_base_url(),
            "current_year": _get_current_year(),
        }

        subject, html_body, text_body = render_email_template(
            template_name="reset_password",
            subject=f"Réinitialisation de mot de passe — {_get_app_name()}",
            context=context,
        )

        return _send_email(
            to=user.primary_email,
            subject=subject,
            html=html_body,
            text=text_body,
        )

    except Exception as e:
        logger.exception(f"Erreur send_password_reset_email : {e}")
        return False


# =============================================================================
# 4. ALERTES DE SÉCURITÉ
# =============================================================================

def send_password_changed_alert(
    user: "User",
    ip_address: str = None,
    user_agent: str = None,
) -> bool:
    """
    Envoie une alerte après changement de mot de passe.

    Args:
        user: L'utilisateur.
        ip_address: IP du changement.
        user_agent: User-Agent.

    Returns:
        True si l'email a été envoyé.
    """
    if not user:
        return False

    try:
        context = {
            "user": user,
            "display_name": user.display_name or user.primary_email,
            "ip_address": ip_address,
            "user_agent": user_agent,
            "changed_at": _get_current_datetime(),
            "security_url": f"{_get_base_url()}/security",
            "app_name": _get_app_name(),
            "base_url": _get_base_url(),
            "current_year": _get_current_year(),
        }

        subject, html_body, text_body = render_email_template(
            template_name="password_changed",
            subject=f"Mot de passe modifié — {_get_app_name()}",
            context=context,
        )

        return _send_email(
            to=user.primary_email,
            subject=subject,
            html=html_body,
            text=text_body,
        )

    except Exception as e:
        logger.exception(f"Erreur send_password_changed_alert : {e}")
        return False


def send_new_login_alert(
    user: "User",
    ip_address: str = None,
    user_agent: str = None,
) -> bool:
    """
    Envoie une alerte de nouvelle connexion.

    ⚠️ V1 : à n'envoyer QUE si la connexion vient d'un nouvel appareil.
    Au MVP, on l'envoie systématiquement (à ajuster en V1).

    Args:
        user: L'utilisateur.
        ip_address: IP de la connexion.
        user_agent: User-Agent.

    Returns:
        True si l'email a été envoyé.
    """
    if not user:
        return False

    try:
        context = {
            "user": user,
            "display_name": user.display_name or user.primary_email,
            "ip_address": ip_address,
            "user_agent": user_agent,
            "login_at": _get_current_datetime(),
            "sessions_url": f"{_get_base_url()}/sessions",
            "app_name": _get_app_name(),
            "base_url": _get_base_url(),
            "current_year": _get_current_year(),
        }

        subject, html_body, text_body = render_email_template(
            template_name="new_login",
            subject=f"Nouvelle connexion détectée — {_get_app_name()}",
            context=context,
        )

        return _send_email(
            to=user.primary_email,
            subject=subject,
            html=html_body,
            text=text_body,
        )

    except Exception as e:
        logger.exception(f"Erreur send_new_login_alert : {e}")
        return False


# =============================================================================
# 5. RENDU DES TEMPLATES
# =============================================================================

def render_email_template(
    template_name: str,
    subject: str,
    context: dict = None,
) -> Tuple[str, str, str]:
    """
    Rend un template d'email (HTML + texte).

    Les templates sont dans `templates/emails/` :
      - `<template_name>.html` → corps HTML
      - `<template_name>.txt`  → corps texte (fallback)

    Args:
        template_name: Nom du template (sans extension).
        subject: Sujet de l'email.
        context: Variables de contexte pour le template.

    Returns:
        Tuple (subject, html_body, text_body).
    """
    if context is None:
        context = {}

    # Ajoute les variables globales
    context.setdefault("app_name", _get_app_name())
    context.setdefault("base_url", _get_base_url())
    context.setdefault("current_year", _get_current_year())

    html_body = ""
    text_body = ""

    # Rend le HTML
    try:
        html_body = render_template(
            f"emails/{template_name}.html",
            **context,
        )
    except Exception as e:
        logger.warning(
            f"Template HTML '{template_name}.html' introuvable ou erreur : {e}"
        )
        # Fallback basique
        html_body = _fallback_html_template(subject, context)

    # Rend le texte
    try:
        text_body = render_template(
            f"emails/{template_name}.txt",
            **context,
        )
    except Exception:
        # Fallback : strip HTML
        text_body = _html_to_text(html_body)

    return subject, html_body, text_body


def _fallback_html_template(subject: str, context: dict) -> str:
    """
    Template HTML basique en cas d'absence de template dédié.

    Args:
        subject: Sujet de l'email.
        context: Variables de contexte.

    Returns:
        HTML basique.
    """
    app_name = context.get("app_name", "Indpns Auth")
    display_name = context.get("display_name", "Utilisateur")

    return f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8">
        <title>{subject}</title>
    </head>
    <body style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
        <h1 style="color: #2979FF;">{app_name}</h1>
        <p>Bonjour {display_name},</p>
        <p>{subject}</p>
        <hr style="border: none; border-top: 1px solid #eee; margin: 20px 0;">
        <p style="color: #999; font-size: 12px;">
            © {context.get('current_year', '')} {app_name}. Tous droits réservés.
        </p>
    </body>
    </html>
    """


def _html_to_text(html: str) -> str:
    """
    Convertit un HTML simple en texte plain (fallback).

    Args:
        html: Contenu HTML.

    Returns:
        Texte plain.
    """
    import re

    # Supprime les balises
    text = re.sub(r"<style[^>]*>.*?</style>", "", html, flags=re.DOTALL)
    text = re.sub(r"<script[^>]*>.*?</script>", "", text, flags=re.DOTALL)
    text = re.sub(r"<[^>]+>", "", text)
    # Décode les entités HTML
    import html as html_module
    text = html_module.unescape(text)
    # Normalise les espaces
    text = re.sub(r"\n\s*\n\s*\n+", "\n\n", text)
    text = re.sub(r"[ \t]+", " ", text)
    return text.strip()


# =============================================================================
# 6. ENVOI EFFECTIF (bas niveau)
# =============================================================================

def _send_email(
    to: str,
    subject: str,
    html: str,
    text: str = None,
    reply_to: str = None,
) -> bool:
    """
    Envoie un email via Flask-Mail.

    ⚠️ Non bloquant : attrape toutes les exceptions.

    Args:
        to: Destinataire.
        subject: Sujet.
        html: Corps HTML.
        text: Corps texte (optionnel).
        reply_to: Adresse de réponse (optionnel).

    Returns:
        True si l'email a été envoyé (ou simulé), False sinon.
    """
    if not to or not subject:
        return False

    # En dev/test : simuler l'envoi (log uniquement)
    try:
        suppress = current_app.config.get("MAIL_SUPPRESS_SEND", False)
    except RuntimeError:
        suppress = True  # Pas de contexte = simuler

    if suppress:
        logger.info(
            f"[EMAIL SUPPRIMÉ] to={to} subject='{subject}' "
            f"(MAIL_SUPPRESS_SEND=True)"
        )
        return True

    try:
        sender = _get_sender()
        sender_name = _get_sender_name()

        msg = Message(
            subject=subject,
            recipients=[to],
            html=html,
            body=text or _html_to_text(html),
            sender=f"{sender_name} <{sender}>" if sender_name else sender,
            reply_to=reply_to,
        )

        mail.send(msg)

        logger.info(f"Email envoyé : to={to} subject='{subject}'")
        return True

    except Exception as e:
        logger.exception(f"Erreur envoi email à {to} : {e}")
        return False


# =============================================================================
# 7. HELPERS
# =============================================================================

def _get_base_url() -> str:
    """Récupère l'URL de base depuis la config."""
    try:
        return current_app.config.get("BASE_URL", "https://cloud.indpns.com")
    except RuntimeError:
        return "https://cloud.indpns.com"


def _get_app_name() -> str:
    """Récupère le nom de l'app depuis la config."""
    try:
        return current_app.config.get("APP_NAME", "Indpns Auth")
    except RuntimeError:
        return "Indpns Auth"


def _get_sender() -> str:
    """Récupère l'adresse d'envoi depuis la config."""
    try:
        return current_app.config.get(
            "MAIL_DEFAULT_SENDER", "noreply@indpns.com"
        )
    except RuntimeError:
        return "noreply@indpns.com"


def _get_sender_name() -> str:
    """Récupère le nom d'envoi depuis la config."""
    try:
        return current_app.config.get(
            "MAIL_DEFAULT_SENDER_NAME", "Indpns Auth"
        )
    except RuntimeError:
        return "Indpns Auth"


def _get_current_year() -> int:
    """Retourne l'année courante."""
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).year


def _get_current_datetime() -> str:
    """Retourne la datetime actuelle formatée."""
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%d/%m/%Y à %H:%M UTC")


# =============================================================================
# 8. TEST D'ENVOI
# =============================================================================

def send_test_email(to: str) -> Tuple[bool, Optional[str]]:
    """
    Envoie un email de test (diagnostic SMTP).

    Utilisé pour vérifier la config SendGrid.

    Args:
        to: Destinataire.

    Returns:
        Tuple (success, error).
    """
    if not to:
        return False, "Destinataire manquant."

    try:
        subject = f"Test SMTP — {_get_app_name()}"

        html = f"""
        <!DOCTYPE html>
        <html>
        <body style="font-family: Arial, sans-serif;">
            <h1>Test SMTP</h1>
            <p>Si vous recevez cet email, la configuration SendGrid est OK.</p>
            <p><strong>Envoyé à :</strong> {_get_current_datetime()}</p>
        </body>
        </html>
        """

        success = _send_email(
            to=to,
            subject=subject,
            html=html,
            text="Test SMTP réussi.",
        )

        if success:
            return True, None
        return False, "L'envoi a échoué (voir les logs)."

    except Exception as e:
        logger.exception(f"Erreur send_test_email : {e}")
        return False, str(e)


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    # Emails transactionnels
    "send_verification_email",
    "send_welcome_email",
    "send_password_reset_email",
    # Alertes
    "send_password_changed_alert",
    "send_new_login_alert",
    # Templates
    "render_email_template",
    # Test
    "send_test_email",
]
