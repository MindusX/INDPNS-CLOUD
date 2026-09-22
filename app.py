"""
app.py — Indpns Landing Page Server

Serveur Flask ultra-minimaliste qui sert la landing page
de l'entreprise Indpns sur indpns.com.

Routes :
    GET /              → Page d'accueil
    GET /privacy       → Politique de confidentialité (placeholder)
    GET /terms         → Conditions d'utilisation (placeholder)
    GET /legal         → Mentions légales (placeholder)
    GET /health        → Health check (pour Render/Railway)
"""

import os
import logging
from datetime import datetime
from flask import Flask, render_template, send_from_directory, jsonify

# ============================================================
# CONFIGURATION DU LOGGING
# ============================================================
LOG_LEVEL = os.environ.get('LOG_LEVEL', 'INFO').upper()

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

logger = logging.getLogger(__name__)

# ============================================================
# CRÉATION DE L'APPLICATION FLASK
# ============================================================
app = Flask(__name__, static_folder='static', template_folder='templates')

# Configuration
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'indpns-secret-key-change-me')
app.config['JSON_AS_ASCII'] = False

# ============================================================
# ROUTES PRINCIPALES
# ============================================================

@app.route('/')
def index():
    """Landing page principale d'Indpns."""
    logger.info(f"🎯 Landing page visitée — IP: {get_client_ip()}")
    return render_template('index.html')


@app.route('/privacy')
def privacy():
    """Politique de confidentialité."""
    return render_placeholder_page(
        title="Politique de confidentialité",
        content="Cette page sera bientôt disponible. Indpns s'engage à protéger vos données personnelles."
    )


@app.route('/terms')
def terms():
    """Conditions d'utilisation."""
    return render_placeholder_page(
        title="Conditions d'utilisation",
        content="Cette page sera bientôt disponible. L'utilisation des services Indpns implique l'acceptation de nos conditions."
    )


@app.route('/legal')
def legal():
    """Mentions légales."""
    return render_placeholder_page(
        title="Mentions légales",
        content="Cette page sera bientôt disponible. Informations légales de l'entreprise Indpns."
    )


@app.route('/health')
def health():
    """Health check endpoint pour les plateformes de déploiement."""
    return jsonify({
        'status': 'ok',
        'service': 'indpns-landing',
        'timestamp': datetime.utcnow().isoformat() + 'Z',
        'version': '1.0.0'
    })


# ============================================================
# FAVICON & ASSETS STATIQUES
# ============================================================

@app.route('/favicon.ico')
def favicon():
    """Favicon."""
    return send_from_directory(
        os.path.join(app.root_path, 'static'),
        'favicon.ico',
        mimetype='image/vnd.microsoft.icon'
    )


@app.route('/robots.txt')
def robots():
    """Robots.txt."""
    return """User-agent: *
Allow: /
Sitemap: https://indpns.com/sitemap.xml
""", 200, {'Content-Type': 'text/plain'}


@app.route('/sitemap.xml')
def sitemap():
    """Sitemap XML."""
    return """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
    <url>
        <loc>https://indpns.com/</loc>
        <changefreq>weekly</changefreq>
        <priority>1.0</priority>
    </url>
</urlset>""", 200, {'Content-Type': 'application/xml'}


# ============================================================
# HELPERS
# ============================================================

def get_client_ip():
    """Récupère l'IP du client (compatible proxy)."""
    from flask import request
    if request.headers.get('X-Forwarded-For'):
        return request.headers.get('X-Forwarded-For').split(',')[0].strip()
    return request.remote_addr or 'unknown'


def render_placeholder_page(title, content):
    """Génère une page placeholder simple."""
    html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{title} — Indpns</title>
<link rel="icon" type="image/png" href="/static/favicon.png">
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#0B1F35;color:#fff;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}}
.card{{max-width:640px;text-align:center;padding:60px 40px;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.1);border-radius:20px}}
.logo{{font-size:2rem;font-weight:900;letter-spacing:-.02em;color:#fff;margin-bottom:8px}}
.logo-tag{{font-size:.7rem;font-weight:600;letter-spacing:.14em;text-transform:uppercase;color:#00A4EF;margin-bottom:40px}}
h1{{font-size:1.8rem;margin-bottom:20px;letter-spacing:-.02em}}
p{{color:rgba(255,255,255,.7);line-height:1.7;margin-bottom:32px;font-size:1rem}}
a{{display:inline-block;padding:12px 24px;background:#00A4EF;color:#fff;text-decoration:none;border-radius:8px;font-weight:600;transition:all .2s}}
a:hover{{background:#0090D4;transform:translateY(-2px)}}
</style>
</head>
<body>
<div class="card">
<div class="logo">INDPNS</div>
<div class="logo-tag">Technology</div>
<h1>{title}</h1>
<p>{content}</p>
<a href="/">Retour à l'accueil</a>
</div>
</body>
</html>"""
    return html


# ============================================================
# GESTION DES ERREURS
# ============================================================

@app.errorhandler(404)
def not_found(e):
    logger.warning(f"404 — Page non trouvée: {get_client_ip()}")
    return render_placeholder_page(
        title="Page introuvable",
        content="La page que vous cherchez n'existe pas ou a été déplacée."
    ), 404


@app.errorhandler(500)
def server_error(e):
    logger.error(f"500 — Erreur interne: {e}")
    return render_placeholder_page(
        title="Erreur serveur",
        content="Une erreur est survenue. Veuillez réessayer dans quelques instants."
    ), 500


# ============================================================
# DÉMARRAGE
# ============================================================

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    debug = os.environ.get('FLASK_ENV', 'production') == 'development'

    logger.info("=" * 60)
    logger.info("🚀 INDPNS — Landing Page Server")
    logger.info("=" * 60)
    logger.info(f"📡 Écoute sur le port {port}")
    logger.info(f"🐛 Mode debug: {debug}")
    logger.info(f"🌐 URL locale: http://localhost:{port}")
    logger.info("=" * 60)

    app.run(host='0.0.0.0', port=port, debug=debug)
