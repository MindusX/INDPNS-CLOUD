"""
app.py — Indpns Platform Server

Serveur Flask qui sert l'ensemble de la plateforme Indpns :
- Landing page d'accueil
- Pages corporate (About, Case Study, Press, Careers)
- Blog Insights (index + articles)
- Pages légales (Mentions, CGU, Privacy)
- Status page (uptime des services)
- Fichiers statiques (favicon, robots.txt, sitemap.xml)
- Health check pour le déploiement

Routes :
    GET /                              → Landing page principale
    GET /about                         → À propos d'Indpns
    GET /case-study/mindus-forge       → Case Study Mindus Forge
    GET /press                         → Press & Brand Kit
    GET /careers                       → Careers — Rejoindre Indpns
    GET /insights                      → Blog Index
    GET /insights/<slug>               → Article individuel (dynamique)
    GET /legal                         → Mentions légales + CGU + Confidentialité
    GET /privacy                       → Redirect → /legal#confidentialite
    GET /terms                         → Redirect → /legal#cgu
    GET /status                        → Status page (uptime des services)
    GET /health                        → Health check JSON
    GET /favicon.ico                   → Favicon
    GET /robots.txt                    → Robots.txt
    GET /sitemap.xml                   → Sitemap XML complet
"""

import os
import logging
from datetime import datetime
from flask import (
    Flask,
    render_template,
    send_from_directory,
    jsonify,
    redirect,
    request,
)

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
app = Flask(
    __name__,
    static_folder='static',
    template_folder='templates',
)

# Configuration
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'indpns-secret-key-change-me')
app.config['JSON_AS_ASCII'] = False
app.config['JSONIFY_PRETTYPRINT_REGULAR'] = False

# Domaine canonique (utilisé pour le sitemap et les URLs absolues)
app.config['CANONICAL_DOMAIN'] = os.environ.get('CANONICAL_DOMAIN', 'https://indpns.com')

# Version de l'application (pour health check)
APP_VERSION = '1.0.0'


# ============================================================
# HELPERS
# ============================================================

def get_client_ip():
    """Récupère l'IP du client (compatible proxy/CDN)."""
    if request.headers.get('X-Forwarded-For'):
        return request.headers.get('X-Forwarded-For').split(',')[0].strip()
    if request.headers.get('X-Real-IP'):
        return request.headers.get('X-Real-IP').strip()
    return request.remote_addr or 'unknown'


def log_visit(page_name):
    """Log une visite de page avec l'IP du client."""
    logger.info(f"📍 {page_name} — IP: {get_client_ip()} — UA: {request.headers.get('User-Agent', 'unknown')[:80]}")


def render_placeholder_page(title, content, status_code=200):
    """Génère une page placeholder simple (utilisée pour les erreurs)."""
    html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{title} — Indpns</title>
<link rel="icon" type="image/png" href="/static/favicon.png">
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#0a0a0a;color:#fff;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}}
.card{{max-width:640px;text-align:center;padding:60px 40px;background:rgba(255,255,255,.03);border:1px solid rgba(255,255,255,.08);border-radius:0}}
.logo{{font-size:2rem;font-weight:900;letter-spacing:-.04em;color:#fff;margin-bottom:8px}}
.logo-tag{{font-size:.7rem;font-weight:600;letter-spacing:.2em;text-transform:uppercase;color:#00A4EF;margin-bottom:40px}}
h1{{font-size:1.8rem;margin-bottom:20px;letter-spacing:-.02em}}
p{{color:rgba(255,255,255,.7);line-height:1.7;margin-bottom:32px;font-size:1rem}}
a{{display:inline-block;padding:14px 28px;background:#fff;color:#0a0a0a;text-decoration:none;border-radius:8px;font-weight:600;transition:all .2s;font-size:.95rem;letter-spacing:-.01em}}
a:hover{{background:#00A4EF;color:#fff;transform:translateY(-2px)}}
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
    return html, status_code


# ============================================================
# ROUTES PRINCIPALES
# ============================================================

@app.route('/')
def index():
    """Landing page principale d'Indpns."""
    log_visit("Landing page")
    return render_template('index.html')


@app.route('/about')
def about():
    """Page À propos d'Indpns."""
    log_visit("About")
    return render_template('about.html')


@app.route('/case-study/mindus-forge')
def case_study_mindus():
    """Case Study de Mindus Forge."""
    log_visit("Case Study Mindus Forge")
    return render_template('case-study-mindus.html')


@app.route('/press')
def press():
    """Page Press & Brand Kit."""
    log_visit("Press")
    return render_template('press.html')


@app.route('/careers')
def careers():
    """Page Careers — Rejoindre Indpns."""
    log_visit("Careers")
    return render_template('careers.html')


@app.route('/insights')
def insights():
    """Page Blog Index — Insights."""
    log_visit("Insights (Index)")
    return render_template('insights.html')


@app.route('/insights/<slug>')
def insights_article(slug):
    """
    Page d'article individuel.
    
    ⚠️ Le contenu est actuellement statique dans le template.
    Pour rendre cette route dynamique, il faudra :
    1. Stocker les articles en DB (table 'articles')
    2. Charger l'article par slug dans cette fonction
    3. Passer les données au template via render_template(..., article=article)
    4. Ajouter un 404 si le slug n'existe pas
    """
    log_visit(f"Insights (Article: {slug})")
    # TODO: charger l'article depuis la DB via le slug
    # Pour l'instant, on rend le template générique
    return render_template('insights-article.html', slug=slug)


@app.route('/legal')
def legal():
    """Page Mentions légales + CGU + Confidentialité."""
    log_visit("Legal")
    return render_template('legal.html')


@app.route('/privacy')
def privacy():
    """Redirection vers la politique de confidentialité."""
    log_visit("Privacy (redirect)")
    return redirect('/legal#confidentialite', code=301)


@app.route('/terms')
def terms():
    """Redirection vers les CGU."""
    log_visit("Terms (redirect)")
    return redirect('/legal#cgu', code=301)


@app.route('/status')
def status():
    """Page Status — État des services Indpns."""
    log_visit("Status")
    return render_template('status.html')


# ============================================================
# HEALTH CHECK
# ============================================================

@app.route('/health')
def health():
    """Health check endpoint pour les plateformes de déploiement."""
    return jsonify({
        'status': 'ok',
        'service': 'indpns-platform',
        'timestamp': datetime.utcnow().isoformat() + 'Z',
        'version': APP_VERSION,
        'pages_available': [
            '/',
            '/about',
            '/case-study/mindus-forge',
            '/press',
            '/careers',
            '/insights',
            '/insights/<slug>',
            '/legal',
            '/status',
        ]
    })


# ============================================================
# FAVICON & ASSETS STATIQUES
# ============================================================

@app.route('/favicon.ico')
def favicon():
    """Favicon (fallback si non trouvé dans static/)."""
    try:
        return send_from_directory(
            os.path.join(app.root_path, 'static'),
            'favicon.ico',
            mimetype='image/vnd.microsoft.icon'
        )
    except Exception:
        # Fallback : si le favicon n'existe pas, on renvoie un 404
        return '', 404


@app.route('/robots.txt')
def robots():
    """Robots.txt — autorise tout le monde + indique le sitemap."""
    canonical = app.config['CANONICAL_DOMAIN']
    content = f"""User-agent: *
Allow: /

# Sitemap
Sitemap: {canonical}/sitemap.xml

# Pages désactivées
Disallow: /admin
Disallow: /api/internal
"""
    return content, 200, {'Content-Type': 'text/plain; charset=utf-8'}


@app.route('/sitemap.xml')
def sitemap():
    """Sitemap XML complet avec toutes les pages publiques."""
    canonical = app.config['CANONICAL_DOMAIN']
    today = datetime.utcnow().strftime('%Y-%m-%d')
    
    # Liste de toutes les pages publiques avec leurs priorités
    pages = [
        {'loc': '/', 'changefreq': 'weekly', 'priority': '1.0'},
        {'loc': '/about', 'changefreq': 'monthly', 'priority': '0.9'},
        {'loc': '/case-study/mindus-forge', 'changefreq': 'monthly', 'priority': '0.9'},
        {'loc': '/press', 'changefreq': 'monthly', 'priority': '0.7'},
        {'loc': '/careers', 'changefreq': 'weekly', 'priority': '0.8'},
        {'loc': '/insights', 'changefreq': 'weekly', 'priority': '0.9'},
        {'loc': '/legal', 'changefreq': 'yearly', 'priority': '0.5'},
        {'loc': '/status', 'changefreq': 'daily', 'priority': '0.7'},
    ]
    
    urls = []
    for page in pages:
        urls.append(f"""    <url>
        <loc>{canonical}{page['loc']}</loc>
        <lastmod>{today}</lastmod>
        <changefreq>{page['changefreq']}</changefreq>
        <priority>{page['priority']}</priority>
    </url>""")
    
    content = f"""<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
{chr(10).join(urls)}
</urlset>"""
    
    return content, 200, {'Content-Type': 'application/xml; charset=utf-8'}


# ============================================================
# GESTION DES ERREURS
# ============================================================

@app.errorhandler(404)
def not_found(e):
    logger.warning(f"404 — Page non trouvée: {request.path} — IP: {get_client_ip()}")
    return render_placeholder_page(
        title="Page introuvable",
        content="La page que vous cherchez n'existe pas ou a été déplacée.",
        status_code=404
    )


@app.errorhandler(500)
def server_error(e):
    logger.error(f"500 — Erreur interne: {e} — IP: {get_client_ip()}")
    return render_placeholder_page(
        title="Erreur serveur",
        content="Une erreur est survenue. Veuillez réessayer dans quelques instants.",
        status_code=500
    )


@app.errorhandler(403)
def forbidden(e):
    logger.warning(f"403 — Accès interdit: {request.path} — IP: {get_client_ip()}")
    return render_placeholder_page(
        title="Accès interdit",
        content="Vous n'avez pas les permissions pour accéder à cette page.",
        status_code=403
    )


# ============================================================
# DÉMARRAGE
# ============================================================

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    debug = os.environ.get('FLASK_ENV', 'production') == 'development'

    logger.info("=" * 70)
    logger.info("🚀 INDPNS — Platform Server")
    logger.info("=" * 70)
    logger.info(f"📡 Écoute sur le port {port}")
    logger.info(f"🐛 Mode debug: {debug}")
    logger.info(f"🌐 URL locale: http://localhost:{port}")
    logger.info(f"📦 Version: {APP_VERSION}")
    logger.info(f"🔗 Domaine canonique: {app.config['CANONICAL_DOMAIN']}")
    logger.info("-" * 70)
    logger.info("📍 Routes disponibles :")
    logger.info("   /                          → Landing page")
    logger.info("   /about                     → À propos")
    logger.info("   /case-study/mindus-forge   → Case Study")
    logger.info("   /press                     → Press & Brand Kit")
    logger.info("   /careers                   → Careers")
    logger.info("   /insights                  → Blog Index")
    logger.info("   /insights/<slug>           → Article (dynamique)")
    logger.info("   /legal                     → Mentions + CGU + Privacy")
    logger.info("   /privacy                   → Redirect → /legal#confidentialite")
    logger.info("   /terms                     → Redirect → /legal#cgu")
    logger.info("   /status                    → Status page")
    logger.info("   /health                    → Health check JSON")
    logger.info("   /favicon.ico               → Favicon")
    logger.info("   /robots.txt                → Robots.txt")
    logger.info("   /sitemap.xml               → Sitemap XML")
    logger.info("=" * 70)

    app.run(host='0.0.0.0', port=port, debug=debug)
