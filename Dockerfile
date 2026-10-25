# =============================================================================
# INDPNS AUTH — DOCKERFILE (PRODUCTION)
# =============================================================================
# Fichier : Dockerfile
# Rôle    : Image Docker pour la production (Render, VPS, etc.)
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# CONSTRUCTION :
#   docker build -t indpns-auth:latest .
#
# LANCEMENT :
#   docker run -p 5000:5000 --env-file .env indpns-auth:latest
#
# UTILISATION AVEC GUNICORN :
#   CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "--threads", "4", "wsgi:app"]
#
# =============================================================================


# =============================================================================
# ÉTAPE 1 : IMAGE DE BASE
# =============================================================================

# Python 3.11-slim (image légère, ~120 Mo vs ~900 Mo pour python:3.11)
FROM python:3.11-slim AS base


# =============================================================================
# ÉTAPE 2 : MÉTADONNÉES
# =============================================================================

LABEL maintainer="MindusX / Indpns <dev@indpns.com>"
LABEL description="Indpns Auth — Service d'authentification central de l'écosystème Indpns"
LABEL version="1.0"
LABEL org.opencontainers.image.source="https://github.com/indpns/auth"
LABEL org.opencontainers.image.licenses="Proprietary"


# =============================================================================
# ÉTAPE 3 : VARIABLES D'ENVIRONNEMENT
# =============================================================================

# Python : pas de bufferisation stdout/stderr (logs en temps réel)
ENV PYTHONUNBUFFERED=1

# Python : pas de génération de .pyc (gain de place)
ENV PYTHONDONTWRITEBYTECODE=1

# Python : encodage UTF-8 par défaut
ENV PYTHONIOENCODING=UTF-8

# Pip : pas de cache (gain de place dans l'image)
ENV PIP_NO_CACHE_DIR=1
ENV PIP_DISABLE_PIP_VERSION_CHECK=1

# Flask
ENV FLASK_APP=wsgi.py
ENV FLASK_ENV=production

# Gunicorn
ENV PORT=5000
ENV GUNICORN_WORKERS=2
ENV GUNICORN_THREADS=4
ENV GUNICORN_TIMEOUT=60
ENV GUNICORN_LOG_LEVEL=info


# =============================================================================
# ÉTAPE 4 : DÉPENDANCES SYSTÈME
# =============================================================================

# libpq-dev : requis par psycopg2 (même en binaire, certaines libs système)
# gcc       : requis pour compiler certaines dépendances Python (bcrypt, cffi)
# curl      : requis pour le healthcheck Docker
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libpq-dev \
    curl \
    && rm -rf /var/lib/apt/lists/* \
    && apt-get clean


# =============================================================================
# ÉTAPE 5 : RÉPERTOIRE DE TRAVAIL
# =============================================================================

WORKDIR /app


# =============================================================================
# ÉTAPE 6 : INSTALLATION DES DÉPENDANCES PYTHON
# =============================================================================

# Copie uniquement requirements.txt d'abord (cache Docker optimisé)
COPY requirements.txt .

# Installation des dépendances Python
RUN pip install --upgrade pip setuptools wheel \
    && pip install --no-cache-dir -r requirements.txt


# =============================================================================
# ÉTAPE 7 : COPIE DU CODE SOURCE
# =============================================================================

# Copie TOUT le code (sauf ce qui est dans .dockerignore)
COPY . .


# =============================================================================
# ÉTAPE 8 : CRÉATION DES DOSSIERS NÉCESSAIRES
# =============================================================================

# Dossier logs (utilisé en dev, mais créé pour éviter les erreurs)
RUN mkdir -p /app/logs && chmod 755 /app/logs


# =============================================================================
# ÉTAPE 9 : UTILISATEUR NON-ROOT (SÉCURITÉ)
# =============================================================================

# Créer un utilisateur non-privilégié
RUN groupadd -r indpns && useradd -r -g indpns -d /app -s /sbin/nologin indpns \
    && chown -R indpns:indpns /app

USER indpns


# =============================================================================
# ÉTAPE 10 : EXPOSITION DU PORT
# =============================================================================

EXPOSE 5000


# =============================================================================
# ÉTAPE 11 : HEALTHCHECK
# =============================================================================

# Vérifie toutes les 30s que /internal/health répond 200
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD curl -f http://localhost:5000/internal/health || exit 1


# =============================================================================
# ÉTAPE 12 : COMMANDE DE DÉMARRAGE
# =============================================================================

# Gunicorn : 2 workers × 4 threads = 8 requêtes simultanées
# --access-logfile - : logs d'accès vers stdout
# --error-logfile -  : logs d'erreur vers stdout
# --log-level info   : niveau de log
# --timeout 60       : timeout par requête (60s)
# --graceful-timeout 30 : délai d'arrêt gracieux
# --keep-alive 5     : keep-alive HTTP (5s)
CMD ["sh", "-c", "gunicorn \
    --bind 0.0.0.0:${PORT} \
    --workers ${GUNICORN_WORKERS} \
    --threads ${GUNICORN_THREADS} \
    --timeout ${GUNICORN_TIMEOUT} \
    --graceful-timeout 30 \
    --keep-alive 5 \
    --access-logfile - \
    --error-logfile - \
    --log-level ${GUNICORN_LOG_LEVEL} \
    wsgi:app"]
