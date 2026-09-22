# ============================================================
# INDPNS — Landing Page Dockerfile
# ============================================================
# Image Python 3.11 ultra-légère
FROM python:3.11-slim

# Variables d'environnement
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=5000 \
    FLASK_ENV=production

# Métadonnées
LABEL maintainer="Indpns <contact@indpns.com>" \
      description="Indpns Landing Page — corporate website" \
      version="1.0.0"

# Répertoire de travail
WORKDIR /app

# Installation des dépendances système
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Installation des dépendances Python
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copie des fichiers de l'application
COPY app.py .
COPY templates/ ./templates/
COPY static/ ./static/

# Créer un utilisateur non-root pour la sécurité
RUN useradd --create-home --shell /bin/bash indpns && \
    chown -R indpns:indpns /app
USER indpns

# Exposer le port
EXPOSE 5000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:5000/health || exit 1

# Commande de démarrage (gunicorn en production)
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "--threads", "4", "--timeout", "60", "--access-logfile", "-", "--error-logfile", "-", "app:app"]
