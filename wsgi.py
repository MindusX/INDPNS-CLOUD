# =============================================================================
# INDPNS AUTH — POINT D'ENTRÉE WSGI
# =============================================================================
# Fichier : wsgi.py
# Rôle    : Point d'entrée WSGI pour Gunicorn (production) et dev
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier est appelé par Gunicorn via :
#   gunicorn --bind 0.0.0.0:10000 --workers 2 --threads 4 wsgi:app
#
# Gunicorn cherche l'attribut `app` au niveau module.
# On crée donc `app = create_app()` au chargement du module.
#
# UTILISATION :
#   - En production (Render) : appelé par Gunicorn via `wsgi:app`
#   - En développement        : `python wsgi.py` démarre le serveur Flask
#
# =============================================================================

import os
import sys

# -----------------------------------------------------------------------------
# AJOUT DU RÉPERTOIRE COURANT AU PYTHONPATH
# -----------------------------------------------------------------------------
# Nécessaire pour que Python trouve les modules à la racine du projet
# (app.py, config.py, extensions.py, etc.) même si wsgi.py est appelé
# depuis un autre répertoire.
# -----------------------------------------------------------------------------

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


# =============================================================================
# IMPORT DE LA FACTORY
# =============================================================================
# `create_app` est la fonction factory définie dans app.py.
# Elle crée et configure l'instance Flask complète.
# =============================================================================

from app import create_app


# =============================================================================
# CRÉATION DE L'APPLICATION
# =============================================================================
# config_name=None → lit la variable d'environnement FLASK_ENV.
#   - Sur Render : FLASK_ENV=production
#   - En local    : FLASK_ENV=development (via .env)
# =============================================================================

app = create_app()


# =============================================================================
# POINT D'ENTRÉE DIRECT (développement uniquement)
# =============================================================================
# En production, Gunicorn importe `wsgi:app` et ne passe JAMAIS par ce bloc.
# En développement, `python wsgi.py` lance le serveur Flask de dev.
# =============================================================================

if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    debug = app.config.get("DEBUG", False)

    app.run(
        host="0.0.0.0",
        port=port,
        debug=debug,
        use_reloader=debug,
    )
