#!/usr/bin/env python
# =============================================================================
# INDPNS AUTH — SCRIPT D'INITIALISATION DE LA BASE DE DONNÉES
# =============================================================================
# Fichier : script_init_db.py
# Rôle    : Créer les tables + la première SigningKey dans la DB
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# UTILISATION :
#
#   # En local (docker-compose)
#   docker-compose exec app python script_init_db.py
#
#   # Directement (si DATABASE_URL pointe vers Neon)
#   python script_init_db.py
#
#   # Avec options
#   python script_init_db.py --drop-existing   # ⚠️ DANGEREUX : supprime tout
#   python script_init_db.py --skip-signing-key
#   python script_init_db.py --verbose
#
# CE QUE FAIT CE SCRIPT :
#
#   1. Charge l'application Flask + configuration
#   2. Vérifie la connexion à la base (Neon ou local)
#   3. Crée toutes les tables (via db.create_all)
#   4. Crée la première SigningKey (RS256) si aucune n'existe
#   5. Affiche un récapitulatif complet
#
# SPÉCIFIQUE NEON :
#   - Détecte automatiquement si DATABASE_URL pointe vers Neon
#   - Vérifie que sslmode=require est présent
#   - Affiche un message d'information sur Neon
#
# =============================================================================

import argparse
import os
import sys
from datetime import datetime

# Ajoute le dossier courant au PYTHONPATH
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


# =============================================================================
# IMPORTS DE L'APPLICATION
# =============================================================================

from app import create_app
from extensions import db
import models  # ← CRITIQUE : force l'enregistrement de tous les modèles


# =============================================================================
# COULEURS ANSI POUR LE TERMINAL
# =============================================================================

class Color:
    """Codes ANSI pour l'affichage coloré."""
    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    GRAY = "\033[90m"


def print_header(text: str) -> None:
    """Affiche un header formaté."""
    print(f"\n{Color.BOLD}{Color.CYAN}{'=' * 70}{Color.RESET}")
    print(f"{Color.BOLD}{Color.CYAN}{text.center(70)}{Color.RESET}")
    print(f"{Color.BOLD}{Color.CYAN}{'=' * 70}{Color.RESET}\n")


def print_success(text: str) -> None:
    """Affiche un message de succès."""
    print(f"{Color.GREEN}✅ {text}{Color.RESET}")


def print_error(text: str) -> None:
    """Affiche un message d'erreur."""
    print(f"{Color.RED}❌ {text}{Color.RESET}")


def print_warning(text: str) -> None:
    """Affiche un avertissement."""
    print(f"{Color.YELLOW}⚠️  {text}{Color.RESET}")


def print_info(text: str) -> None:
    """Affiche une information."""
    print(f"{Color.BLUE}ℹ️  {text}{Color.RESET}")


def print_step(number: int, text: str) -> None:
    """Affiche une étape."""
    print(f"\n{Color.BOLD}{Color.MAGENTA}[Étape {number}]{Color.RESET} {text}")


# =============================================================================
# DÉTECTION DE NEON
# =============================================================================

def is_neon_database(database_url: str) -> bool:
    """
    Détecte si l'URL pointe vers une base Neon.

    Neon utilise des hosts comme :
      - ep-xxx-xxx.eu-central-1.aws.neon.tech
      - ep-xxx-xxx.us-east-1.aws.neon.tech
      - etc.

    Args:
        database_url: URL de la base.

    Returns:
        True si Neon, False sinon.
    """
    if not database_url:
        return False
    return ".neon.tech" in database_url.lower()


def check_neon_ssl(database_url: str) -> bool:
    """
    Vérifie que Neon a bien sslmode=require dans l'URL.

    Neon EXIGE SSL. Sans sslmode=require, la connexion échoue.

    Args:
        database_url: URL de la base.

    Returns:
        True si sslmode=require est présent, False sinon.
    """
    if not database_url:
        return False
    return "sslmode=require" in database_url.lower()


def mask_database_url(database_url: str) -> str:
    """
    Masque le mot de passe dans l'URL pour l'affichage.

    Args:
        database_url: URL complète.

    Returns:
        URL avec mot de passe masqué.
    """
    if not database_url:
        return "(vide)"

    try:
        import re
        # Masque le mot de passe : user:password@host → user:***@host
        masked = re.sub(
            r"://([^:]+):([^@]+)@",
            lambda m: f"://{m.group(1)}:***@",
            database_url,
        )
        return masked
    except Exception:
        return "(URL masquée)"


# =============================================================================
# VÉRIFICATION DE LA CONNEXION
# =============================================================================

def test_connection(app) -> bool:
    """
    Teste la connexion à la base de données.

    Args:
        app: L'application Flask.

    Returns:
        True si la connexion réussit, False sinon.
    """
    from sqlalchemy import text

    try:
        with app.app_context():
            result = db.session.execute(text("SELECT 1")).scalar()
            if result == 1:
                return True
        return False
    except Exception as e:
        print_error(f"Erreur de connexion : {e}")
        return False


def get_database_info(app) -> dict:
    """
    Récupère les informations de la base.

    Args:
        app: L'application Flask.

    Returns:
        Dictionnaire avec les infos (version, current_db, etc.).
    """
    from sqlalchemy import text

    info = {
        "version": None,
        "current_database": None,
        "current_user": None,
        "is_neon": False,
    }

    try:
        with app.app_context():
            # Version PostgreSQL
            version = db.session.execute(text("SELECT version()")).scalar()
            info["version"] = version

            # Base courante
            current_db = db.session.execute(
                text("SELECT current_database()")
            ).scalar()
            info["current_database"] = current_db

            # User courant
            current_user = db.session.execute(
                text("SELECT current_user")
            ).scalar()
            info["current_user"] = current_user

            # Détection Neon
            db_url = app.config.get("SQLALCHEMY_DATABASE_URI", "")
            info["is_neon"] = is_neon_database(db_url)

    except Exception as e:
        print_warning(f"Impossible de récupérer les infos DB : {e}")

    return info


# =============================================================================
# CRÉATION DES TABLES
# =============================================================================

def create_tables(app, verbose: bool = False) -> bool:
    """
    Crée toutes les tables dans la base.

    Args:
        app: L'application Flask.
        verbose: Affiche les détails.

    Returns:
        True si succès, False sinon.
    """
    try:
        with app.app_context():
            # Liste les tables AVANT création
            from sqlalchemy import inspect
            inspector = inspect(db.engine)
            tables_before = set(inspector.get_table_names())

            # Crée toutes les tables
            db.create_all()

            # Liste les tables APRÈS création
            inspector = inspect(db.engine)
            tables_after = set(inspector.get_table_names())

            # Tables créées
            created = tables_after - tables_before

            if verbose:
                print_info(f"Tables existantes avant : {len(tables_before)}")
                print_info(f"Tables existantes après : {len(tables_after)}")

                if created:
                    print_success(f"Tables créées ({len(created)}) :")
                    for table in sorted(created):
                        print(f"   {Color.GRAY}→{Color.RESET} {table}")
                else:
                    print_info("Aucune nouvelle table (toutes existaient déjà).")

            return True

    except Exception as e:
        print_error(f"Erreur lors de la création des tables : {e}")
        if verbose:
            import traceback
            traceback.print_exc()
        return False


def drop_all_tables(app) -> bool:
    """
    Supprime TOUTES les tables (⚠️ DANGEREUX).

    Args:
        app: L'application Flask.

    Returns:
        True si succès, False sinon.
    """
    try:
        with app.app_context():
            db.drop_all()
            return True
    except Exception as e:
        print_error(f"Erreur lors de la suppression des tables : {e}")
        return False


# =============================================================================
# CRÉATION DE LA SIGNING KEY
# =============================================================================

def create_first_signing_key(app, verbose: bool = False) -> bool:
    """
    Crée la première SigningKey (RS256) si aucune n'existe.

    Args:
        app: L'application Flask.
        verbose: Affiche les détails.

    Returns:
        True si succès, False sinon.
    """
    try:
        with app.app_context():
            from models_admin import SigningKey

            # Vérifie si une clé active existe déjà
            existing = SigningKey.get_active()

            if existing:
                print_info(f"SigningKey active déjà présente : {existing.kid}")
                return True

            # Génère une nouvelle clé
            algorithm = app.config.get("SIGNING_KEY_ALGORITHM", "RS256")
            key_size = app.config.get("SIGNING_KEY_SIZE", 2048)

            if verbose:
                print_info(f"Génération d'une clé {algorithm} ({key_size} bits)...")

            # Rotation = désactive + crée + active
            new_key = SigningKey.rotate(
                algorithm=algorithm,
                key_size=key_size,
            )

            print_success(f"SigningKey créée : {new_key.kid}")
            if verbose:
                print_info(f"Algorithme : {new_key.algorithm}")
                print_info(f"Active : {new_key.is_active}")

            return True

    except Exception as e:
        print_error(f"Erreur lors de la création de la SigningKey : {e}")
        if verbose:
            import traceback
            traceback.print_exc()
        return False


# =============================================================================
# AFFICHAGE DU RÉCAPITULATIF
# =============================================================================

def print_summary(app, verbose: bool = False) -> None:
    """
    Affiche un récapitulatif complet de l'état de la base.

    Args:
        app: L'application Flask.
        verbose: Affiche plus de détails.
    """
    from sqlalchemy import inspect

    print_header("RÉCAPITULATIF")

    with app.app_context():
        # Liste des tables
        inspector = inspect(db.engine)
        tables = sorted(inspector.get_table_names())

        print(f"{Color.BOLD}Tables en base ({len(tables)}) :{Color.RESET}")
        for table in tables:
            print(f"   {Color.GREEN}✓{Color.RESET} {table}")

        # Compte des enregistrements
        if verbose:
            print(f"\n{Color.BOLD}Nombre d'enregistrements :{Color.RESET}")

            from sqlalchemy import text
            for table in tables:
                try:
                    count = db.session.execute(
                        text(f"SELECT COUNT(*) FROM {table}")
                    ).scalar()
                    print(f"   {Color.GRAY}{table.ljust(30)}{Color.RESET} : {count}")
                except Exception:
                    print(f"   {Color.GRAY}{table.ljust(30)}{Color.RESET} : (erreur)")

        # Signing keys
        from models_admin import SigningKey
        active_key = SigningKey.get_active()
        all_keys = SigningKey.get_all_public_keys()

        print(f"\n{Color.BOLD}Signing Keys :{Color.RESET}")
        print(f"   Total           : {len(all_keys)}")
        if active_key:
            print(f"   Active (kid)    : {Color.GREEN}{active_key.kid}{Color.RESET}")
            print(f"   Algorithme      : {active_key.algorithm}")
        else:
            print(f"   Active          : {Color.RED}AUCUNE{Color.RESET}")


# =============================================================================
# FONCTION PRINCIPALE
# =============================================================================

def main():
    """Fonction principale du script."""

    # -------------------------------------------------------------------------
    # Parse les arguments
    # -------------------------------------------------------------------------

    parser = argparse.ArgumentParser(
        description="Initialise la base de données Indpns Auth",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples :
  python script_init_db.py                    # Création standard
  python script_init_db.py --verbose          # Avec détails
  python script_init_db.py --drop-existing    # ⚠️ Supprime tout d'abord
  python script_init_db.py --skip-signing-key # Ne crée pas de SigningKey
        """,
    )

    parser.add_argument(
        "--drop-existing",
        action="store_true",
        help="⚠️ Supprime TOUTES les tables avant de les recréer",
    )
    parser.add_argument(
        "--skip-signing-key",
        action="store_true",
        help="Ne crée pas la SigningKey initiale",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Affiche les détails",
    )

    args = parser.parse_args()

    # -------------------------------------------------------------------------
    # Header
    # -------------------------------------------------------------------------

    print_header("INDPNS AUTH — INITIALISATION DE LA BASE")

    # -------------------------------------------------------------------------
    # Étape 1 : Chargement de l'application
    # -------------------------------------------------------------------------

    print_step(1, "Chargement de l'application Flask...")

    try:
        app = create_app()
        print_success(f"Application chargée (environment={app.config.get('ENVIRONMENT')})")
    except Exception as e:
        print_error(f"Impossible de charger l'application : {e}")
        sys.exit(1)

    # -------------------------------------------------------------------------
    # Étape 2 : Vérification de la configuration DB
    # -------------------------------------------------------------------------

    print_step(2, "Vérification de la configuration de la base...")

    db_url = app.config.get("SQLALCHEMY_DATABASE_URI", "")

    if not db_url:
        print_error("DATABASE_URL n'est pas définie !")
        print_info("Ajoutez DATABASE_URL dans votre fichier .env")
        print_info("Exemple Neon :")
        print(
            f"   {Color.GRAY}DATABASE_URL=postgresql://user:pass@ep-xxx.neon.tech/db?sslmode=require{Color.RESET}"
        )
        sys.exit(1)

    # Masque le mot de passe pour l'affichage
    print_info(f"URL DB : {mask_database_url(db_url)}")

    # Détection Neon
    if is_neon_database(db_url):
        print_success("Base Neon détectée 🌟")

        if not check_neon_ssl(db_url):
            print_warning(
                "Neon EXIGE sslmode=require dans l'URL ! "
                "Ajoutez '?sslmode=require' à la fin de DATABASE_URL."
            )
            print_info(
                f"Exemple : {Color.GRAY}postgresql://user:pass@ep-xxx.neon.tech/db?sslmode=require{Color.RESET}"
            )
    else:
        print_info("Base locale ou autre (non-Neon)")

    # -------------------------------------------------------------------------
    # Étape 3 : Test de connexion
    # -------------------------------------------------------------------------

    print_step(3, "Test de connexion à la base...")

    if not test_connection(app):
        print_error("Impossible de se connecter à la base !")
        print_info("Vérifiez :")
        print_info("  1. DATABASE_URL dans .env")
        print_info("  2. Que la base Neon est bien démarrée (pas en pause)")
        print_info("  3. Que votre IP est autorisée (Neon : tous les IPs par défaut)")
        sys.exit(1)

    print_success("Connexion réussie")

    # Récupère les infos DB
    db_info = get_database_info(app)

    if args.verbose:
        print_info(f"PostgreSQL : {db_info.get('version', 'inconnu')[:60]}...")
        print_info(f"Base courante : {db_info.get('current_database')}")
        print_info(f"User courant : {db_info.get('current_user')}")

    # -------------------------------------------------------------------------
    # Étape 4 : Drop existing (si demandé)
    # -------------------------------------------------------------------------

    if args.drop_existing:
        print_step(4, "⚠️  Suppression de TOUTES les tables...")

        confirm = input(
            f"{Color.RED}Êtes-vous VRAIMENT sûr ? Tapez 'OUI' pour confirmer : {Color.RESET}"
        )

        if confirm.strip().upper() != "OUI":
            print_info("Opération annulée.")
            sys.exit(0)

        if not drop_all_tables(app):
            sys.exit(1)

        print_success("Toutes les tables supprimées.")

    # -------------------------------------------------------------------------
    # Étape 5 : Création des tables
    # -------------------------------------------------------------------------

    print_step(5, "Création des tables...")

    if not create_tables(app, verbose=args.verbose):
        sys.exit(1)

    print_success("Tables créées/vérifiées avec succès.")

    # -------------------------------------------------------------------------
    # Étape 6 : Création de la SigningKey
    # -------------------------------------------------------------------------

    if not args.skip_signing_key:
        print_step(6, "Création de la SigningKey initiale...")

        if not create_first_signing_key(app, verbose=args.verbose):
            print_warning("SigningKey non créée. Relancez le script ou créez-la manuellement.")
    else:
        print_step(6, "Création de la SigningKey (ignorée via --skip-signing-key)")

    # -------------------------------------------------------------------------
    # Récapitulatif
    # -------------------------------------------------------------------------

    print_summary(app, verbose=args.verbose)

    # -------------------------------------------------------------------------
    # Message de fin
    # -------------------------------------------------------------------------

    print_header("INITIALISATION TERMINÉE")

    print_success("La base de données est prête !")
    print()
    print(f"{Color.BOLD}Prochaines étapes :{Color.RESET}")
    print(f"  1. Créer un admin : {Color.CYAN}python script_create_admin.py{Color.RESET}")
    print(f"  2. Créer un client OAuth : {Color.CYAN}python script_create_client.py{Color.RESET}")
    print(f"  3. Démarrer l'app : {Color.CYAN}docker-compose up -d{Color.RESET}")
    print(f"  4. Tester : {Color.CYAN}curl http://localhost:5000/internal/health{Color.RESET}")
    print()

    if db_info.get("is_neon"):
        print_info("💡 Astuce Neon : votre base se met en pause après 5 min d'inactivité.")
        print_info("   La première requête peut prendre 1-2 secondes (cold start).")

    print()


# =============================================================================
# POINT D'ENTRÉE
# =============================================================================

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{Color.YELLOW}Interrompu par l'utilisateur.{Color.RESET}")
        sys.exit(130)
    except Exception as e:
        print_error(f"Erreur inattendue : {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
