# =============================================================================
# INDPNS AUTH — INITIALISATION ROBUSTE DE LA BASE DE DONNÉES
# =============================================================================
# Fichier : db_init.py
# Rôle    : Vérifie et crée TOUTES les tables manquantes au démarrage
# Version : 2.0 (PRODUCTION — ROBUSTE)
# Auteur  : MindusX / Indpns
# =============================================================================
#
# PROBLÈME RÉSOLU :
#   `db.create_all()` peut échouer PARTIELLEMENT si une table a des
#   dépendances FK complexes (ex: admin_users avec double FK vers users).
#   Résultat : certaines tables sont créées, d'autres non.
#
# SOLUTION :
#   1. Liste TOUTES les tables attendues (depuis db.metadata)
#   2. Compare avec les tables existantes (via inspector)
#   3. Crée les tables manquantes UNE PAR UNE (avec try/except individuel)
#   4. Utilise `checkfirst=True` pour éviter les erreurs "already exists"
#   5. Fallback SQL direct si SQLAlchemy échoue
#   6. Vérifie la cohérence finale
#
# UTILISATION :
#   Dans app.py, après init_models_if_needed() :
#     from db_init import ensure_all_tables
#     ensure_all_tables(app)
#
# =============================================================================

import logging

from sqlalchemy import inspect, text
from sqlalchemy.exc import (
    IntegrityError,
    OperationalError,
    ProgrammingError,
    SQLAlchemyError,
)

logger = logging.getLogger(__name__)


# =============================================================================
# LISTE DES TABLES ATTENDUES (pour vérification)
# =============================================================================

EXPECTED_TABLES = [
    # Core
    "users",
    "user_emails",
    "user_identities",
    # OAuth
    "auth_clients",
    "auth_authorizations",
    "auth_authorization_codes",
    "auth_tokens",
    # Session
    "sessions",
    "email_verification_tokens",
    "password_reset_tokens",
    # Admin
    "admin_users",
    "signing_keys",
    # Audit
    "audit_logs",
    "rate_limit_buckets",
]


# =============================================================================
# FONCTION PRINCIPALE
# =============================================================================

def ensure_all_tables(app) -> dict:
    """
    Vérifie et crée TOUTES les tables manquantes.

    Étapes :
      1. Ping DB
      2. Force l'import de tous les modèles
      3. Liste les tables existantes
      4. Identifie les tables manquantes
      5. Crée chaque table manquante individuellement
      6. Vérifie la cohérence finale

    Args:
        app: L'instance Flask.

    Returns:
        Dictionnaire avec le bilan :
        {
            "success": bool,
            "existing_before": int,
            "created": int,
            "missing_after": list,
            "errors": list,
        }
    """
    result = {
        "success": False,
        "existing_before": 0,
        "created": 0,
        "missing_after": [],
        "errors": [],
    }

    with app.app_context():
        # ---------------------------------------------------------------------
        # 1. Ping DB
        # ---------------------------------------------------------------------
        try:
            with app.extensions["sqlalchemy"].engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            logger.info("✅ Connexion à PostgreSQL réussie.")
        except Exception as e:
            logger.error(f"❌ Impossible de se connecter à PostgreSQL : {e}")
            result["errors"].append(f"DB connection failed: {e}")
            return result

        # ---------------------------------------------------------------------
        # 2. Force l'import de TOUS les modèles
        # ---------------------------------------------------------------------
        try:
            # Import via models.py (point d'entrée unique)
            import models  # noqa: F401
            logger.debug("✓ Tous les modèles importés via models.py")
        except ImportError:
            logger.warning("models.py non trouvé, import direct...")
            try:
                import models_core  # noqa: F401
                import models_oauth  # noqa: F401
                import models_session  # noqa: F401
                import models_audit  # noqa: F401
                import models_admin  # noqa: F401
                logger.debug("✓ Modèles importés directement")
            except ImportError as ie:
                logger.error(f"❌ Impossible d'importer les modèles : {ie}")
                result["errors"].append(f"Model import failed: {ie}")
                return result

        # Récupère db depuis extensions
        from extensions import db

        # ---------------------------------------------------------------------
        # 3. Liste les tables existantes
        # ---------------------------------------------------------------------
        try:
            inspector = inspect(db.engine)
            existing_tables = set(inspector.get_table_names())
            result["existing_before"] = len(existing_tables)
            logger.info(f"📊 Tables existantes AVANT : {len(existing_tables)}")
        except Exception as e:
            logger.error(f"❌ Erreur inspection DB : {e}")
            result["errors"].append(f"Inspection failed: {e}")
            return result

        # ---------------------------------------------------------------------
        # 4. Identifie les tables manquantes
        # ---------------------------------------------------------------------
        # Tables attendues = metadata SQLAlchemy (source de vérité)
        expected_tables = set(db.metadata.tables.keys())
        missing_tables = expected_tables - existing_tables

        logger.info(f"📋 Tables attendues : {len(expected_tables)}")
        logger.info(f"🔍 Tables manquantes : {len(missing_tables)}")

        if not missing_tables:
            logger.info("✅ TOUTES les tables existent déjà. Rien à faire.")
            result["success"] = True
            result["missing_after"] = []
            _log_table_list(existing_tables, "Tables présentes")
            return result

        logger.info(f"   → Manquantes : {sorted(missing_tables)}")

        # ---------------------------------------------------------------------
        # 5. Crée chaque table manquante individuellement
        # ---------------------------------------------------------------------
        # Ordre de création IMPORTANT pour respecter les FK :
        #   1. Tables sans FK (signing_keys, rate_limit_buckets)
        #   2. Tables avec FK simples (users)
        #   3. Tables avec FK vers users (user_emails, sessions, etc.)
        #   4. Tables avec FK multiples (admin_users, audit_logs)
        # ---------------------------------------------------------------------

        # Ordre de priorité pour la création (les tables sans dépendances d'abord)
        CREATION_ORDER = [
            "signing_keys",
            "rate_limit_buckets",
            "users",
            "auth_clients",
            "user_emails",
            "user_identities",
            "sessions",
            "email_verification_tokens",
            "password_reset_tokens",
            "auth_authorizations",
            "auth_authorization_codes",
            "auth_tokens",
            "admin_users",
            "audit_logs",
            "cloud_projects",
            "cloud_resources",
            "user_media",
        ]

        # Trie les tables manquantes selon l'ordre de création
        sorted_missing = sorted(
            missing_tables,
            key=lambda t: CREATION_ORDER.index(t) if t in CREATION_ORDER else 999,
        )

        created_count = 0
        still_missing = []

        for table_name in sorted_missing:
            table = db.metadata.tables.get(table_name)
            if table is None:
                logger.warning(f"⚠️ Table '{table_name}' introuvable dans metadata")
                still_missing.append(table_name)
                continue

            try:
                # Crée la table (checkfirst=True évite les erreurs "already exists")
                table.create(bind=db.engine, checkfirst=True)
                created_count += 1
                logger.info(f"   ✅ Table '{table_name}' créée")

            except (ProgrammingError, OperationalError, IntegrityError) as e:
                error_str = str(e).lower()

                # Ignore les erreurs "already exists" (race condition)
                if "already exists" in error_str or "duplicate" in error_str:
                    logger.warning(
                        f"   ⚠️ Table '{table_name}' existe déjà (ignoré)"
                    )
                    created_count += 1
                else:
                    logger.error(
                        f"   ❌ Échec création '{table_name}' : "
                        f"{type(e).__name__} — {str(e)[:200]}"
                    )
                    result["errors"].append(f"{table_name}: {str(e)[:200]}")
                    still_missing.append(table_name)

            except SQLAlchemyError as e:
                logger.error(
                    f"   ❌ Erreur SQLAlchemy '{table_name}' : "
                    f"{type(e).__name__} — {str(e)[:200]}"
                )
                result["errors"].append(f"{table_name}: {str(e)[:200]}")
                still_missing.append(table_name)

            except Exception as e:
                logger.exception(f"   ❌ Erreur inattendue '{table_name}' : {e}")
                result["errors"].append(f"{table_name}: {str(e)[:200]}")
                still_missing.append(table_name)

        result["created"] = created_count

        # ---------------------------------------------------------------------
        # 6. Vérification finale
        # ---------------------------------------------------------------------
        try:
            inspector = inspect(db.engine)
            final_tables = set(inspector.get_table_names())
            result["missing_after"] = sorted(expected_tables - final_tables)

            logger.info("=" * 70)
            logger.info(f"📊 BILAN FINAL : {len(final_tables)} tables présentes")

            if result["missing_after"]:
                logger.warning(
                    f"⚠️ Tables TOUJOURS manquantes : {result['missing_after']}"
                )
                result["success"] = False
            else:
                logger.info("✅ TOUTES les tables sont maintenant présentes !")
                result["success"] = True

            _log_table_list(final_tables, "Tables finales")
            logger.info("=" * 70)

        except Exception as e:
            logger.error(f"❌ Erreur vérification finale : {e}")
            result["errors"].append(f"Final check failed: {e}")

        return result


# =============================================================================
# FALLBACK : Création SQL directe (si SQLAlchemy échoue)
# =============================================================================

def create_tables_with_raw_sql(app) -> dict:
    """
    Fallback : crée les tables manquantes avec du SQL brut.

    Utilisé si `ensure_all_tables()` échoue pour certaines tables.

    Args:
        app: L'instance Flask.

    Returns:
        Dictionnaire avec le bilan.
    """
    result = {
        "success": False,
        "created": 0,
        "errors": [],
    }

    with app.app_context():
        from extensions import db

        # ---------------------------------------------------------------------
        # SQL de création des tables critiques (les 3 qui posent problème)
        # ---------------------------------------------------------------------

        SQL_STATEMENTS = {
            "user_emails": """
                CREATE TABLE IF NOT EXISTS user_emails (
                    id SERIAL PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    email VARCHAR(254) NOT NULL,
                    email_lower VARCHAR(254) NOT NULL,
                    is_primary BOOLEAN NOT NULL DEFAULT FALSE,
                    is_verified BOOLEAN NOT NULL DEFAULT FALSE,
                    verified_at TIMESTAMP,
                    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
                    CONSTRAINT uq_user_email UNIQUE (user_id, email_lower)
                )
            """,
            "audit_logs": """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id SERIAL PRIMARY KEY,
                    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                    event_type VARCHAR(50) NOT NULL,
                    event_data JSONB,
                    client_id INTEGER REFERENCES auth_clients(id) ON DELETE SET NULL,
                    ip_address VARCHAR(45),
                    user_agent VARCHAR(255),
                    success BOOLEAN NOT NULL DEFAULT TRUE,
                    error_message TEXT,
                    created_at TIMESTAMP NOT NULL DEFAULT NOW()
                )
            """,
            "admin_users": """
                CREATE TABLE IF NOT EXISTS admin_users (
                    id SERIAL PRIMARY KEY,
                    user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
                    role VARCHAR(50) NOT NULL DEFAULT 'admin',
                    granted_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
                    granted_at TIMESTAMP NOT NULL DEFAULT NOW()
                )
            """,
        }

        # Index SQL (séparés car CREATE INDEX IF NOT EXISTS)
        INDEX_STATEMENTS = {
            "user_emails": [
                "CREATE INDEX IF NOT EXISTS ix_user_emails_user_id ON user_emails(user_id)",
                "CREATE INDEX IF NOT EXISTS ix_user_emails_email_lower ON user_emails(email_lower)",
            ],
            "audit_logs": [
                "CREATE INDEX IF NOT EXISTS ix_audit_logs_user_id ON audit_logs(user_id)",
                "CREATE INDEX IF NOT EXISTS ix_audit_logs_event_type ON audit_logs(event_type)",
                "CREATE INDEX IF NOT EXISTS ix_audit_logs_client_id ON audit_logs(client_id)",
                "CREATE INDEX IF NOT EXISTS ix_audit_logs_success ON audit_logs(success)",
                "CREATE INDEX IF NOT EXISTS ix_audit_logs_created_at ON audit_logs(created_at)",
                "CREATE INDEX IF NOT EXISTS ix_audit_logs_user_created ON audit_logs(user_id, created_at)",
                "CREATE INDEX IF NOT EXISTS ix_audit_logs_event_created ON audit_logs(event_type, created_at)",
                "CREATE INDEX IF NOT EXISTS ix_audit_logs_success_created ON audit_logs(success, created_at)",
                "CREATE INDEX IF NOT EXISTS ix_audit_logs_client_created ON audit_logs(client_id, created_at)",
            ],
            "admin_users": [
                "CREATE INDEX IF NOT EXISTS ix_admin_users_user_id ON admin_users(user_id)",
                "CREATE INDEX IF NOT EXISTS ix_admin_users_role ON admin_users(role)",
            ],
        }

        logger.info("🔨 Fallback SQL brut : création des tables critiques...")

        # Crée les tables
        for table_name, sql in SQL_STATEMENTS.items():
            try:
                with db.engine.begin() as conn:
                    conn.execute(text(sql))
                logger.info(f"   ✅ Table '{table_name}' créée (SQL brut)")

                # Crée les index
                for index_sql in INDEX_STATEMENTS.get(table_name, []):
                    try:
                        with db.engine.begin() as conn:
                            conn.execute(text(index_sql))
                    except Exception as ie:
                        logger.warning(f"   ⚠️ Index ignoré : {str(ie)[:100]}")

                result["created"] += 1

            except Exception as e:
                logger.error(f"   ❌ Échec '{table_name}' (SQL brut) : {e}")
                result["errors"].append(f"{table_name}: {str(e)[:200]}")

        result["success"] = len(result["errors"]) == 0
        return result


# =============================================================================
# HELPERS
# =============================================================================

def _log_table_list(tables: set, title: str = "Tables") -> None:
    """Log la liste des tables (DEBUG uniquement)."""
    if not logger.isEnabledFor(logging.DEBUG):
        return
    logger.debug(f"--- {title} ({len(tables)}) ---")
    for t in sorted(tables):
        logger.debug(f"   ✓ {t}")


def check_tables_health(app) -> dict:
    """
    Vérifie la santé des tables (pour /internal/health).

    Args:
        app: L'instance Flask.

    Returns:
        Dictionnaire :
        {
            "ok": bool,
            "total": int,
            "missing": list,
            "extra": list,
        }
    """
    with app.app_context():
        from extensions import db

        try:
            inspector = inspect(db.engine)
            existing = set(inspector.get_table_names())
            expected = set(db.metadata.tables.keys())

            missing = sorted(expected - existing)
            extra = sorted(existing - expected)

            return {
                "ok": len(missing) == 0,
                "total": len(existing),
                "expected": len(expected),
                "missing": missing,
                "extra": extra,
            }
        except Exception as e:
            logger.exception(f"Erreur check_tables_health : {e}")
            return {
                "ok": False,
                "total": 0,
                "expected": 0,
                "missing": [],
                "extra": [],
                "error": str(e),
            }


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    "ensure_all_tables",
    "create_tables_with_raw_sql",
    "check_tables_health",
    "EXPECTED_TABLES",
]
