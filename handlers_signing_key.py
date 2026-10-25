# =============================================================================
# INDPNS AUTH — HANDLERS SIGNING KEY (Clés de signature JWT)
# =============================================================================
# Fichier : handlers_signing_key.py
# Rôle    : Gestion des clés RS256 pour signer/vérifier les JWT
# Version : 1.0
# Auteur  : MindusX / Indpns
# =============================================================================
#
# Ce fichier gère le cycle de vie des clés de signature JWT :
#   - Récupération de la clé ACTIVE (pour signer)
#   - Récupération d'une clé par kid (pour vérifier)
#   - Génération d'une nouvelle clé
#   - Rotation (désactive l'ancienne, active la nouvelle)
#   - JWKS (clés publiques exposées)
#   - Chargement de la clé privée déchiffrée
#
# SÉCURITÉ :
#   - Clé privée CHIFFRÉE avec Fernet en DB
#   - Clé publique EN CLAIR (exposée via JWKS)
#   - UNE SEULE clé active à la fois
#   - Les anciennes clés restent disponibles pour valider les JWT en cours
#
# =============================================================================

import logging
from typing import Optional

from extensions import db
from utils_time import utcnow


logger = logging.getLogger(__name__)


# =============================================================================
# 1. RÉCUPÉRATION DE LA CLÉ ACTIVE
# =============================================================================

def get_or_create_signing_key() -> "SigningKey":
    """
    Récupère la clé de signature ACTIVE.

    Si aucune clé active n'existe, en crée une automatiquement.

    Returns:
        La SigningKey active.
    """
    from models_admin import SigningKey

    # Cherche la clé active
    active_key = SigningKey.get_active()

    if active_key:
        return active_key

    # Aucune clé active → en créer une
    logger.warning("Aucune SigningKey active. Création automatique...")

    try:
        new_key = SigningKey.rotate(
            algorithm="RS256",
            key_size=2048,
        )
        logger.info(f"SigningKey créée automatiquement : kid={new_key.kid}")
        return new_key
    except Exception as e:
        logger.exception(f"Erreur création SigningKey : {e}")
        raise RuntimeError(
            "Impossible de créer une SigningKey. "
            "Vérifiez que la table signing_keys existe et que FERNET_KEY est définie."
        )


def get_signing_key_by_kid(kid: str) -> Optional["SigningKey"]:
    """
    Récupère une clé de signature par son kid.

    Utilisé pour vérifier un JWT dont le header contient un kid spécifique.

    Args:
        kid: Key ID.

    Returns:
        La SigningKey ou None.
    """
    from models_admin import SigningKey

    if not kid:
        return None

    return (
        db.session.query(SigningKey)
        .filter(SigningKey.kid == kid)
        .first()
    )


def get_all_signing_keys() -> list:
    """
    Récupère TOUTES les clés de signature (actives + rotées).

    Returns:
        Liste de SigningKey.
    """
    from models_admin import SigningKey

    return (
        db.session.query(SigningKey)
        .order_by(SigningKey.created_at.desc())
        .all()
    )


# =============================================================================
# 2. GÉNÉRATION ET ROTATION
# =============================================================================

def create_signing_key(
    algorithm: str = "RS256",
    key_size: int = 2048,
) -> "SigningKey":
    """
    Crée une nouvelle clé de signature (sans l'activer).

    Args:
        algorithm: Algorithme ("RS256").
        key_size: Taille de la clé RSA (2048 ou 4096).

    Returns:
        La SigningKey créée (non activée).
    """
    from models_admin import SigningKey

    if algorithm != "RS256":
        raise ValueError(f"Algorithme non supporté : {algorithm}")

    if key_size not in (2048, 4096):
        raise ValueError(f"Taille de clé non supportée : {key_size}")

    try:
        new_key = SigningKey.generate_new(
            algorithm=algorithm,
            key_size=key_size,
        )
        db.session.add(new_key)
        db.session.commit()

        logger.info(f"SigningKey créée : kid={new_key.kid}")
        return new_key

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur create_signing_key : {e}")
        raise


def rotate_signing_key(
    algorithm: str = "RS256",
    key_size: int = 2048,
) -> "SigningKey":
    """
    Effectue une rotation complète des clés de signature.

    Étapes :
      1. Désactive toutes les clés actives (mais les garde pour JWKS)
      2. Génère une nouvelle clé
      3. Active la nouvelle clé

    Args:
        algorithm: Algorithme ("RS256").
        key_size: Taille de la clé RSA.

    Returns:
        La nouvelle SigningKey active.

    Raises:
        RuntimeError: Si la rotation échoue.
    """
    from models_admin import SigningKey

    try:
        logger.info("Rotation des SigningKeys...")

        # Étape 1 : désactive toutes les clés actives
        deactivated = (
            db.session.query(SigningKey)
            .filter(SigningKey.is_active.is_(True))
            .update(
                {
                    "is_active": False,
                    "rotated_at": utcnow(),
                },
                synchronize_session=False,
            )
        )
        db.session.flush()

        # Étape 2 : génère une nouvelle clé
        new_key = SigningKey.generate_new(
            algorithm=algorithm,
            key_size=key_size,
        )
        new_key.is_active = True
        db.session.add(new_key)
        db.session.flush()

        # Étape 3 : commit
        db.session.commit()

        logger.info(
            f"Rotation terminée. {deactivated} clé(s) désactivée(s), "
            f"nouvelle clé : kid={new_key.kid}"
        )

        return new_key

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur rotate_signing_key : {e}")
        raise RuntimeError(f"Impossible de faire la rotation : {e}")


# =============================================================================
# 3. CHARGEMENT DE LA CLÉ PRIVÉE / PUBLIQUE
# =============================================================================

def load_private_key(signing_key: "SigningKey" = None):
    """
    Déchiffre et charge la clé privée.

    Si `signing_key` est None, utilise la clé ACTIVE.

    Args:
        signing_key: La SigningKey à charger (optionnel).

    Returns:
        La clé privée (objet cryptography).

    Raises:
        RuntimeError: Si le chargement échoue.
    """
    if signing_key is None:
        signing_key = get_or_create_signing_key()

    try:
        return signing_key.load_private_key()
    except Exception as e:
        logger.exception(f"Erreur load_private_key (kid={signing_key.kid}) : {e}")
        raise RuntimeError(f"Impossible de charger la clé privée : {e}")


def load_public_key(signing_key: "SigningKey" = None):
    """
    Charge la clé publique.

    Si `signing_key` est None, utilise la clé ACTIVE.

    Args:
        signing_key: La SigningKey à charger (optionnel).

    Returns:
        La clé publique (objet cryptography).

    Raises:
        RuntimeError: Si le chargement échoue.
    """
    if signing_key is None:
        signing_key = get_or_create_signing_key()

    if not signing_key.public_key_pem:
        raise RuntimeError(f"Clé publique absente pour kid={signing_key.kid}")

    try:
        return signing_key.load_public_key()
    except Exception as e:
        logger.exception(f"Erreur load_public_key (kid={signing_key.kid}) : {e}")
        raise RuntimeError(f"Impossible de charger la clé publique : {e}")


def get_private_key_pem(signing_key: "SigningKey" = None) -> str:
    """
    Récupère la clé privée au format PEM (déchiffrée).

    Utile pour PyJWT qui attend un PEM string pour signer.

    Args:
        signing_key: La SigningKey (optionnel, utilise l'active sinon).

    Returns:
        Clé privée au format PEM.
    """
    from cryptography.hazmat.primitives import serialization

    private_key = load_private_key(signing_key)

    # Re-sérialise en PEM
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    return pem


def get_public_key_pem(signing_key: "SigningKey" = None) -> str:
    """
    Récupère la clé publique au format PEM.

    Args:
        signing_key: La SigningKey (optionnel, utilise l'active sinon).

    Returns:
        Clé publique au format PEM.
    """
    if signing_key is None:
        signing_key = get_or_create_signing_key()

    return signing_key.public_key_pem


# =============================================================================
# 4. JWKS (JSON Web Key Set)
# =============================================================================

def get_jwks() -> dict:
    """
    Construit le JWKS (ensemble de clés publiques JWT).

    Format (RFC 7517) :
        {
            "keys": [
                {
                    "kty": "RSA",
                    "use": "sig",
                    "kid": "key-a1b2c3d4",
                    "alg": "RS256",
                    "n": "...",
                    "e": "AQAB"
                },
                ...
            ]
        }

    Inclut TOUTES les clés publiques (actives + rotées) pour permettre
    aux clients de valider les JWT signés avec d'anciennes clés.

    Returns:
        Dictionnaire JWKS.
    """
    from models_admin import SigningKey

    try:
        keys = SigningKey.get_all_public_keys()

        jwks_keys = []
        for key in keys:
            try:
                jwk = key.get_jwk()
                if jwk:
                    jwks_keys.append(jwk)
            except Exception as e:
                logger.warning(f"Erreur get_jwk pour kid={key.kid} : {e}")
                continue

        return {"keys": jwks_keys}

    except Exception as e:
        logger.exception(f"Erreur get_jwks : {e}")
        return {"keys": []}


# =============================================================================
# 5. NETTOYAGE
# =============================================================================

def cleanup_old_signing_keys(retention_days: int = 180) -> int:
    """
    Supprime les anciennes clés de signature (rotées depuis > N jours).

    ⚠️ ATTENTION : une fois supprimée, les JWT signés avec cette clé
    ne pourront PLUS être validés. Ne supprimer que les clés dont
    TOUS les JWT émis ont expiré (durée max : 90j pour les refresh).

    Args:
        retention_days: Nombre de jours de conservation après rotation.

    Returns:
        Nombre de clés supprimées.
    """
    from models_admin import SigningKey
    from utils_time import now_plus_days

    try:
        cutoff = now_plus_days(-retention_days)

        # Compte les clés actives AVANT suppression
        active_count = (
            db.session.query(SigningKey)
            .filter(SigningKey.is_active.is_(True))
            .count()
        )

        if active_count == 0:
            logger.warning("Aucune clé active, cleanup annulé par sécurité.")
            return 0

        # Supprime les clés rotées depuis > N jours
        deleted = (
            db.session.query(SigningKey)
            .filter(
                SigningKey.is_active.is_(False),
                SigningKey.rotated_at.isnot(None),
                SigningKey.rotated_at < cutoff,
            )
            .delete(synchronize_session=False)
        )

        db.session.commit()

        if deleted > 0:
            logger.info(f"Clés de signature supprimées : {deleted}")

        return deleted

    except Exception as e:
        db.session.rollback()
        logger.exception(f"Erreur cleanup_old_signing_keys : {e}")
        return 0


# =============================================================================
# 6. STATISTIQUES
# =============================================================================

def get_signing_keys_stats() -> dict:
    """
    Retourne des statistiques sur les clés de signature.

    Returns:
        Dictionnaire avec les compteurs.
    """
    from models_admin import SigningKey

    try:
        total = db.session.query(SigningKey).count()
        active = (
            db.session.query(SigningKey)
            .filter(SigningKey.is_active.is_(True))
            .count()
        )
        rotated = (
            db.session.query(SigningKey)
            .filter(SigningKey.is_active.is_(False))
            .count()
        )

        active_key = SigningKey.get_active()

        return {
            "total": total,
            "active": active,
            "rotated": rotated,
            "active_kid": active_key.kid if active_key else None,
            "active_algorithm": active_key.algorithm if active_key else None,
            "active_created_at": (
                active_key.created_at.isoformat()
                if active_key and active_key.created_at
                else None
            ),
        }

    except Exception as e:
        logger.exception(f"Erreur get_signing_keys_stats : {e}")
        return {
            "total": 0,
            "active": 0,
            "rotated": 0,
            "active_kid": None,
            "active_algorithm": None,
            "active_created_at": None,
        }


# =============================================================================
# 7. VÉRIFICATION D'INTÉGRITÉ
# =============================================================================

def verify_signing_key_integrity(signing_key: "SigningKey" = None) -> bool:
    """
    Vérifie qu'une clé de signature est utilisable.

    Test :
      1. La clé privée peut être déchiffrée
      2. La clé publique correspond à la clé privée
      3. Un JWT test peut être signé puis vérifié

    Args:
        signing_key: La SigningKey à vérifier (optionnel, utilise l'active).

    Returns:
        True si la clé est intègre, False sinon.
    """
    if signing_key is None:
        signing_key = get_or_create_signing_key()

    try:
        # Test 1 : chargement clé privée
        private_key = signing_key.load_private_key()

        # Test 2 : chargement clé publique
        public_key = signing_key.load_public_key()

        # Test 3 : signature + vérification
        import jwt as pyjwt
        from utils_time import now_plus_seconds

        test_payload = {
            "sub": "test-integrity",
            "exp": int(now_plus_seconds(60).timestamp()),
            "iat": int(utcnow().timestamp()),
        }

        private_pem = get_private_key_pem(signing_key)
        public_pem = get_public_key_pem(signing_key)

        # Signe
        token = pyjwt.encode(
            test_payload,
            private_pem,
            algorithm="RS256",
            headers={"kid": signing_key.kid},
        )

        # Vérifie
        decoded = pyjwt.decode(
            token,
            public_pem,
            algorithms=["RS256"],
            options={"verify_aud": False},
        )

        assert decoded["sub"] == "test-integrity"

        logger.info(f"SigningKey {signing_key.kid} intègre ✓")
        return True

    except Exception as e:
        logger.exception(
            f"SigningKey {signing_key.kid} NON intègre : {e}"
        )
        return False


# =============================================================================
# EXPORTS PUBLICS
# =============================================================================

__all__ = [
    # Récupération
    "get_or_create_signing_key",
    "get_signing_key_by_kid",
    "get_all_signing_keys",
    # Génération / rotation
    "create_signing_key",
    "rotate_signing_key",
    # Chargement
    "load_private_key",
    "load_public_key",
    "get_private_key_pem",
    "get_public_key_pem",
    # JWKS
    "get_jwks",
    # Cleanup
    "cleanup_old_signing_keys",
    # Stats
    "get_signing_keys_stats",
    # Vérification
    "verify_signing_key_integrity",
]
