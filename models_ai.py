"""Modèles de INDPNS AI Center (passerelle IA centralisée).

Tables : ai_providers, ai_credentials, ai_models, ai_platforms,
         ai_request_logs, ai_admin_logs, ai_settings.

Les clés API des fournisseurs sont stockées CHIFFRÉES (Fernet) dans
ai_credentials.secret_enc. Les clés des plateformes ne sont stockées que sous
forme d'empreinte (HMAC-SHA256) : elles ne sont affichées qu'une seule fois.
"""
from datetime import datetime, timezone

from extensions import db


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class AIProvider(db.Model):
    __tablename__ = "ai_providers"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), nullable=False)
    slug = db.Column(db.String(60), nullable=False, unique=True, index=True)
    base_url = db.Column(db.String(300), nullable=False)
    adapter = db.Column(db.String(30), nullable=False, default="openai")   # extensible
    auth_type = db.Column(db.String(20), nullable=False, default="bearer")  # bearer | header | none
    auth_header = db.Column(db.String(60), nullable=True)                   # si auth_type = header
    is_free = db.Column(db.Boolean, nullable=False, default=True)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    priority = db.Column(db.Integer, nullable=False, default=100)          # plus petit = prioritaire
    rpm_limit = db.Column(db.Integer, nullable=True)                        # requêtes / minute
    daily_token_limit = db.Column(db.BigInteger, nullable=True)             # tokens / jour (si connu)
    last_checked_at = db.Column(db.DateTime, nullable=True)
    last_status = db.Column(db.String(30), nullable=True)
    notes = db.Column(db.String(500), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    credentials = db.relationship("AICredential", backref="provider", cascade="all, delete-orphan", lazy="dynamic")
    models = db.relationship("AIModel", backref="provider", cascade="all, delete-orphan", lazy="dynamic")


class AICredential(db.Model):
    __tablename__ = "ai_credentials"
    id = db.Column(db.Integer, primary_key=True)
    provider_id = db.Column(db.Integer, db.ForeignKey("ai_providers.id", ondelete="CASCADE"), nullable=False, index=True)
    label = db.Column(db.String(80), nullable=False)
    secret_enc = db.Column(db.Text, nullable=False)       # chiffré, jamais renvoyé au navigateur
    last4 = db.Column(db.String(4), nullable=False, default="")
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    status = db.Column(db.String(20), nullable=False, default="untested")  # untested | ok | auth_error | error
    last_error = db.Column(db.String(300), nullable=True)
    last_tested_at = db.Column(db.DateTime, nullable=True)
    last_used_at = db.Column(db.DateTime, nullable=True)
    cooldown_until = db.Column(db.DateTime, nullable=True)  # mis en pause après un 429
    expires_at = db.Column(db.DateTime, nullable=True)      # crédit promotionnel / quota gratuit
    conditions = db.Column(db.String(300), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)


class AIModel(db.Model):
    __tablename__ = "ai_models"
    id = db.Column(db.Integer, primary_key=True)
    provider_id = db.Column(db.Integer, db.ForeignKey("ai_providers.id", ondelete="CASCADE"), nullable=False, index=True)
    model_id = db.Column(db.String(160), nullable=False)    # identifiant chez le fournisseur
    alias = db.Column(db.String(160), nullable=False, index=True)  # nom logique demandé par les plateformes
    display_name = db.Column(db.String(120), nullable=True)
    capabilities = db.Column(db.JSON, nullable=False, default=list)  # ["chat","tools","vision","json"]
    context_window = db.Column(db.Integer, nullable=True)
    max_output_tokens = db.Column(db.Integer, nullable=True)
    is_free = db.Column(db.Boolean, nullable=False, default=True)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    priority = db.Column(db.Integer, nullable=False, default=100)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)


class AIPlatform(db.Model):
    __tablename__ = "ai_platforms"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), nullable=False)
    slug = db.Column(db.String(60), nullable=False, unique=True, index=True)
    key_hash = db.Column(db.String(64), nullable=True, unique=True, index=True)
    key_prefix = db.Column(db.String(16), nullable=True)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    allowed_models = db.Column(db.JSON, nullable=False, default=list)   # ["*"] ou liste d'alias
    rpm_limit = db.Column(db.Integer, nullable=False, default=60)
    daily_request_limit = db.Column(db.Integer, nullable=True)
    last_used_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)


class AIRequestLog(db.Model):
    __tablename__ = "ai_request_logs"
    id = db.Column(db.Integer, primary_key=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    platform_id = db.Column(db.Integer, db.ForeignKey("ai_platforms.id", ondelete="SET NULL"), nullable=True, index=True)
    provider_id = db.Column(db.Integer, db.ForeignKey("ai_providers.id", ondelete="SET NULL"), nullable=True, index=True)
    model_alias = db.Column(db.String(160), nullable=True)
    model_id = db.Column(db.String(160), nullable=True)
    status = db.Column(db.String(24), nullable=False, index=True)  # success | error | rate_limited | unauthorized | forbidden | no_capacity | invalid
    http_status = db.Column(db.Integer, nullable=True)
    latency_ms = db.Column(db.Integer, nullable=True)
    attempts = db.Column(db.Integer, nullable=False, default=0)
    input_tokens = db.Column(db.Integer, nullable=True)
    output_tokens = db.Column(db.Integer, nullable=True)
    tokens_source = db.Column(db.String(10), nullable=False, default="none")  # measured | estimated | none
    error = db.Column(db.String(300), nullable=True)
    ip = db.Column(db.String(64), nullable=True)


class AIAdminLog(db.Model):
    __tablename__ = "ai_admin_logs"
    id = db.Column(db.Integer, primary_key=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    user_id = db.Column(db.Integer, nullable=True)
    action = db.Column(db.String(60), nullable=False)
    detail = db.Column(db.String(300), nullable=True)
    ip = db.Column(db.String(64), nullable=True)


class AISetting(db.Model):
    __tablename__ = "ai_settings"
    key = db.Column(db.String(60), primary_key=True)
    value = db.Column(db.String(300), nullable=False, default="")
