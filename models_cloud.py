"""Persisted control-plane models for INDPNS Cloud.

These records describe customer projects and requested resources. They do not
provision infrastructure by themselves; provider adapters must be configured.
"""
from datetime import datetime, timezone
from extensions import db


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class CloudProject(db.Model):
    __tablename__ = "cloud_projects"
    id = db.Column(db.Integer, primary_key=True)
    owner_user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = db.Column(db.String(100), nullable=False)
    project_key = db.Column(db.String(40), nullable=False, unique=True, index=True)
    description = db.Column(db.String(500), nullable=False, default="")
    region = db.Column(db.String(40), nullable=False, default="us-east")
    environment = db.Column(db.String(20), nullable=False, default="production")
    status = db.Column(db.String(20), nullable=False, default="active")
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)


class CloudResource(db.Model):
    __tablename__ = "cloud_resources"
    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.Integer, db.ForeignKey("cloud_projects.id", ondelete="CASCADE"), nullable=False, index=True)
    owner_user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = db.Column(db.String(120), nullable=False)
    resource_type = db.Column(db.String(40), nullable=False)
    provider = db.Column(db.String(40), nullable=False, default="unconfigured")
    region = db.Column(db.String(40), nullable=False)
    status = db.Column(db.String(24), nullable=False, default="requested")
    config_json = db.Column(db.JSON, nullable=False, default=dict)
    provider_resource_id = db.Column(db.String(180), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
