import re
import secrets
from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, url_for, session
from extensions import db
from handlers_auth import login_required
from models_cloud import CloudProject, CloudResource

cloud_bp = Blueprint("cloud", __name__, url_prefix="/cloud")

@cloud_bp.before_request
def cloud_csrf_prepare():
    if "cloud_csrf" not in session:
        session["cloud_csrf"] = secrets.token_urlsafe(32)

def _validate_csrf():
    expected = session.get("cloud_csrf")
    supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    if not expected or not supplied or not secrets.compare_digest(expected, supplied):
        abort(400, description="Jeton CSRF invalide. Rechargez la page puis réessayez.")
REGIONS = [
    ("us-east", "United States — East"),
    ("us-west", "United States — West"),
    ("eu-west", "Europe — West"),
    ("eu-central", "Europe — Central"),
    ("sa-east", "South America — East"),
    ("ap-southeast", "Asia Pacific — Southeast"),
]


def _owner_id():
    return int(session["user_id"])


def _project_or_404(project_key):
    project = CloudProject.query.filter_by(project_key=project_key, owner_user_id=_owner_id()).first()
    if not project:
        abort(404)
    return project


@cloud_bp.get("/")
@login_required
def dashboard():
    projects = CloudProject.query.filter_by(owner_user_id=_owner_id()).order_by(CloudProject.updated_at.desc()).all()
    project_ids = [p.id for p in projects]
    resources = CloudResource.query.filter(CloudResource.project_id.in_(project_ids)).all() if project_ids else []
    counts = {"projects": len(projects), "resources": len(resources),
              "compute": sum(r.resource_type == "compute" for r in resources),
              "databases": sum(r.resource_type == "database" for r in resources),
              "storage": sum(r.resource_type == "storage" for r in resources)}
    return render_template("cloud/dashboard.html", projects=projects, counts=counts, recent_resources=resources[:8])


@cloud_bp.route("/projects", methods=["GET", "POST"])
@login_required
def projects():
    if request.method == "POST":
        _validate_csrf()
        name = (request.form.get("name") or "").strip()
        description = (request.form.get("description") or "").strip()
        region = request.form.get("region", "us-east")
        if not 2 <= len(name) <= 100:
            flash("Le nom du projet doit contenir entre 2 et 100 caractères.", "error")
        elif region not in {r[0] for r in REGIONS}:
            flash("Région non valide.", "error")
        else:
            key = "prj-" + secrets.token_hex(6)
            project = CloudProject(owner_user_id=_owner_id(), name=name, project_key=key,
                                   description=description[:500], region=region)
            db.session.add(project)
            db.session.commit()
            flash("Projet créé. Aucun serveur n'a encore été provisionné.", "success")
            return redirect(url_for("cloud.project_detail", project_key=key))
    items = CloudProject.query.filter_by(owner_user_id=_owner_id()).order_by(CloudProject.created_at.desc()).all()
    return render_template("cloud/projects.html", projects=items, regions=REGIONS)


@cloud_bp.get("/projects/<project_key>")
@login_required
def project_detail(project_key):
    project = _project_or_404(project_key)
    resources = CloudResource.query.filter_by(project_id=project.id, owner_user_id=_owner_id()).order_by(CloudResource.created_at.desc()).all()
    return render_template("cloud/project_detail.html", project=project, resources=resources)


@cloud_bp.post("/projects/<project_key>/resources")
@login_required
def request_resource(project_key):
    project = _project_or_404(project_key)
    _validate_csrf()
    kind = request.form.get("resource_type", "")
    name = (request.form.get("name") or "").strip()
    if kind not in {"compute", "database", "storage", "web_service", "container"} or not 2 <= len(name) <= 120:
        flash("Type ou nom de ressource invalide.", "error")
    else:
        item = CloudResource(project_id=project.id, owner_user_id=_owner_id(), name=name,
                             resource_type=kind, region=project.region,
                             config_json={"provisioning": "not_configured"})
        db.session.add(item)
        db.session.commit()
        flash("Demande enregistrée. Connectez un fournisseur d'infrastructure pour provisionner cette ressource.", "success")
    return redirect(url_for("cloud.project_detail", project_key=project_key))


@cloud_bp.get("/api/v1/projects")
@login_required
def api_projects():
    items = CloudProject.query.filter_by(owner_user_id=_owner_id()).order_by(CloudProject.created_at.desc()).all()
    return jsonify({"data": [{"id": p.project_key, "name": p.name, "description": p.description,
                              "region": p.region, "status": p.status, "created_at": p.created_at.isoformat()}
                             for p in items]})


@cloud_bp.post("/api/v1/projects")
@login_required
def api_create_project():
    _validate_csrf()
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    region = data.get("region", "us-east")
    if not 2 <= len(name) <= 100 or region not in {r[0] for r in REGIONS}:
        return jsonify({"error": "invalid_project", "message": "Valid name and region are required."}), 400
    p = CloudProject(owner_user_id=_owner_id(), name=name, project_key="prj-" + secrets.token_hex(6),
                     description=str(data.get("description", ""))[:500], region=region)
    db.session.add(p)
    db.session.commit()
    return jsonify({"id": p.project_key, "name": p.name, "region": p.region, "status": p.status}), 201


@cloud_bp.get("/api/v1/health")
def api_health():
    return jsonify({"service": "indpns-cloud-control-plane", "status": "ok",
                    "infrastructure_provisioning": "not_configured"})


# -----------------------------------------------------------------------------
# Pages de services (aucun lien mort dans la console)
# -----------------------------------------------------------------------------
SERVICES = {
    "compute": ("Compute Engine", "Machines virtuelles et calcul évolutif.", "RESSOURCES"),
    "hosting": ("App Hosting", "Déployez des applications web et des API.", "RESSOURCES"),
    "kubernetes": ("Kubernetes Engine", "Clusters de conteneurs managés.", "RESSOURCES"),
    "databases": ("Bases de données", "PostgreSQL, MySQL et cache managé.", "RESSOURCES"),
    "storage": ("Cloud Storage", "Stockage objet, buckets et distribution.", "RESSOURCES"),
    "network": ("Réseau", "VPC, pare-feu, équilibreurs de charge et DNS.", "OPÉRATIONS"),
    "monitoring": ("Monitoring", "Métriques, journaux et alertes.", "OPÉRATIONS"),
    "billing": ("Facturation", "Budgets, coûts et moyens de paiement.", "OPÉRATIONS"),
    "iam": ("IAM et administration", "Rôles, comptes de service et permissions.", "OPÉRATIONS"),
}


@cloud_bp.get("/services/<slug>")
@login_required
def service_page(slug):
    info = SERVICES.get(slug)
    if not info:
        return redirect(url_for("cloud.dashboard"))
    return render_template("cloud/service.html", slug=slug, title=info[0], summary=info[1], services=SERVICES)
