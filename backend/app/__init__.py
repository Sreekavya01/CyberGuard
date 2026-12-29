from flask import Flask
from flask_cors import CORS

from app.config import settings
from app.routes.classification import classification_bp
from app.routes.health import health_bp
from app.routes.alerts import alerts_bp
from app.routes.urlhaus import urlhaus_bp
from app.routes.experimental_classification import experimental_classification_bp
from app.routes.emerging import emerging_bp
from app.routes.phishing_database import phishing_database_bp
from app.routes.ransomware_live import ransomware_live_bp
from app.routes.threatfox import threatfox_bp
from app.routes.metrics import metrics_bp
from app.routes.chat import chat_bp


def create_app():
    app = Flask(__name__)
    CORS(app, resources={r"/api/*": {"origins": list(settings.FRONTEND_ORIGINS)}})
    app.register_blueprint(health_bp)
    app.register_blueprint(classification_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(urlhaus_bp)
    app.register_blueprint(experimental_classification_bp)
    app.register_blueprint(emerging_bp)
    app.register_blueprint(phishing_database_bp)
    app.register_blueprint(ransomware_live_bp)
    app.register_blueprint(threatfox_bp)
    app.register_blueprint(metrics_bp)
    app.register_blueprint(chat_bp)
    return app
