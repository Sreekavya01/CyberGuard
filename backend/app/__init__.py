from flask import Flask
from flask_cors import CORS

from app.config import settings
from app.routes.classification import classification_bp
from app.routes.health import health_bp
from app.routes.alerts import alerts_bp
from app.routes.urlhaus import urlhaus_bp


def create_app():
    app = Flask(__name__)
    CORS(app, resources={r"/api/*": {"origins": list(settings.FRONTEND_ORIGINS)}})
    app.register_blueprint(health_bp)
    app.register_blueprint(classification_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(urlhaus_bp)
    return app
