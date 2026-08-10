import os

class BaseConfig:
    SECRET_KEY = os.environ.get("FLASK_SECRET_KEY", "cybersentinel_super_secret_cyber_key_2026")
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    MAX_CONTENT_LENGTH = 10 * 1024 * 1024  # 10 MB Limit
    STATIC_FOLDER = "static"
    TEMPLATES_FOLDER = "templates"

class DevelopmentConfig(BaseConfig):
    DEBUG = True
    ENV = "development"
    SESSION_COOKIE_SECURE = False

class ProductionConfig(BaseConfig):
    DEBUG = False
    ENV = "production"
    SESSION_COOKIE_SECURE = True
    PREFERRED_URL_SCHEME = "https"

class TestingConfig(BaseConfig):
    TESTING = True
    DEBUG = True
    ENV = "testing"

config_by_name = {
    "dev": DevelopmentConfig,
    "prod": ProductionConfig,
    "test": TestingConfig,
    "default": DevelopmentConfig
}

def get_config():
    env_name = os.environ.get("FLASK_ENV", "dev").lower()
    return config_by_name.get(env_name, DevelopmentConfig)
