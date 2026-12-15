"""Single-instance defaults; external exposure requires HTTPS and explicit configuration."""

import os
from pathlib import Path

from .private_files import load_or_create_secret

ROOT_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = Path(os.environ.get("MASKPROXY_DATA_DIR", ROOT_DIR / "data")).resolve()
DATA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)


def load_secret_key():
    configured = os.environ.get("MASKPROXY_SECRET_KEY")
    if configured:
        return configured
    return load_or_create_secret(DATA_DIR / "control.secret-key")


SECRET_KEY = load_secret_key()
DEBUG = False
ALLOWED_HOSTS = os.environ.get("MASKPROXY_ALLOWED_HOSTS", "127.0.0.1,localhost,[::1]").split(",")
INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "control.apps.ControlConfig",
]
AUTH_USER_MODEL = "control.User"
MIDDLEWARE = ["django.middleware.security.SecurityMiddleware"]
ROOT_URLCONF = "maskproxy_manager.urls"
WSGI_APPLICATION = "maskproxy_manager.wsgi.application"
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": str(
            Path(os.environ.get("MASKPROXY_DATABASE", DATA_DIR / "control.sqlite3")).resolve()
        ),
        "OPTIONS": {"timeout": 10, "transaction_mode": "IMMEDIATE"},
    }
}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
USE_TZ = True
TIME_ZONE = "UTC"
DATA_UPLOAD_MAX_MEMORY_SIZE = 8192
FILE_UPLOAD_MAX_MEMORY_SIZE = 8192
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "no-referrer"
PORTAL_COOKIE_SECURE = os.environ.get("MASKPROXY_COOKIE_SECURE", "0") == "1"
REGISTRATION_OPEN = os.environ.get("MASKPROXY_REGISTRATION", "1") != "0"
API_ONLY = os.environ.get("MASKPROXY_API_ONLY", "0") == "1"
NODE_TOKEN = os.environ.get("MASKPROXY_NODE_TOKEN", "")
WEB_ROOT = Path(os.environ.get("MASKPROXY_WEB_ROOT", ROOT_DIR / "web/dist")).resolve()
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "maskproxy-auth-limit",
        "OPTIONS": {"MAX_ENTRIES": 4096},
    }
}
