"""
Django settings for anomaly_detection project.
AI-based anomaly detection for logs, with BERT and Elasticsearch.
"""

import os
from pathlib import Path

from dotenv import load_dotenv

# Build paths inside the project like this: BASE_DIR / 'subdir'.
BASE_DIR = Path(__file__).resolve().parent.parent

# Local settings live in .env, which is not committed (see .env.example)
load_dotenv(BASE_DIR / '.env')

# SECURITY WARNING: keep the secret key used in production secret!
SECRET_KEY = os.environ['DJANGO_SECRET_KEY']

# SECURITY WARNING: don't run with debug turned on in production!
DEBUG = os.environ.get('DJANGO_DEBUG', 'False').lower() == 'true'

ALLOWED_HOSTS = os.environ.get('DJANGO_ALLOWED_HOSTS', 'localhost,127.0.0.1').split(',')

# Application definition
INSTALLED_APPS = [
    'django.contrib.staticfiles',
    'logs',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'anomaly_detection.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
            ],
        },
    },
]

WSGI_APPLICATION = 'anomaly_detection.wsgi.application'

# Internationalization
LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'Africa/Tunis'
USE_TZ = True

# Static files (CSS, JavaScript)
STATIC_URL = '/static/'

# Elasticsearch stores the logs and the anomalies, so there is no SQL database
ELASTICSEARCH_URL = os.environ.get('ELASTICSEARCH_URL', 'http://localhost:9200')

# Detection
BERT_MODEL = os.environ.get('BERT_MODEL', 'google-bert/bert-base-uncased')
RECENT_LOGS = 10  # how many recent logs a new one is compared with
ISOLATION_FOREST_PATH = BASE_DIR / 'trained_models' / 'isolation_forest.joblib'

# Django's own messages go to a file that can be imported with "manage.py import_logs".
# The details of each live score are printed in the terminal.
LOG_FILE = BASE_DIR / 'django_logs.log'
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'file': {'format': '[%(asctime)s] [%(levelname)s] %(message)s'},
        'terminal': {'format': '%(message)s'},
    },
    'handlers': {
        'file': {
            'level': 'INFO',
            'class': 'logging.FileHandler',
            'filename': LOG_FILE,
            'formatter': 'file',
        },
        'terminal': {
            'class': 'logging.StreamHandler',
            'formatter': 'terminal',
        },
    },
    'loggers': {
        'django': {
            'handlers': ['file'],
            'level': 'INFO',
            'propagate': True,
        },
        'logs': {
            'handlers': ['terminal'],
            'level': 'INFO',
            'propagate': False,
        },
    },
}
