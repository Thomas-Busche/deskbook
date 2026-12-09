import os

bind = os.environ.get("DESKBOOK_BIND", "0.0.0.0:8080")
workers = int(os.environ.get("DESKBOOK_WORKERS", "2"))
threads = int(os.environ.get("DESKBOOK_THREADS", "4"))
timeout = 30
graceful_timeout = 20
accesslog = "-"
errorlog = "-"
# Database migrations and the first admin run once, before the workers fork.
preload_app = True
