import os

bind = os.environ.get("DESKBOOK_BIND", "0.0.0.0:8080")
workers = int(os.environ.get("DESKBOOK_WORKERS", "2"))
threads = int(os.environ.get("DESKBOOK_THREADS", "4"))
timeout = 30
graceful_timeout = 20
# Behind a reverse proxy its log already has every request; DESKBOOK_ACCESS_LOG=0 avoids a second copy.
accesslog = None if os.environ.get("DESKBOOK_ACCESS_LOG", "1").strip().lower() in ("0", "false", "no", "off") else "-"
errorlog = "-"
# Database migrations and the first admin run once, before the workers fork.
preload_app = True
# No runtime control socket: nothing in the container needs gunicornc, and /app is read-only for the app user.
control_socket_disable = True
