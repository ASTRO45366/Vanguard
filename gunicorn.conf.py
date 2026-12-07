import os

# Lobby/session state is in memory: NEVER run more than one worker or replica.
workers = 1
worker_class = "gthread"
threads = 4   # enough for 3 lobbies x 24 players on 1 OCPU: a heartbeat takes well under 1 ms of CPU
bind = "127.0.0.1:" + os.environ.get("PORT", "5000")
timeout = 30
graceful_timeout = 30
keepalive = 5
worker_connections = 100
backlog = 128
max_requests = 0  # automatic recycling would discard every lobby
accesslog = None  # URLs contain host capability keys; avoid recording them
errorlog = "-"
loglevel = "warning"
forwarded_allow_ips = ""  # use our explicit CF-Connecting-IP handling
