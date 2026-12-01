
# ---- reproduction overrides (appended by setup.sh) ----
# Bind everything to 127.0.0.1 and to this row's assigned ports (18630-18649 slice).
LOCKDOWN_MODE = True
TELNET_ENABLED = False
TELNET_INTERFACES = ["127.0.0.1"]
TELNET_PORTS = [18643]
WEBSERVER_INTERFACES = ["127.0.0.1"]
WEBSERVER_PORTS = [(18641, 18645)]          # (portal proxy port, internal server port)
WEBSOCKET_CLIENT_INTERFACE = "127.0.0.1"
WEBSOCKET_CLIENT_PORT = 18642
AMP_INTERFACE = "127.0.0.1"
AMP_PORT = 18646
SERVER_HOSTNAME = "127.0.0.1"
ALLOWED_HOSTS = ["127.0.0.1", "localhost"]
GAME_INDEX_ENABLED = False
