"""
Fake Web Admin honeypot.
Эмулирует типичную веб-панель администрирования (например, похожую на
панели управления контейнерными платформами / NAS / роутерами),
которую массово ищут сканеры уязвимостей и боты.

Логирует: IP источника, путь, метод, User-Agent, тело запроса (включая
попытки логина и полезные нагрузки для SQLi/RCE — как текст, без исполнения).

Ничего реально не исполняет и не хранит настоящих данных.
"""

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus, urlsplit

LOG_PATH = "/logs/webadmin.jsonl"
MAX_BODY_BYTES = 256 * 1024
LOG_LOCK = threading.Lock()

LOGIN_PAGE = b"""<!DOCTYPE html>
<html><head><title>Admin Panel - Login</title></head>
<body>
<h2>Control Panel Login</h2>
<form method="POST" action="/login">
  <input type="text" name="username" placeholder="Username"><br>
  <input type="password" name="password" placeholder="Password"><br>
  <button type="submit">Login</button>
</form>
</body></html>"""

FAKE_STATUS_PAGE = b"""<!DOCTYPE html>
<html><head><title>System Status</title></head>
<body><h2>System Status</h2><p>Uptime: 47 days</p><p>Version: 2.4.1</p></body></html>"""

LOGIN_PATHS = ("/login", "/admin/login", "/api/login", "/api/auth/login", "/auth/login", "/user/login", "/wp-login.php")
STATUS_PATHS = ("/status", "/api/status", "/health", "/healthz")

# Типичные пути автоматических сканеров (проверяются по декодированному пути).
SCANNER_MARKERS = (
    "wp-admin", "wp-login", "wp-content", "wordpress", "xmlrpc.php",
    ".env", ".git", ".svn", ".aws", ".ssh", "id_rsa", "phpmyadmin", "pma",
    "config.php", "config.json", "configuration.php", "phpunit", "vendor/",
    "composer.lock", "actuator", "jolokia", "solr", "druid", "nacos",
    "jenkins", "manager/html", "console", "cgi-bin", "boaform", "hnap1",
    "setup.cgi", "goform", "device.rsp", "gponform", "shell", "eval",
    "backup", ".sql", ".bak", ".zip", "etc/passwd", "boot.ini", "win.ini",
    "proc/self", "web-inf", "meta-inf", "server-status", "owa/",
    "autodiscover", "geoserver", "struts", "login.action", "remote/login",
    "global-protect", "v2/_catalog", "containers/json", "swagger",
    "api-docs", "../",
)


def log_event(event: dict):
    event["ts"] = time.time()
    event["ts_iso"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    line = json.dumps(event, ensure_ascii=False) + "\n"
    with LOG_LOCK:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line)


def clean_route(raw_path: str) -> str:
    path = urlsplit(raw_path).path or "/"
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    return path


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"

    def _client_ip(self):
        return self.client_address[0]

    def _read_body(self):
        try:
            length = int(self.headers.get("Content-Length", 0) or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return b""
        return self.rfile.read(min(length, MAX_BODY_BYTES))

    def _base_event(self, body=b""):
        return {
            "src_ip": self._client_ip(),
            "method": self.command,
            "path": self.path,
            "user_agent": self.headers.get("User-Agent", ""),
            "headers": dict(self.headers.items()),
            "body": body[:4096].decode("utf-8", errors="replace") if body else "",
        }

    def _reply_html(self, content: bytes, code=200):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Server", "nginx/1.18.0")
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(content)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _is_scanner_path(self) -> bool:
        haystack = unquote_plus(self.path).lower()
        return any(marker in haystack for marker in SCANNER_MARKERS)

    def do_GET(self):
        body = self._read_body()
        event = self._base_event(body)
        route = clean_route(self.path)

        if route in ("/",) + LOGIN_PATHS + ("/admin",):
            event["action"] = "view_login_page"
            log_event(event)
            self._reply_html(LOGIN_PAGE)
        elif route in STATUS_PATHS:
            event["action"] = "status_probe"
            log_event(event)
            self._reply_html(FAKE_STATUS_PAGE)
        elif self._is_scanner_path():
            # типичные пути автоматических сканеров: разведка уязвимого ПО
            event["action"] = "known_scanner_path"
            log_event(event)
            self._reply_html(b"Not Found", 404)
        else:
            event["action"] = "unknown_get"
            log_event(event)
            self._reply_html(b"Not Found", 404)

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        body = self._read_body()
        event = self._base_event(body)
        route = clean_route(self.path)

        if route in LOGIN_PATHS:
            event["action"] = "login_attempt"
            # тело формы приходит как "username=...&password=..." — сохраняем как есть
            log_event(event)
            self._reply_html(LOGIN_PAGE, code=401)
        else:
            event["action"] = "unknown_post"
            log_event(event)
            self._reply_html(b"Not Found", 404)

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    server = ThreadingHTTPServer(("0.0.0.0", 8080), Handler)
    server.serve_forever()
