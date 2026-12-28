"""
Fake Docker API honeypot.
Эмулирует ответы открытого Docker Engine API (обычно порт 2375),
ничего реально не выполняет, но подробно логирует каждый запрос:
IP источника, путь, заголовки, тело запроса (образ, команда, переменные окружения).

Типичные атаки на этот порт: боты ищут незащищённый Docker API,
чтобы создать контейнер с майнером или reverse-shell (MITRE ATT&CK T1610 Deploy Container).

Поддерживаются версионированные пути вида /v1.43/... (их используют
настоящие Docker-клиенты и боты), а также /_ping. Все ответы вымышленные.
"""

import json
import os
import re
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

LOG_PATH = "/logs/dockerapi.jsonl"
MAX_BODY_BYTES = 1024 * 1024
LOG_LOCK = threading.Lock()
VERSION_PREFIX_RE = re.compile(r"^/v\d+\.\d+")

FAKE_VERSION = {
    "Platform": {"Name": ""},
    "Version": "24.0.7",
    "ApiVersion": "1.43",
    "MinAPIVersion": "1.24",
    "GitCommit": "311b9ff",
    "GoVersion": "go1.20.10",
    "Os": "linux",
    "Arch": "amd64",
    "KernelVersion": "5.15.0-91-generic",
    "BuildTime": "2023-10-26T09:08:01.000000000+00:00",
}

FAKE_INFO = {
    "ID": "QF3C:7Y2K:XJHR:ZPLM:AB3D:9KLQ:WERT:YUIO:PLKJ:HGFD:SAZX:CVBN",
    "Containers": 0,
    "ContainersRunning": 0,
    "Images": 3,
    "Driver": "overlay2",
    "OperatingSystem": "Ubuntu 22.04.4 LTS",
    "OSType": "linux",
    "Architecture": "x86_64",
    "NCPU": 2,
    "MemTotal": 4142032896,
}


def log_event(event: dict):
    event["ts"] = time.time()
    event["ts_iso"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    line = json.dumps(event, ensure_ascii=False) + "\n"
    # ThreadingHTTPServer обрабатывает запросы параллельно — сериализуем запись,
    # чтобы строки JSONL не перемешивались под нагрузкой от ботов.
    with LOG_LOCK:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line)


def normalize_path(raw_path: str):
    """Возвращает (путь без версии API, query-параметры)."""
    parts = urlsplit(raw_path)
    path = parts.path or "/"
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    path = VERSION_PREFIX_RE.sub("", path, count=1) or "/"
    return path, parse_qs(parts.query)


def parse_json_object(body: bytes):
    if not body:
        return {}
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


class Handler(BaseHTTPRequestHandler):
    server_version = "Docker/24.0.7"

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

    def _send(self, data: bytes, code=200, content_type="application/json", extra_headers=None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Server", "Docker/24.0.7 (linux)")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if data and self.command != "HEAD":
            try:
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _reply(self, obj, code=200):
        self._send(json.dumps(obj).encode("utf-8"), code=code)

    def _reply_empty(self, code=204):
        self._send(b"", code=code, content_type="text/plain")

    def _base_event(self, body=b""):
        return {
            "src_ip": self._client_ip(),
            "method": self.command,
            "path": self.path,
            "headers": dict(self.headers.items()),
            "body": body[:8192].decode("utf-8", errors="replace") if body else "",
        }

    # ---- GET: разведка (System Information Discovery, T1082) ----
    def do_GET(self):
        body = self._read_body()
        event = self._base_event(body)
        path, _query = normalize_path(self.path)
        event["api_path"] = path

        if path == "/_ping":
            event["action"] = "ping_probe"
            log_event(event)
            self._send(
                b"OK",
                code=200,
                content_type="text/plain; charset=utf-8",
                extra_headers={
                    "Api-Version": FAKE_VERSION["ApiVersion"],
                    "Docker-Experimental": "false",
                    "OSType": FAKE_VERSION["Os"],
                },
            )
        elif path == "/version":
            event["action"] = "version_probe"
            log_event(event)
            self._reply(FAKE_VERSION)
        elif path == "/info":
            event["action"] = "info_probe"
            log_event(event)
            self._reply(FAKE_INFO)
        elif path == "/containers/json":
            event["action"] = "list_containers"
            log_event(event)
            self._reply([])
        elif path == "/images/json":
            event["action"] = "list_images"
            log_event(event)
            self._reply([])
        elif re.fullmatch(r"/containers/[^/]+/json", path):
            event["action"] = "inspect_container"
            log_event(event)
            self._reply({"message": "No such container"}, 404)
        else:
            event["action"] = "unknown_get"
            log_event(event)
            self._reply({"message": "page not found"}, 404)

    def do_HEAD(self):
        path, _query = normalize_path(self.path)
        event = self._base_event()
        event["api_path"] = path
        if path == "/_ping":
            event["action"] = "ping_probe"
            log_event(event)
            self._send(
                b"OK",
                code=200,
                content_type="text/plain; charset=utf-8",
                extra_headers={"Api-Version": FAKE_VERSION["ApiVersion"]},
            )
        else:
            event["action"] = "unknown_get"
            log_event(event)
            self._reply({}, 404)

    # ---- POST: попытки создать/запустить контейнер (Deploy Container, T1610) ----
    def do_POST(self):
        body = self._read_body()
        event = self._base_event(body)
        path, query = normalize_path(self.path)
        event["api_path"] = path

        if path == "/containers/create":
            event["action"] = "create_container_attempt"
            event["container_name"] = (query.get("name") or [""])[0]
            payload = parse_json_object(body)
            if payload is None:
                event["parse_error"] = True
            else:
                event["requested_image"] = payload.get("Image")
                event["requested_cmd"] = payload.get("Cmd")
                event["requested_env"] = payload.get("Env")
                event["host_config"] = payload.get("HostConfig")
            log_event(event)
            fake_id = uuid.uuid4().hex[:12]
            self._reply({"Id": fake_id, "Warnings": []}, 201)

        elif re.fullmatch(r"/containers/[^/]+/start", path):
            event["action"] = "start_container_attempt"
            log_event(event)
            self._reply_empty(204)

        elif re.fullmatch(r"/containers/[^/]+/exec", path):
            event["action"] = "exec_attempt"
            payload = parse_json_object(body)
            if payload is None:
                event["parse_error"] = True
            else:
                event["requested_cmd"] = payload.get("Cmd")
                event["exec_attach_stdin"] = payload.get("AttachStdin")
                event["exec_tty"] = payload.get("Tty")
            log_event(event)
            self._reply({"Id": uuid.uuid4().hex}, 201)

        elif path == "/images/create":
            event["action"] = "image_pull_attempt"
            from_image = (query.get("fromImage") or [""])[0]
            tag = (query.get("tag") or [""])[0]
            event["requested_image"] = f"{from_image}:{tag}" if from_image and tag else from_image
            log_event(event)
            self._reply({"status": f"Status: Image is up to date for {event['requested_image'] or 'unknown'}"})

        else:
            event["action"] = "unknown_post"
            log_event(event)
            self._reply({"message": "not implemented"}, 501)

    def log_message(self, format, *args):
        # отключаем стандартный вывод в stderr — весь лог уходит в JSON
        return


if __name__ == "__main__":
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    server = ThreadingHTTPServer(("0.0.0.0", 2375), Handler)
    server.serve_forever()
