"""
Анализатор логов honeypot-инфраструктуры.

Читает:
  - логи Cowrie (JSON, по одному событию в строке) из /data/logs/cowrie/
  - логи fake-docker-api (JSONL) из /data/logs/dockerapi/dockerapi.jsonl
  - логи fake-web-admin (JSONL) из /data/logs/webadmin/webadmin.jsonl

Cowrie развёрнут на порту 2222 (не 22 — хостинг не позволяет освободить
порт 22 для приманки, но ловушка в этом и не нуждается, так как изображает
отдельный внутренний SSH-сервис). Сценарий: SSH-ключ от этого сервиса
"утёк", поэтому успешный вход без длинной серии неудачных попыток
классифицируется как использование валидных учётных данных (T1078),
а не брутфорс (T1110) — см. process_cowrie() ниже.

Делает:
  - извлекает индикаторы компрометации (IP, логины, команды, хэши файлов,
    User-Agent, пути и тела HTTP-запросов)
  - сопоставляет события с тактиками/техниками MITRE ATT&CK по таблице правил
  - строит сводный отчёт: CSV с событиями + сводка по техникам (для тепловой карты)
  - пишет человекочитаемую сводку report.md

Запуск:
  python3 attck_mapper.py --cowrie-dir /data/logs/cowrie \
                           --dockerapi-log /data/logs/dockerapi/dockerapi.jsonl \
                           --webadmin-log /data/logs/webadmin/webadmin.jsonl \
                           --out-dir /data/reports
"""

import argparse
import csv
import glob
import json
import os
import re
import time
from collections import Counter
from urllib.parse import unquote_plus

# --- Таблица правил для команд интерактивной SSH-сессии (Cowrie) ---
# Шаблон -> (ATT&CK Technique ID, название, тактика). Правила проверяются
# по порядку; одна команда может соответствовать нескольким техникам
# (например, "uname -a; cat /etc/passwd"), тогда создаётся несколько строк.
RULES = [
    (re.compile(r"\bwget\b|\bcurl\b|\btftp\b.*-g", re.I),
     "T1105", "Ingress Tool Transfer", "Command and Control"),
    (re.compile(r"\buname\s+-a\b|/proc/cpuinfo|/proc/meminfo|\blscpu\b|\bhostnamectl\b|/etc/os-release|\bnproc\b", re.I),
     "T1082", "System Information Discovery", "Discovery"),
    (re.compile(r"\bwhoami\b|\bid\b(?:\s*$|\s*[;&|])|\bw\b\s*$|\bwho\b|\blast\b", re.I),
     "T1033", "System Owner/User Discovery", "Discovery"),
    (re.compile(r"\bcrontab\b|/etc/cron|>>\s*/var/spool/cron", re.I),
     "T1053.003", "Scheduled Task/Job: Cron", "Persistence"),
    (re.compile(r"authorized_keys|ssh-keygen|\.ssh/", re.I),
     "T1098.004", "Account Manipulation: SSH Authorized Keys", "Persistence"),
    (re.compile(r"xmrig|minerd|stratum\+tcp|cryptonight|kinsing|kdevtmpfsi|ccminer", re.I),
     "T1496", "Resource Hijacking", "Impact"),
    (re.compile(r"\bchmod\s+\+x\b|\bchmod\s+777\b", re.I),
     "T1222", "File and Directory Permissions Modification", "Defense Evasion"),
    (re.compile(r"\brm\s+-rf\b|\bhistory\s+-c\b|\bunset\s+HISTFILE\b", re.I),
     "T1070", "Indicator Removal", "Defense Evasion"),
    (re.compile(r"/etc/shadow|/etc/gshadow|mimikatz|secretsdump|procdump.*lsass", re.I),
     "T1003", "OS Credential Dumping", "Credential Access"),
    (re.compile(r"/etc/passwd|\bgetent\s+passwd\b|\bcut\b.*passwd", re.I),
     "T1087", "Account Discovery", "Discovery"),
    (re.compile(r"\bnmap\b|\bmasscan\b|\bzmap\b", re.I),
     "T1046", "Network Service Discovery", "Discovery"),
    (re.compile(r"\bnc\s+-[a-z]*[el]|\bncat\s+-[a-z]*[el]|/bin/sh\s+-i|\bbash\s+-i\s+>&|/dev/tcp/|socat\s+exec", re.I),
     "T1059.004", "Command and Scripting Interpreter: Unix Shell", "Execution"),
]

# События Docker API -> техника ATT&CK.
DOCKERAPI_RULES = {
    "ping_probe": ("T1595.002", "Active Scanning: Vulnerability Scanning", "Reconnaissance"),
    "create_container_attempt": ("T1610", "Deploy Container", "Defense Evasion"),
    "start_container_attempt": ("T1610", "Deploy Container", "Defense Evasion"),
    "image_pull_attempt": ("T1610", "Deploy Container", "Defense Evasion"),
    "exec_attempt": ("T1059.004", "Command and Scripting Interpreter: Unix Shell", "Execution"),
    "info_probe": ("T1082", "System Information Discovery", "Discovery"),
    "version_probe": ("T1082", "System Information Discovery", "Discovery"),
    "inspect_container": ("T1082", "System Information Discovery", "Discovery"),
    "list_containers": ("T1082", "System Information Discovery", "Discovery"),
    "list_images": ("T1082", "System Information Discovery", "Discovery"),
    "unknown_get": ("T1595.002", "Active Scanning: Vulnerability Scanning", "Reconnaissance"),
    "unknown_post": ("T1190", "Exploit Public-Facing Application", "Initial Access"),
}

# Неудачный вход — классический перебор; удачный вход (особенно без долгой
# серии неудач перед ним) — по сценарию работы расценивается как использование
# утёкшего ключа/валидных учётных данных, а не как результат подбора.
COWRIE_LOGIN_FAILED_RULE = ("T1110", "Brute Force", "Credential Access")
COWRIE_LOGIN_SUCCESS_RULE = ("T1078", "Valid Accounts", "Initial Access")

WEBADMIN_RULES = {
    "login_attempt": ("T1110.001", "Brute Force: Password Guessing", "Credential Access"),
    "view_login_page": ("T1595.002", "Active Scanning: Vulnerability Scanning", "Reconnaissance"),
    "status_probe": ("T1082", "System Information Discovery", "Discovery"),
    "known_scanner_path": ("T1595.002", "Active Scanning: Vulnerability Scanning", "Reconnaissance"),
    "unknown_get": ("T1595.002", "Active Scanning: Vulnerability Scanning", "Reconnaissance"),
    "unknown_post": ("T1190", "Exploit Public-Facing Application", "Initial Access"),
}

# payload-признаки в теле/пути запроса к веб-админке — проверяются отдельно,
# поверх action, т.к. один и тот же запрос может нести попытку инъекции.
# Строка предварительно URL-декодируется, чтобы ловить и %27, и %2e%2e.
PAYLOAD_RULES = [
    (re.compile(
        r"union\s+(?:all\s+)?select|\bor\s+1\s*=\s*1\b|'\s*or\s+'?1'?\s*=\s*'?1|'\s*--|"
        r"sleep\s*\(|benchmark\s*\(|waitfor\s+delay|information_schema|xp_cmdshell", re.I),
     "T1190", "Exploit Public-Facing Application (SQLi)", "Initial Access"),
    (re.compile(r"\.\./|\.\.\\|/etc/passwd|/etc/shadow|boot\.ini|win\.ini|proc/self/environ", re.I),
     "T1190", "Exploit Public-Facing Application (Path Traversal)", "Initial Access"),
    (re.compile(r"(?:\||;|`|\$\()\s*(?:id|whoami|uname|cat|ls|curl|wget|nc|bash|sh)\b|\$\{jndi:", re.I),
     "T1190", "Exploit Public-Facing Application (Command Injection)", "Initial Access"),
    (re.compile(r"<script|onerror\s*=|javascript:|<svg[^>]*onload", re.I),
     "T1190", "Exploit Public-Facing Application (XSS)", "Initial Access"),
]


def map_command(cmd: str):
    """Все уникальные техники ATT&CK, совпавшие с командой."""
    matches = []
    seen = set()
    for pattern, tid, name, tactic in RULES:
        if tid not in seen and pattern.search(cmd):
            matches.append((tid, name, tactic))
            seen.add(tid)
    return matches


def parse_cowrie(cowrie_dir: str):
    events = []
    if not os.path.isdir(cowrie_dir):
        return events
    paths = sorted(glob.glob(os.path.join(cowrie_dir, "cowrie.json*")))
    for path in paths:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(rec, dict):
                    events.append(rec)
    return events


def _cowrie_login_raw(ev: dict, ok: bool) -> str:
    status = "login_success" if ok else "login_failed"
    user = ev.get("username")
    if ev.get("password") is not None:
        return f"{status} user={user} pass={ev.get('password')}"
    # Вход по открытому ключу: Cowrie не кладёт password, но пишет fingerprint/key/type.
    return (
        f"{status} user={user} auth=publickey keytype={ev.get('type')} "
        f"fingerprint={ev.get('fingerprint')}"
    )


def process_cowrie(events):
    """
    Сопоставляет события Cowrie с ATT&CK.

    Логика классификации входа (ключевая для сценария "ключ утёк"):
      - cowrie.login.failed  -> T1110 Brute Force (кто-то перебирает пароли/ключи)
      - cowrie.login.success -> T1078 Valid Accounts (успешный вход
        расценивается как использование уже имеющихся — утёкших —
        учётных данных/ключа, а не как результат удачного подбора)

    Это разделение — методологическое допущение работы, а не результат
    автоматического анализа "было ли до этого много неудачных попыток
    именно с этого IP". Если нужна более строгая проверка, добавь подсчёт
    cowrie.login.failed по src_ip перед соответствующим success-событием.
    """
    rows = []
    for ev in events:
        eventid = ev.get("eventid", "")
        src_ip = ev.get("src_ip", "")
        ts = ev.get("timestamp", "")

        if eventid == "cowrie.login.failed":
            tid, name, tactic = COWRIE_LOGIN_FAILED_RULE
            rows.append({
                "ts": ts, "src_ip": src_ip, "source": "cowrie",
                "raw": _cowrie_login_raw(ev, ok=False),
                "attck_id": tid, "attck_name": name, "attck_tactic": tactic,
            })
        elif eventid == "cowrie.login.success":
            tid, name, tactic = COWRIE_LOGIN_SUCCESS_RULE
            rows.append({
                "ts": ts, "src_ip": src_ip, "source": "cowrie",
                "raw": _cowrie_login_raw(ev, ok=True),
                "attck_id": tid, "attck_name": name, "attck_tactic": tactic,
            })
        elif eventid == "cowrie.command.input":
            cmd = ev.get("input", "")
            matches = map_command(cmd)
            if not matches:
                matches = [("", "Unmapped command", "")]
            for tid, name, tactic in matches:
                rows.append({
                    "ts": ts, "src_ip": src_ip, "source": "cowrie",
                    "raw": cmd, "attck_id": tid, "attck_name": name, "attck_tactic": tactic,
                })
        elif eventid in ("cowrie.session.file_download", "cowrie.session.file_download.failed"):
            msg = ev.get("message", "")
            rows.append({
                "ts": ts, "src_ip": src_ip, "source": "cowrie",
                "raw": f"download url={ev.get('url')} shasum={ev.get('shasum')} outfile={ev.get('outfile')} {msg}".strip(),
                "attck_id": "T1105", "attck_name": "Ingress Tool Transfer",
                "attck_tactic": "Command and Control",
            })
    return rows


def parse_webadmin(path: str):
    rows = []
    if not os.path.exists(path):
        return rows
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(ev, dict):
                continue

            action = ev.get("action", "unknown")
            tid, name, tactic = WEBADMIN_RULES.get(action, ("", "Unmapped action", ""))

            # проверяем payload-признаки (SQLi/traversal/command injection/XSS)
            # в пути и теле запроса — если найдены, они приоритетнее базового действия
            haystack = unquote_plus(f"{ev.get('path', '')} {ev.get('body', '')}")
            for pattern, p_tid, p_name, p_tactic in PAYLOAD_RULES:
                if pattern.search(haystack):
                    tid, name, tactic = p_tid, p_name, p_tactic
                    break

            raw = (
                f"action={action} method={ev.get('method')} path={ev.get('path')} "
                f"ua={ev.get('user_agent')} body={ev.get('body')}"
            )
            rows.append({
                "ts": ev.get("ts_iso", ""), "src_ip": ev.get("src_ip", ""), "source": "fake-web-admin",
                "raw": raw, "attck_id": tid, "attck_name": name, "attck_tactic": tactic,
            })
    return rows


def parse_dockerapi(path: str):
    rows = []
    if not os.path.exists(path):
        return rows
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(ev, dict):
                continue

            action = ev.get("action", "unknown")
            tid, name, tactic = DOCKERAPI_RULES.get(action, ("", "Unmapped action", ""))
            raw = (
                f"action={action} method={ev.get('method')} path={ev.get('path')} "
                f"name={ev.get('container_name')} image={ev.get('requested_image')} "
                f"cmd={ev.get('requested_cmd')}"
            )
            rows.append({
                "ts": ev.get("ts_iso", ""), "src_ip": ev.get("src_ip", ""), "source": "fake-docker-api",
                "raw": raw, "attck_id": tid, "attck_name": name, "attck_tactic": tactic,
            })
    return rows


def _write_markdown_report(rows, out_path: str, generated_at: str):
    mapped = [r for r in rows if r["attck_id"]]
    technique_counter = Counter((r["attck_id"], r["attck_name"], r["attck_tactic"]) for r in mapped)
    tactic_counter = Counter(r["attck_tactic"] for r in mapped if r["attck_tactic"])
    source_counter = Counter(r["src_ip"] for r in rows if r["src_ip"])
    service_counter = Counter(r["source"] for r in rows)

    lines = [
        "# Honeypot ATT&CK — автоматическая сводка",
        "",
        f"Сформировано (UTC): {generated_at}",
        "",
        "## Итоги",
        "",
        f"- Всего событий: **{len(rows)}**",
        f"- Сопоставлено с ATT&CK: **{len(mapped)}**",
        f"- Без техники (Unmapped): **{len(rows) - len(mapped)}**",
        f"- Уникальных IP-источников: **{len(source_counter)}**",
        f"- Уникальных техник: **{len({t[0] for t in technique_counter})}**",
        f"- Уникальных тактик: **{len(tactic_counter)}**",
        "",
        "## События по приманкам",
        "",
        "| Приманка | Событий |",
        "|---|---:|",
    ]
    for source, count in service_counter.most_common():
        lines.append(f"| {source} | {count} |")

    lines += [
        "",
        "## Тактики ATT&CK",
        "",
        "| Тактика | Событий |",
        "|---|---:|",
    ]
    for tactic, count in tactic_counter.most_common():
        lines.append(f"| {tactic} | {count} |")

    lines += [
        "",
        "## Техники ATT&CK",
        "",
        "| ID | Техника | Тактика | Событий |",
        "|---|---|---|---:|",
    ]
    for (tid, name, tactic), count in sorted(technique_counter.items(), key=lambda x: (-x[1], x[0][0])):
        lines.append(f"| {tid} | {name} | {tactic} | {count} |")

    lines += [
        "",
        "## Топ источников",
        "",
        "| IP-источник | Событий |",
        "|---|---:|",
    ]
    for ip, count in source_counter.most_common(20):
        lines.append(f"| {ip} | {count} |")

    if not rows:
        lines += ["", "_Событий пока нет: логи пусты или приманки ещё не получали запросов._"]

    lines.append("")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def write_report(rows, out_dir: str):
    os.makedirs(out_dir, exist_ok=True)
    # Хронологический порядок удобнее для анализа и сравнения прогонов.
    rows = sorted(rows, key=lambda r: (r.get("ts") or "", r.get("source") or ""))

    # 1) Подробный CSV по всем событиям
    events_path = os.path.join(out_dir, "events.csv")
    with open(events_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["ts", "src_ip", "source", "raw", "attck_id", "attck_name", "attck_tactic"])
        writer.writeheader()
        for row in rows:
            writer.writerow(row)

    # 2) Сводка по техникам (для тепловой карты / ATT&CK Navigator layer)
    technique_counter = Counter((r["attck_id"], r["attck_name"], r["attck_tactic"]) for r in rows if r["attck_id"])
    summary_path = os.path.join(out_dir, "attck_summary.csv")
    with open(summary_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["attck_id", "attck_name", "attck_tactic", "count"])
        for (tid, name, tactic), count in sorted(technique_counter.items(), key=lambda x: (-x[1], x[0][0])):
            writer.writerow([tid, name, tactic, count])

    # 3) Топ источников атак
    ip_counter = Counter(r["src_ip"] for r in rows if r["src_ip"])
    ips_path = os.path.join(out_dir, "top_source_ips.csv")
    with open(ips_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["src_ip", "event_count"])
        for ip, count in ip_counter.most_common(50):
            writer.writerow([ip, count])

    # 4) ATT&CK Navigator layer (JSON) — можно загрузить на https://mitre-attack.github.io/attack-navigator/
    max_count = max([c for c in technique_counter.values()] or [1])
    layer = {
        "name": "Honeypot infra — наблюдённые техники",
        "versions": {"attack": "14", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "techniques": [
            {"techniqueID": tid, "score": count, "comment": f"{name} ({tactic})"}
            for (tid, name, tactic), count in sorted(technique_counter.items(), key=lambda x: (-x[1], x[0][0]))
        ],
        "gradient": {"colors": ["#ffffff", "#ff6666"], "minValue": 0, "maxValue": max_count},
    }
    layer_path = os.path.join(out_dir, "attck_navigator_layer.json")
    with open(layer_path, "w", encoding="utf-8") as f:
        json.dump(layer, f, ensure_ascii=False, indent=2)

    # 5) Человекочитаемая сводка
    md_path = os.path.join(out_dir, "report.md")
    _write_markdown_report(rows, md_path, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))

    return events_path, summary_path, ips_path, layer_path, md_path


def main():
    parser = argparse.ArgumentParser(description="Сопоставление логов honeypot с MITRE ATT&CK")
    parser.add_argument("--cowrie-dir", default="/data/logs/cowrie")
    parser.add_argument("--dockerapi-log", default="/data/logs/dockerapi/dockerapi.jsonl")
    parser.add_argument("--webadmin-log", default="/data/logs/webadmin/webadmin.jsonl")
    parser.add_argument("--out-dir", default="/data/reports")
    args = parser.parse_args()

    cowrie_events = parse_cowrie(args.cowrie_dir)
    rows = process_cowrie(cowrie_events)
    rows += parse_dockerapi(args.dockerapi_log)
    rows += parse_webadmin(args.webadmin_log)

    events_path, summary_path, ips_path, layer_path, md_path = write_report(rows, args.out_dir)

    print(f"[+] Обработано событий: {len(rows)}")
    print(f"[+] Подробный лог:        {events_path}")
    print(f"[+] Сводка по ATT&CK:     {summary_path}")
    print(f"[+] Топ источников:       {ips_path}")
    print(f"[+] ATT&CK Navigator:     {layer_path}")
    print(f"[+] Markdown-сводка:      {md_path}")


if __name__ == "__main__":
    main()
