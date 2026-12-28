#!/usr/bin/env bash
# Подготовка каталогов для приманок перед первым запуском.
# Запускать на хосте/ВМ от root: sudo bash scripts/prepare.sh
#
# Контейнеры работают не от root, а bind-mount каталоги создаются
# Docker'ом от root. Без этого шага Cowrie (uid 999) и fake-* (nobody,
# uid 65534) не смогут писать логи, и приманки будут падать/молчать.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ "$(id -u)" -ne 0 ]; then
  echo "[!] Запусти от root: sudo bash $0" >&2
  exit 1
fi

echo "[*] Готовлю каталоги логов и загрузок в $ROOT"

install -d -m 755 "$ROOT/logs/cowrie" "$ROOT/downloads"
install -d -m 755 "$ROOT/logs/dockerapi" "$ROOT/logs/webadmin"
install -d -m 755 "$ROOT/reports"

# uid/gid внутри образов:
#   cowrie/cowrie:latest -> 999:999
#   python:3.12-slim + USER nobody -> 65534:65534
chown -R 999:999 "$ROOT/logs/cowrie" "$ROOT/downloads"
chown -R 65534:65534 "$ROOT/logs/dockerapi" "$ROOT/logs/webadmin"

if [ -f "$ROOT/leaked-key/leaked_ci_key" ]; then
  chmod 600 "$ROOT/leaked-key/leaked_ci_key" || true
fi

echo "[+] Каталоги готовы:"
ls -ld "$ROOT/logs/cowrie" "$ROOT/logs/dockerapi" "$ROOT/logs/webadmin" "$ROOT/downloads" "$ROOT/reports"
