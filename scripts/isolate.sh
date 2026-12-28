#!/usr/bin/env bash
# Изоляция honeypot-сети: запрещаем приманкам доступ во внутренние сети
# и ограничиваем исходящие соединения, чтобы их нельзя было использовать
# как плацдарм для атак на другие хосты.
#
# Запускать на хосте ВМ/VPS (не внутри контейнера) с правами root,
# ПОСЛЕ того как docker compose создал сеть honeynet.
#
# Скрипт сам определяет подсеть сети honeypot-infra_honeynet (или сети с
# compose-меткой honeynet) и идемпотентно переустанавливает свои правила:
# повторный запуск не плодит дубликаты.
#
# Проверка результата: iptables -L DOCKER-USER -n -v --line-numbers

set -euo pipefail

TAG="honeynet-isolate"

if [ "$(id -u)" -ne 0 ]; then
  echo "[!] Запусти от root: sudo bash $0" >&2
  exit 1
fi
command -v iptables >/dev/null 2>&1 || { echo "[!] iptables не найден" >&2; exit 1; }
iptables -S DOCKER-USER >/dev/null 2>&1 || {
  echo "[!] Цепочка DOCKER-USER не найдена. Сначала запусти Docker Compose." >&2
  exit 1
}

echo "[*] Текущие Docker-сети:"
docker network ls

NETWORK_REF="${HONEYNET_NETWORK:-}"
if [ -z "$NETWORK_REF" ]; then
  if docker network inspect honeypot-infra_honeynet >/dev/null 2>&1; then
    NETWORK_REF="honeypot-infra_honeynet"
  else
    NETWORK_REF="$(docker network ls --filter label=com.docker.compose.network=honeynet -q | head -n 1)"
  fi
fi

if [ -z "$NETWORK_REF" ]; then
  echo "[!] Сеть honeynet не найдена. Запусти: docker compose up -d --build" >&2
  exit 1
fi

SUBNET="$(docker network inspect "$NETWORK_REF" --format '{{range .IPAM.Config}}{{.Subnet}}{{"\n"}}{{end}}' \
  | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$' | head -n 1 || true)"

if [ -z "$SUBNET" ]; then
  echo "[!] Не удалось определить IPv4-подсеть сети $NETWORK_REF" >&2
  exit 1
fi

echo "[*] Сеть: $NETWORK_REF, подсеть: $SUBNET"

# Удаляем только свои старые правила (помечены комментарием $TAG).
remove_old_rules() {
  local line
  while true; do
    # Номер строки надёжнее разбора `iptables -S`: в правиле с LOG есть
    # кавычки (--log-prefix "..."), и повторный iptables $rule не совпадает.
    line="$(iptables -L DOCKER-USER -n --line-numbers 2>/dev/null \
      | awk -v tag="$TAG" 'index($0, tag) {print $1; exit}')"
    [ -n "$line" ] || break
    iptables -D DOCKER-USER "$line"
  done
}

remove_old_rules

# Правила перечислены СВЕРХУ ВНИЗ в итоговом порядке цепочки DOCKER-USER.
# Вставлять будем с конца в позицию 1, чтобы сохранить этот порядок.
RULES=(
  # 1. Разрешаем трафик внутри самой honeynet (включая шлюз 172.20.0.1 —
  #    это нужно для локального тестового HTTP-сервера и отладки).
  "-s $SUBNET -d $SUBNET -m comment --comment $TAG -j ACCEPT"
  # 2. Частные и link-local сети (включая cloud metadata 169.254.169.254) — DROP.
  "-s $SUBNET -d 10.0.0.0/8 -m limit --limit 5/min -m comment --comment $TAG -j LOG --log-prefix HONEYNET-PRIVATE-DROP: --log-level 4"
  "-s $SUBNET -d 10.0.0.0/8 -m comment --comment $TAG -j DROP"
  "-s $SUBNET -d 172.16.0.0/12 -m limit --limit 5/min -m comment --comment $TAG -j LOG --log-prefix HONEYNET-PRIVATE-DROP: --log-level 4"
  "-s $SUBNET -d 172.16.0.0/12 -m comment --comment $TAG -j DROP"
  "-s $SUBNET -d 192.168.0.0/16 -m limit --limit 5/min -m comment --comment $TAG -j LOG --log-prefix HONEYNET-PRIVATE-DROP: --log-level 4"
  "-s $SUBNET -d 192.168.0.0/16 -m comment --comment $TAG -j DROP"
  "-s $SUBNET -d 169.254.0.0/16 -m limit --limit 5/min -m comment --comment $TAG -j LOG --log-prefix HONEYNET-PRIVATE-DROP: --log-level 4"
  "-s $SUBNET -d 169.254.0.0/16 -m comment --comment $TAG -j DROP"
  # 3. Исходящие NEW TCP-соединения — не более 20/мин (burst 40).
  "-s $SUBNET -p tcp -m conntrack --ctstate NEW -m limit --limit 20/min --limit-burst 40 -m comment --comment $TAG -j ACCEPT"
  # 4. Всё, что превысило лимит, логируем (не чаще 5/мин) и дропаем.
  "-s $SUBNET -p tcp -m conntrack --ctstate NEW -m limit --limit 5/min -m comment --comment $TAG -j LOG --log-prefix HONEYNET-RATE-DROP: --log-level 4"
  "-s $SUBNET -p tcp -m conntrack --ctstate NEW -m comment --comment $TAG -j DROP"
)

for ((i = ${#RULES[@]} - 1; i >= 0; i--)); do
  read -r -a argv <<< "${RULES[$i]}"
  iptables -I DOCKER-USER 1 "${argv[@]}"
done

echo "[+] Готово. Правила в DOCKER-USER:"
iptables -L DOCKER-USER -n -v --line-numbers
echo
echo "[!] Напоминание: порт 22 не используется приманками — настоящий sshd"
echo "    хостинга его занимает, и это не меняем. Приманки слушают порты"
echo "    2222 (Cowrie, сценарий 'утёкший SSH-ключ'), 2375 (fake-docker-api)"
echo "    и 8080 (fake-web-admin)."
echo "[!] Правила DOCKER-USER живут до перезагрузки хоста/ВМ; после рестарта"
echo "    запусти скрипт повторно."
