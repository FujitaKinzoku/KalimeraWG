#!/usr/bin/env bash
set -Eeuo pipefail

readonly REPOSITORY_URL="https://github.com/FujitaKinzoku/KalimeraWG.git"
readonly REPOSITORY_REF="${KALIMERA_VERSION:-v3.12.1}"
readonly INSTALL_DIR="${KALIMERA_DIR:-/root/KalimeraWG}"

fail() {
    printf 'Ошибка: %s\n' "$*" >&2
    exit 1
}

(( EUID == 0 )) || fail 'запустите установку от root'

[[ -r /etc/os-release ]] || fail 'не удалось определить операционную систему'
# shellcheck disable=SC1091
source /etc/os-release
[[ "${ID:-}" == ubuntu && "${VERSION_ID:-}" == 24.04 ]] ||
    fail 'требуется чистая Ubuntu 24.04 LTS'

if [[ -e "$INSTALL_DIR" ]]; then
    fail "каталог $INSTALL_DIR уже существует; продолжить установку: cd $INSTALL_DIR && ./deploy --resume (если мастер оборвался до первых изменений на серверах: ./deploy)"
fi

printf '%s\n' 'Установка Git и сертификатов...'
export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::Retries=5 -o DPkg::Lock::Timeout=600 update
apt-get -o Acquire::Retries=5 -o DPkg::Lock::Timeout=600 \
    install -y --no-install-recommends git ca-certificates

printf '%s\n' 'Загрузка KalimeraWG...'
git clone --depth 1 --branch "$REPOSITORY_REF" "$REPOSITORY_URL" "$INSTALL_DIR"

installed_version="$(tr -d '[:space:]' < "$INSTALL_DIR/VERSION")"
expected_version="${REPOSITORY_REF#v}"
[[ "$installed_version" == "$expected_version" ]] ||
    fail "версия файлов $installed_version не совпадает с выбранным выпуском $REPOSITORY_REF"

chmod 0755 "$INSTALL_DIR/deploy"

printf 'Запуск KalimeraWG v%s...\n' "$installed_version"
cd "$INSTALL_DIR"
# При запуске «curl ... | bash» стандартный ввод - канал с этим сценарием, уже
# прочитанный до конца: мастер установки получил бы конец файла вместо ответов.
# Ответы читаются с терминала, из которого запущена установка.
if [[ ! -t 0 ]]; then
    if [[ -r /dev/tty && -w /dev/tty ]] && : </dev/tty 2>/dev/null; then
        exec ./deploy </dev/tty
    fi
    fail "мастеру установки нужен терминал. Запустите его сами: cd $INSTALL_DIR && ./deploy"
fi
exec ./deploy
