#!/usr/bin/env bash

# Установка идёт от root. Хостер нередко даёт только пользователя с sudo: тогда
# сценарий сам продолжает работу от root через sudo. Пароль sudo спрашивает на
# терминале сам. Блок стоит первым и ни на что ниже не опирается: при запуске
# «curl ... | bash» сценарий приходит стандартным вводом, запустить его заново
# нельзя, и оболочка root дочитывает его продолжение из того же ввода.
# KALIMERA_VERSION и KALIMERA_DIR передаются явно: sudo окружение не сохраняет.
if (( EUID != 0 )) && [[ -z "${KALIMERA_INSTALL_AS_ROOT:-}" ]]; then
    if ! command -v sudo >/dev/null 2>&1; then
        printf 'Ошибка: %s\n' 'установке нужны права root, а команды sudo на этом сервере нет. Станьте root командой «su -» и повторите установку' >&2
        exit 1
    fi
    root_environment=(KALIMERA_INSTALL_AS_ROOT=1)
    [[ -z "${KALIMERA_VERSION:-}" ]] || root_environment+=("KALIMERA_VERSION=$KALIMERA_VERSION")
    [[ -z "${KALIMERA_DIR:-}" ]] || root_environment+=("KALIMERA_DIR=$KALIMERA_DIR")
    # Как продолжить от root, зависит от того, откуда оболочка читает сценарий.
    # Оболочка root без сценария осталась бы ждать команд на терминале либо
    # молча завершилась бы, поэтому неизвестный способ запуска - отказ.
    script_source="${BASH_SOURCE[0]:-}"
    if [[ -f "$script_source" && -r "$script_source" && "$script_source" != /dev/* && "$script_source" != /proc/* ]]; then
        # Файл на диске: запускается заново.
        script_from='file'
    elif [[ -z "$script_source" && -n "${BASH_EXECUTION_STRING:-}" ]]; then
        # bash -c "$(curl ...)": текст сценария целиком лежит в переменной оболочки.
        script_from='text'
    elif [[ -p "$script_source" && "$script_source" == "$0" ]]; then
        # bash <(curl ...): сценарий читается из канала, а sudo закрыл бы его
        # дескриптор. Продолжение сценария передаётся стандартным вводом.
        script_from='pipe'
    elif [[ -z "$script_source" && $- == *s* && ! -t 0 ]]; then
        # curl ... | bash: продолжение сценария уже в стандартном вводе.
        script_from='input'
    else
        printf 'Ошибка: %s\n' 'установке нужны права root, а продолжить её через sudo при таком способе запуска нельзя. Станьте root командой «sudo -i» и повторите ту же команду установки' >&2
        exit 1
    fi
    printf '%s\n' 'Установка выполняется от root: переключение через sudo...'
    case "$script_from" in
        file) exec sudo -H env "${root_environment[@]}" bash "$script_source" "$@" ;;
        text) exec sudo -H env "${root_environment[@]}" bash -s -- "$@" <<<"$BASH_EXECUTION_STRING" ;;
        pipe) exec sudo -H env "${root_environment[@]}" bash -s -- "$@" <"$script_source" ;;
        input) exec sudo -H env "${root_environment[@]}" bash -s -- "$@" ;;
    esac
fi

set -Eeuo pipefail

readonly REPOSITORY_URL="https://github.com/FujitaKinzoku/KalimeraWG.git"
readonly REPOSITORY_REF="${KALIMERA_VERSION:-v4.1.1}"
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
