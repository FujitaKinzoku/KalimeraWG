#!/usr/bin/env bash
# Ставит коллекции Ansible из requirements.yml: сначала с Ansible Galaxy, а если
# Galaxy недоступен - те же версии с GitHub. 26 декабря 2026 года Galaxy отвечал
# 503 больше восемнадцати часов: чистая установка каскада и CI всё это время
# останавливались на этом шаге.
#
# С GitHub берётся не метка, а коммит из requirements-collections.lock: git
# сверяет загруженное с его хэшем, и переставленная метка ничего не подменит.
#
# Запуск: install-collections.sh [путь к ansible-galaxy]
set -Eeuo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
galaxy="${1:-ansible-galaxy}"

# Когда нужные версии уже стоят, Galaxy не опрашивается, и шаг проходит без сети.
if "$galaxy" collection install -r "$repo_root/requirements.yml"; then
    exit 0
fi

printf 'Ansible Galaxy не отдал коллекции (ошибка выше). Те же версии берутся с GitHub.\n' >&2
if ! command -v git >/dev/null 2>&1; then
    printf 'Для загрузки с GitHub нужен git, а он не установлен.\n' >&2
    exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

# Без запроса имени и пароля; загрузка, которая остановилась, обрывается. Команды
# связаны через &&: в условии if от set -e внутри функции толку нет.
fetch_commit() {
    local url="$1" commit="$2" target="$3"
    rm -rf -- "$target" &&
        git init --quiet "$target" &&
        GIT_TERMINAL_PROMPT=0 git -C "$target" \
            -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=30 \
            fetch --quiet --depth 1 "$url" "$commit" &&
        git -C "$target" -c advice.detachedHead=false checkout --quiet "$commit"
}

sources=()
while read -r name version commit; do
    [[ -n "$name" && "$name" != '#'* ]] || continue
    printf '%s %s: коммит %s\n' "$name" "$version" "$commit" >&2
    attempt=1
    until fetch_commit "https://github.com/ansible-collections/$name" "$commit" "$work/$name"; do
        if [[ $attempt -ge 3 ]]; then
            printf 'GitHub не отдал %s %s. Коллекции не установлены: повторите позже.\n' \
                "$name" "$version" >&2
            exit 1
        fi
        attempt=$((attempt + 1))
        sleep "${KALIMERA_COLLECTIONS_RETRY_SECONDS:-10}"
    done
    sources+=("$work/$name")
done < "$repo_root/requirements-collections.lock"

"$galaxy" collection install "${sources[@]}"
