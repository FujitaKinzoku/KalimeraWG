#!/usr/bin/env bash
# client-path.sh - замер пути клиента: DNS, соединение, TLS, первый байт, скорость.
#
# Запускается на устройстве с Linux (ноутбук, телефон с Termux), подключённом к
# каскаду проверяемым способом, и отдельно - без каскада (контрольный замер).
# Нужны только bash, curl и awk. Сценарии и сравнение «до и после»:
# scripts/perf/README.md.
#
#     bash client-path.sh [ключи]
#       --label ИМЯ      подпись замера в выводе (awg, vless-cdn, direct, ...)
#       --runs N         повторов каждого запроса, по умолчанию 5
#       --streams N      одновременных загрузок в замере скорости, по умолчанию 4
#       --size-mb N      объём одной загрузки, по умолчанию 25
#       --upload-mb N    объём одной отдачи, по умолчанию 5; 0 - без отдачи
#       --seconds N      наибольшая длительность одной загрузки, по умолчанию 20
#       --long N         длительный замер: N загрузок подряд (стабильность), по умолчанию 0
#       --csv ФАЙЛ       дописать строки замеров в файл CSV
#       --url URL        адрес для замера задержек (можно несколько раз)
#
# Скрипт ничего не меняет на устройстве. Адреса и имена серверов каскада он не
# знает и не печатает; в CSV попадают только подпись, время и числа.
set -u
export LC_ALL=C

label=run
runs=5
streams=4
size_mb=25
upload_mb=5
seconds=20
long_runs=0
csv=""
urls=()
# Замер скорости идёт к тому же узлу, что использует exit-path speed.
down_url='https://speed.cloudflare.com/__down?bytes=%s'
up_url='https://speed.cloudflare.com/__up'

usage() { sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; }

number() {
    [[ "$2" =~ ^[0-9]{1,5}$ ]] || { echo "$1: нужно целое число" >&2; exit 2; }
}

while (( $# )); do
    case "$1" in
        --label) label="${2:-}"; shift 2 ;;
        --runs) number "$1" "${2:-}"; runs="$2"; shift 2 ;;
        --streams) number "$1" "${2:-}"; streams="$2"; shift 2 ;;
        --size-mb) number "$1" "${2:-}"; size_mb="$2"; shift 2 ;;
        --upload-mb) number "$1" "${2:-}"; upload_mb="$2"; shift 2 ;;
        --seconds) number "$1" "${2:-}"; seconds="$2"; shift 2 ;;
        --long) number "$1" "${2:-}"; long_runs="$2"; shift 2 ;;
        --csv) csv="${2:-}"; shift 2 ;;
        --url) urls+=("${2:-}"); shift 2 ;;
        --help|-h) usage; exit 0 ;;
        *) echo "Неизвестный ключ: $1" >&2; usage >&2; exit 2 ;;
    esac
done
[[ "$label" =~ ^[A-Za-z0-9._-]{1,32}$ ]] || { echo '--label: латинские буквы, цифры, точка, дефис, до 32 знаков' >&2; exit 2; }
(( runs >= 1 && streams >= 1 && size_mb >= 1 && seconds >= 2 )) || { echo 'Числа должны быть положительными' >&2; exit 2; }
for tool in curl awk; do
    command -v "$tool" >/dev/null 2>&1 || { echo "Не найдена программа: $tool" >&2; exit 2; }
done
if (( ${#urls[@]} == 0 )); then
    # Зарубежный узел, российский узел и узел с близкой точкой присутствия.
    urls=('https://www.cloudflare.com/cdn-cgi/trace' 'https://ya.ru/' 'https://www.google.com/generate_204')
fi

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
stamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

record() {
    # record ВИД ЦЕЛЬ ЗНАЧЕНИЕ ЕДИНИЦА
    [[ -z "$csv" ]] || printf '%s,%s,%s,%s,%s,%s\n' "$stamp" "$label" "$1" "$2" "$3" "$4" >>"$csv"
}

# Медиана, наименьшее и наибольшее из чисел во входном потоке.
summary() {
    sort -n | awk '
        { value[NR] = $1 }
        END {
            if (NR == 0) { print "- - -"; exit }
            middle = (NR % 2) ? value[(NR + 1) / 2] : (value[NR / 2] + value[NR / 2 + 1]) / 2
            printf "%.1f %.1f %.1f\n", middle, value[1], value[NR]
        }'
}

host_of() { local rest="${1#*://}"; printf '%s' "${rest%%/*}"; }

echo "== Замер пути клиента: $label, $stamp"
echo "повторов $runs, потоков $streams, загрузка $size_mb МБ, отдача $upload_mb МБ"
echo
echo "== Задержки, мс: медиана (наименьшее - наибольшее)"
# Заголовок выровнен вручную: printf считает ширину в байтах, а не в знаках.
echo 'узел                         DNS                    соединение             TLS                    первый байт            ошибки'
for url in "${urls[@]}"; do
    host="$(host_of "$url")"
    : >"$work/dns"; : >"$work/tcp"; : >"$work/tls"; : >"$work/ttfb"
    errors=0
    for (( attempt = 1; attempt <= runs; attempt++ )); do
        # Новое соединение на каждый запрос: иначе DNS и TLS были бы нулевыми.
        if line="$(curl --silent --output /dev/null --max-time 15 --no-keepalive \
                --write-out '%{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer}' \
                "$url" 2>/dev/null)"; then
            read -r dns tcp tls ttfb <<<"$line"
            awk -v a="$dns" 'BEGIN { printf "%.1f\n", a * 1000 }' >>"$work/dns"
            awk -v a="$dns" -v b="$tcp" 'BEGIN { printf "%.1f\n", (b - a) * 1000 }' >>"$work/tcp"
            awk -v a="$tcp" -v b="$tls" 'BEGIN { printf "%.1f\n", (b > a ? b - a : 0) * 1000 }' >>"$work/tls"
            awk -v a="$ttfb" 'BEGIN { printf "%.1f\n", a * 1000 }' >>"$work/ttfb"
        else
            errors=$((errors + 1))
        fi
    done
    row=()
    for kind in dns tcp tls ttfb; do
        read -r middle low high < <(summary <"$work/$kind")
        row+=("$middle ($low - $high)")
        record "$kind" "$host" "$middle" ms
    done
    printf '%-28s %-22s %-22s %-22s %-22s %s\n' "$host" "${row[0]}" "${row[1]}" "${row[2]}" "${row[3]}" "$errors"
    record errors "$host" "$errors" count
done

# Скорость загрузки: одно соединение и несколько одновременных.
download() {
    # download ЧИСЛО_ПОТОКОВ -> Мбит/с суммарно и число ошибок
    local count="$1" index bytes=$((size_mb * 1000000)) total=0 failed=0 speed
    local -a pids=()
    for (( index = 1; index <= count; index++ )); do
        # shellcheck disable=SC2059
        curl --silent --output /dev/null --max-time "$seconds" \
            --write-out '%{speed_download}\n' "$(printf "$down_url" "$bytes")" >"$work/down.$index" 2>/dev/null &
        pids+=("$!")
    done
    for index in "${!pids[@]}"; do
        # Код 28 - истёк срок: загрузка шла весь срок, скорость посчитана верно.
        wait "${pids[$index]}" || { [[ $? -eq 28 ]] || failed=$((failed + 1)); }
    done
    for (( index = 1; index <= count; index++ )); do
        speed="$(tail -n 1 "$work/down.$index" 2>/dev/null || true)"
        [[ "$speed" =~ ^[0-9.]+$ ]] || speed=0
        total="$(awk -v a="$total" -v b="$speed" 'BEGIN { printf "%.3f", a + b * 8 / 1000000 }')"
    done
    printf '%s %s\n' "$total" "$failed"
}

echo
echo "== Скорость загрузки, Мбит/с"
read -r single single_failed < <(download 1)
printf 'одно соединение:      %8.1f (ошибок %s)\n' "$single" "$single_failed"
record download_1 speed "$single" mbit
if (( streams > 1 )); then
    read -r multi multi_failed < <(download "$streams")
    printf '%s соединений вместе: %8.1f (ошибок %s)\n' "$streams" "$multi" "$multi_failed"
    record "download_$streams" speed "$multi" mbit
fi

if (( upload_mb > 0 )); then
    echo
    echo "== Скорость отдачи, Мбит/с"
    head -c "$((upload_mb * 1000000))" /dev/zero >"$work/payload"
    if speed="$(curl --silent --output /dev/null --max-time "$seconds" --data-binary "@$work/payload" \
            --write-out '%{speed_upload}' "$up_url" 2>/dev/null)" && [[ "$speed" =~ ^[0-9.]+$ ]]; then
        upload="$(awk -v a="$speed" 'BEGIN { printf "%.1f", a * 8 / 1000000 }')"
        printf 'одно соединение:      %8s\n' "$upload"
        record upload_1 speed "$upload" mbit
    else
        echo 'отдача не измерена: узел не принял запрос'
    fi
fi

if (( long_runs > 0 )); then
    echo
    echo "== Длительный замер: $long_runs загрузок подряд, Мбит/с"
    : >"$work/long"
    stalls=0
    for (( attempt = 1; attempt <= long_runs; attempt++ )); do
        read -r speed failed < <(download 1)
        printf '%s\n' "$speed" >>"$work/long"
        # Загрузка медленнее 1 Мбит/с или с ошибкой - замирание соединения.
        if (( failed > 0 )) || awk -v a="$speed" 'BEGIN { exit !(a < 1) }'; then
            stalls=$((stalls + 1))
        fi
    done
    read -r middle low high < <(summary <"$work/long")
    printf 'медиана %s, наименьшее %s, наибольшее %s, замираний %s из %s\n' "$middle" "$low" "$high" "$stalls" "$long_runs"
    record long_median speed "$middle" mbit
    record long_min speed "$low" mbit
    record long_stalls speed "$stalls" count
fi
echo
echo "== Конец замера"
