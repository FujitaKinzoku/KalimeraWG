#!/usr/bin/env bash
# perf-snapshot.sh - где упирается скорость во время теста. Только читает.
#
# Запуск под root одновременно на FRONT, ENTRY и EXIT (три окна SSH):
#     sudo bash perf-snapshot.sh [секунды, по умолчанию 20]
# и сразу после запуска - тест скорости на телефоне, чтобы скачивание попало в
# окно замера. Для AmneziaWG и для VLESS - отдельные запуски.
#
# Скрипт ничего не меняет и не пишет на диск. Адреса, ключи и параметры
# маскировки не печатаются: у соединений видны только имя программы, местный
# порт и вид второй стороны.
set -u
export LC_ALL=C

secs="${1:-20}"
if ! [[ "$secs" =~ ^[0-9]+$ ]] || (( secs < 5 || secs > 120 )); then
    echo "Число секунд: от 5 до 120" >&2
    exit 2
fi
if (( EUID != 0 )); then
    echo "Нужен root: sudo bash $0" >&2
    exit 2
fi

have() { command -v "$1" >/dev/null 2>&1; }
tick="$(getconf CLK_TCK 2>/dev/null || echo 100)"

snap_cpu() { grep '^cpu' /proc/stat; }
snap_softnet() { cat /proc/net/softnet_stat; }
snap_nstat() { if have nstat; then nstat -asz 2>/dev/null | awk 'NR > 1 {print $1, $2}'; fi; }
snap_ss() { if have ss; then ss -tiHn -p 2>/dev/null; fi; }
snap_net() {
    local path dev
    for path in /sys/class/net/*; do
        dev="${path##*/}"
        [[ "$dev" == lo ]] && continue
        printf '%s %s %s %s %s %s %s\n' "$dev" \
            "$(cat "$path/statistics/rx_bytes")" "$(cat "$path/statistics/rx_packets")" \
            "$(cat "$path/statistics/rx_dropped")" \
            "$(cat "$path/statistics/tx_bytes")" "$(cat "$path/statistics/tx_packets")" \
            "$(cat "$path/statistics/tx_dropped")"
    done
}
# Процессорное время по именам программ: поля 14 и 15 файла stat (utime, stime).
# Файлы читает cat, а не сам awk: процесс, завершившийся между составлением
# списка и чтением, mawk считает ошибкой и выходит без результата - на сервере
# с частыми короткими задачами список программ оставался пустым.
snap_proc() {
    cat /proc/[0-9]*/stat 2>/dev/null | awk '
        {
            s = $0; p = 0
            while ((i = index(substr(s, p + 1), ")")) > 0) p += i
            o = index(s, "(")
            comm = substr(s, o + 1, p - o - 1)
            split(substr(s, p + 2), f, " ")
            if (comm ~ /wg-crypt/) comm = "ядро:wg-crypt"
            else if (comm ~ /^kworker/) comm = "ядро:kworker"
            else if (comm ~ /^ksoftirqd/) comm = "ядро:ksoftirqd"
            ticks[comm] += f[12] + f[13]
        }
        END { for (c in ticks) printf "%s\t%d\n", c, ticks[c] }
    '
}

echo "== Сервер"
printf 'ядро %s, процессоров %s, виртуализация %s\n' \
    "$(uname -r)" "$(nproc)" "$(systemd-detect-virt 2>/dev/null || echo '?')"
awk '/^MemTotal|^MemAvailable/ {printf "%s %d МБ  ", $1, $2 / 1024} END {print ""}' /proc/meminfo
printf 'нагрузка (1, 5, 15 минут): %s\n' "$(cut -d' ' -f1-3 /proc/loadavg)"
running=()
for name in nginx xray sing-box usque dnsmasq unbound; do
    pgrep -x "$name" >/dev/null 2>&1 && running+=("$name")
done
printf 'работают: %s\n' "${running[*]:-ничего из списка}"
if pgrep -x usque >/dev/null 2>&1; then
    echo 'WARP: транспорт MASQUE (процесс usque)'
fi

echo
echo "== Параметры ядра"
for key in \
    net.ipv4.tcp_congestion_control net.core.default_qdisc \
    net.ipv4.tcp_rmem net.ipv4.tcp_wmem net.core.rmem_max net.core.wmem_max \
    net.core.rmem_default net.core.wmem_default net.ipv4.tcp_mem net.ipv4.udp_mem \
    net.ipv4.tcp_notsent_lowat net.ipv4.tcp_slow_start_after_idle \
    net.ipv4.tcp_mtu_probing net.ipv4.tcp_ecn net.ipv4.tcp_fastopen \
    net.core.netdev_max_backlog net.core.netdev_budget net.core.netdev_budget_usecs \
    net.netfilter.nf_conntrack_max net.netfilter.nf_conntrack_count; do
    value="$(sysctl -n "$key" 2>/dev/null | tr '\t' ' ')"
    printf '%s = %s\n' "$key" "${value:--}"
done

echo
echo "== Интерфейсы"
for path in /sys/class/net/*; do
    dev="${path##*/}"
    [[ "$dev" == lo ]] && continue
    [[ "$(cat "$path/operstate" 2>/dev/null)" == down ]] && continue
    qdisc="$(tc qdisc show dev "$dev" 2>/dev/null | awk 'NR == 1 {print $2}')"
    rxq="$(find "$path/queues" -maxdepth 1 -name 'rx-*' 2>/dev/null | wc -l)"
    txq="$(find "$path/queues" -maxdepth 1 -name 'tx-*' 2>/dev/null | wc -l)"
    rps="$(cat "$path/queues/rx-0/rps_cpus" 2>/dev/null || echo -)"
    driver=-
    offloads=
    if have ethtool; then
        driver="$(ethtool -i "$dev" 2>/dev/null | awk '/^driver:/ {print $2}')"
        offloads="$(ethtool -k "$dev" 2>/dev/null | awk -F': ' '
            /^tcp-segmentation-offload:/ {split($2, v, " "); printf "tso=%s ", v[1]}
            /^generic-segmentation-offload:/ {split($2, v, " "); printf "gso=%s ", v[1]}
            /^generic-receive-offload:/ {split($2, v, " "); printf "gro=%s ", v[1]}
            /^rx-udp-gro-forwarding:/ {split($2, v, " "); printf "udp-gro-fwd=%s ", v[1]}
            /^tx-udp-segmentation:/ {split($2, v, " "); printf "udp-seg=%s ", v[1]}
            /^rx-gro-list:/ {split($2, v, " "); printf "gro-list=%s ", v[1]}')"
    fi
    printf '%-12s mtu %-5s qdisc %-9s очередей rx/tx %s/%s  rps %s  драйвер %s\n' \
        "$dev" "$(cat "$path/mtu")" "${qdisc:--}" "$rxq" "$txq" "$rps" "${driver:--}"
    [[ -n "$offloads" ]] && printf '             %s\n' "$offloads"
done
have ethtool || echo '(ethtool не установлен: разгрузки сетевой карты не показаны)'

cpu1="$(snap_cpu)"
softnet1="$(snap_softnet)"
nstat1="$(snap_nstat)"
net1="$(snap_net)"
proc1="$(snap_proc)"

echo
echo ">>> Окно замера $secs с: запустите тест скорости на телефоне СЕЙЧАС <<<"
# Соединения снимаются каждые две секунды: тест скорости закрывает свои
# соединения раньше конца окна, и один снимок в конце их бы не увидел.
step=2
ss_samples="@@SNAP"$'\n'"$(snap_ss)"
elapsed=0
while (( elapsed < secs )); do
    pause=$(( secs - elapsed < step ? secs - elapsed : step ))
    sleep "$pause"
    elapsed=$(( elapsed + pause ))
    ss_samples+=$'\n'"@@SNAP"$'\n'"$(snap_ss)"
done

cpu2="$(snap_cpu)"
softnet2="$(snap_softnet)"
nstat2="$(snap_nstat)"
net2="$(snap_net)"
proc2="$(snap_proc)"

echo
echo "== Процессор за окно, % (steal - время, отнятое хостером)"
awk '
    FNR == NR { for (i = 2; i <= 9; i++) a[$1, i] = $i; next }
    {
        total = 0
        for (i = 2; i <= 9; i++) { d[i] = $i - a[$1, i]; total += d[i] }
        if (total <= 0) next
        printf "%-6s польз %5.1f  ядро %5.1f  прерывания %5.1f  steal %5.1f  простой %5.1f\n", \
            $1, (d[2] + d[3]) * 100 / total, d[4] * 100 / total, \
            (d[7] + d[8]) * 100 / total, d[9] * 100 / total, (d[5] + d[6]) * 100 / total
    }
' <(printf '%s\n' "$cpu1") <(printf '%s\n' "$cpu2")

echo
echo "== Программы: % одного ядра за окно (от 1%)"
awk -F'\t' -v secs="$secs" -v tick="$tick" '
    FNR == NR { a[$1] = $2; next }
    {
        share = ($2 - a[$1]) / tick / secs * 100
        if (share >= 1) { n++; name[n] = $1; value[n] = share }
    }
    END {
        for (k = 1; k <= 10 && k <= n; k++) {
            best = 0
            for (i = 1; i <= n; i++) if (!used[i] && (best == 0 || value[i] > value[best])) best = i
            if (best == 0) break
            used[best] = 1
            printf "%-22s %6.1f\n", name[best], value[best]
        }
        if (n == 0) print "нет программ с долей от 1%"
    }
' <(printf '%s\n' "$proc1") <(printf '%s\n' "$proc2")

echo
echo "== Интерфейсы за окно"
awk -v secs="$secs" '
    FNR == NR { for (i = 2; i <= 7; i++) a[$1, i] = $i; next }
    {
        rxb = $2 - a[$1, 2]; rxp = $3 - a[$1, 3]; rxd = $4 - a[$1, 4]
        txb = $5 - a[$1, 5]; txp = $6 - a[$1, 6]; txd = $7 - a[$1, 7]
        if (rxp + txp < 50) next
        printf "%-12s приём %7.1f Мбит/с %6.1f тыс.пак/с ср.пакет %4d потери %d | отправка %7.1f Мбит/с %6.1f тыс.пак/с ср.пакет %4d потери %d\n", \
            $1, rxb * 8 / secs / 1e6, rxp / secs / 1000, (rxp ? rxb / rxp : 0), rxd, \
            txb * 8 / secs / 1e6, txp / secs / 1000, (txp ? txb / txp : 0), txd
    }
' <(printf '%s\n' "$net1") <(printf '%s\n' "$net2")

echo
echo "== Очереди отправки (tc): потери и превышения с начала работы"
for path in /sys/class/net/*; do
    dev="${path##*/}"
    [[ "$dev" == lo ]] && continue
    tc -s qdisc show dev "$dev" 2>/dev/null | awk -v dev="$dev" '
        /^qdisc/ { kind = $2 }
        /dropped/ {
            gsub(/[(),]/, "")
            for (i = 1; i <= NF; i++) {
                if ($i == "dropped") dropped = $(i + 1)
                if ($i == "overlimits") over = $(i + 1)
                if ($i == "requeues") requeues = $(i + 1)
            }
            if (dropped + over + requeues > 0 && !seen[kind]++)
                printf "%-12s %-9s потери %s превышения %s повторы %s\n", dev, kind, dropped, over, requeues
        }'
done

echo
echo "== Ядро: очередь приёма пакетов (softnet) за окно"
awk '
    function hex(s,   n, i, c, v) {
        n = 0
        s = tolower(s)
        for (i = 1; i <= length(s); i++) {
            c = substr(s, i, 1)
            v = index("0123456789abcdef", c) - 1
            if (v < 0) break
            n = n * 16 + v
        }
        return n
    }
    FNR == NR { d1[FNR] = hex($2); s1[FNR] = hex($3); next }
    { drop += hex($2) - d1[FNR]; squeeze += hex($3) - s1[FNR] }
    END { printf "потеряно пакетов %d, исчерпан бюджет обработки %d раз\n", drop, squeeze }
' <(printf '%s\n' "$softnet1") <(printf '%s\n' "$softnet2")

echo
echo "== Счётчики TCP, UDP и дробления за окно (только изменившиеся)"
if [[ -n "$nstat1" ]]; then
    awk '
        BEGIN {
            split("TcpOutSegs TcpRetransSegs TcpExtTCPTimeouts TcpExtTCPLossProbes " \
                  "TcpExtTCPLostRetransmit TcpExtTCPBacklogDrop TcpExtTCPRcvQDrop " \
                  "TcpExtTCPRcvCollapsed TcpExtPruneCalled TcpExtTCPToZeroWindowAdv " \
                  "TcpExtTCPWantZeroWindowAdv TcpExtListenDrops UdpInErrors " \
                  "UdpRcvbufErrors UdpSndbufErrors IpFragCreates IpFragOKs IpFragFails " \
                  "IpReasmReqds IpReasmOKs IpReasmFails IpOutDiscards IpInDiscards", want, " ")
            for (i in want) keep[want[i]] = 1
        }
        FNR == NR { a[$1] = $2; next }
        ($1 in keep) && ($2 - a[$1] > 0) {
            printf "%-28s +%d\n", $1, $2 - a[$1]
            if ($1 == "TcpOutSegs") out = $2 - a[$1]
            if ($1 == "TcpRetransSegs") re = $2 - a[$1]
        }
        END { if (out > 0) printf "повторная отправка TCP: %.2f%% сегментов\n", re * 100 / out }
    ' <(printf '%s\n' "$nstat1") <(printf '%s\n' "$nstat2")
else
    echo 'nstat не найден'
fi

echo
echo "== Соединения TCP с наибольшим трафиком за окно"
echo "(программа, местный порт, вторая сторона; скорости в Мбит/с)"
if have ss; then
    awk -v step="$step" '
        function field(name,   m) {
            if (match(info, "(^|[ \t])" name ":[^ ]+")) {
                m = substr(info, RSTART, RLENGTH)
                sub(/^[ \t]/, "", m)
                return substr(m, length(name) + 2)
            }
            return "-"
        }
        function spaced(name,   m) {
            if (match(info, "(^|[ \t])" name " [^ ]+")) {
                m = substr(info, RSTART, RLENGTH)
                sub(/^[ \t]/, "", m)
                return substr(m, length(name) + 2)
            }
            return "-"
        }
        function kind(peer) {
            if (peer ~ /^127\./ || peer ~ /^\[::1\]/) return "этот сервер"
            if (peer ~ /^10\./ || peer ~ /^192\.168\./ || peer ~ /^172\.(1[6-9]|2[0-9]|3[01])\./ ||
                peer ~ /^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\./) return "туннель/частная сеть"
            return "внешний адрес"
        }
        # Первый снимок - точка отсчёта; у соединения, открытого позже, отсчёт
        # от нуля. Запоминается последнее состояние каждого соединения.
        function flush() {
            if (key == "") return
            sent = field("bytes_acked"); got = field("bytes_received")
            if (sent == "-") sent = 0
            if (got == "-") got = 0
            if (!(key in first)) {
                first[key] = pass
                base_s[key] = (pass == 1 ? sent : 0)
                base_r[key] = (pass == 1 ? got : 0)
            }
            last[key] = pass
            last_s[key] = sent; last_r[key] = got
            last_info[key] = info; last_proc[key] = proc
            last_port[key] = lport; last_peer[key] = peer
            key = ""
        }
        function report(k,   ds, dr, span, cc) {
            ds = last_s[k] - base_s[k]; dr = last_r[k] - base_r[k]
            if (ds + dr < 500000) return
            span = (last[k] - first[k]) * step
            if (first[k] > 1) span += step
            if (span < step) span = step
            info = last_info[k]
            cc = info; sub(/^[ \t]+/, "", cc); sub(/ .*/, "", cc)
            n++
            weight[n] = ds + dr
            line[n] = sprintf("%-9s порт %-5s %-20s отправка %6.1f приём %6.1f (за %d с) | %s rtt %s minrtt %s cwnd %s mss %s повторы %s\n" \
                "          скорость доставки %s, темп %s, занято %s, окно получателя мешало %s, буфер отправки мешал %s%s, rcv_space %s", \
                last_proc[k], last_port[k], kind(last_peer[k]), ds * 8 / span / 1e6, dr * 8 / span / 1e6, span, cc, \
                field("rtt"), field("minrtt"), field("cwnd"), field("mss"), field("retrans"), \
                spaced("delivery_rate"), spaced("pacing_rate"), field("busy"), \
                field("rwnd_limited"), field("sndbuf_limited"), \
                (info ~ /app_limited/ ? ", ждёт программу" : ""), field("rcv_space"))
        }
        /^@@SNAP$/ { flush(); pass++; next }
        /^[^ \t]/ {
            flush()
            key = $4 "|" $5
            lport = $4; sub(/.*:/, "", lport)
            peer = $5
            proc = "?"
            if (match($0, /users:\(\("[^"]+"/)) proc = substr($0, RSTART + 9, RLENGTH - 10)
            info = ""
            next
        }
        { info = info " " $0 }
        END {
            flush()
            for (k in last) report(k)
            for (k = 1; k <= 8 && k <= n; k++) {
                best = 0
                for (i = 1; i <= n; i++) if (!used[i] && (best == 0 || weight[i] > weight[best])) best = i
                if (best == 0) break
                used[best] = 1
                print line[best]
            }
            if (n == 0) print "нет соединений с трафиком от 0,5 МБ за окно (для AmneziaWG это нормально: TCP клиентов здесь не завершается)"
        }
    ' <(printf '%s\n' "$ss_samples")
else
    echo 'ss не найден'
fi
echo
echo "== Конец замера"
