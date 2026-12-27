#!/usr/bin/env bash
# Create sample logs that tell one story, so every feature has data to find:
#   13:30  one address tries many passwords on /login
#   14:05  the payment service goes down for five minutes
#   14:30  a scanner looks for private files
#
# Usage: scripts/generate_sample_logs.sh [output-directory]
# All addresses are from ranges reserved for documentation, not real users.

set -euo pipefail

export TZ=UTC LC_ALL=C
RANDOM=42 # a fixed seed gives similar data on every run

out_dir="${1:-samples}"
start=1798376400 # 2026-12-27 13:00:00 UTC
minutes=120

mkdir -p "$out_dir"
access_log="$out_dir/access.log"
app_log="$out_dir/app.log"
json_log="$out_dir/service.jsonl"
: >"$access_log"
: >"$app_log"
: >"$json_log"

pages=(/ /products /products /products/17 "/search?q=phone" /cart /api/orders /api/users/12)
scan_paths=(/.env /wp-admin /wp-login.php /.git/config /admin /backup.zip /phpmyadmin /config.json)

# access TIME IP METHOD PATH STATUS SIZE
access() {
    printf '%s - - [%(%d/%b/%Y:%H:%M:%S +0000)T] "%s %s HTTP/1.1" %s %s "-" "Mozilla/5.0"\n' \
        "$2" "$1" "$3" "$4" "$5" "$6" >>"$access_log"
}

# app TIME LEVEL COMPONENT MESSAGE
app() {
    printf '%(%Y-%m-%d %H:%M:%S)T,%03d %s [%s] %s\n' \
        "$1" $((RANDOM % 1000)) "$2" "$3" "$4" >>"$app_log"
}

# json TIME LEVEL MESSAGE PATH STATUS
json() {
    printf '{"timestamp":"%(%Y-%m-%dT%H:%M:%S)TZ","level":"%s","message":"%s","path":"%s","status":%d}\n' \
        "$1" "$2" "$3" "$4" "$5" >>"$json_log"
}

for ((minute = 0; minute < minutes; minute++)); do
    now=$((start + minute * 60))

    # Normal traffic: five requests a minute.
    for ((i = 0; i < 5; i++)); do
        time=$((now + i * 6))
        ip="192.0.2.$((RANDOM % 40 + 1))"
        path="${pages[RANDOM % ${#pages[@]}]}"
        status=200
        roll=$((RANDOM % 100))
        if ((roll < 4)); then
            status=404
        elif ((roll < 6)); then
            status=500
        fi
        access "$time" "$ip" GET "$path" "$status" $((RANDOM % 5000 + 200))
    done

    app "$now" INFO orders "Order $((RANDOM % 9000 + 1000)) created"
    json "$now" info "Request completed" /api/orders 200
    if ((minute % 7 == 0)); then
        app $((now + 5)) ERROR users "User $((RANDOM % 900 + 100)) not found"
    fi
    if ((minute % 25 == 10)); then
        app $((now + 9)) ERROR reports "Report failed"
        printf '%s\n' \
            'Traceback (most recent call last):' \
            '  File "/srv/app/reports.py", line 48, in build' \
            '    total = amount / count' \
            'ZeroDivisionError: division by zero' >>"$app_log"
    fi

    # 13:30 - 13:32: password guessing.
    if ((minute >= 30 && minute <= 32)); then
        for ((i = 0; i < 12; i++)); do
            access $((now + 30 + i * 2)) 203.0.113.66 POST /login 401 178
        done
        app $((now + 55)) WARNING auth "Many failed logins from 203.0.113.66"
    fi

    # 14:05 - 14:09: the payment service is down.
    if ((minute >= 65 && minute <= 69)); then
        for ((i = 0; i < 20; i++)); do
            time=$((now + 30 + i))
            order=$((RANDOM % 9000 + 1000))
            access "$time" "192.0.2.$((RANDOM % 40 + 1))" POST /api/payments 502 157
            app "$time" ERROR payments "Gateway timeout for order $order after 30s"
            json "$time" error "Upstream payments timeout for order $order" /api/payments 502
        done
    fi

    # 14:30: scanning for private files.
    if ((minute == 90)); then
        for i in "${!scan_paths[@]}"; do
            access $((now + 30 + i)) 198.51.100.23 GET "${scan_paths[i]}" 404 153
        done
    fi

    # Damaged lines, as after a crash or a full disk.
    if ((minute % 40 == 20)); then
        echo '192.0.2.8 - - [27/Dec/2026:13:2' >>"$access_log"
        echo '#### log file rotated ####' >>"$app_log"
        echo '{"timestamp":"2026-12-27T13:2' >>"$json_log"
    fi
done

echo "Created:"
wc -l "$access_log" "$app_log" "$json_log"
