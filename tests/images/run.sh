#!/usr/bin/env bash
# Run on a Linux Docker host. All application processes share one isolated
# loopback network namespace. The disposable fixture image is native.
set -Eeuo pipefail
umask 077
panel=${1:?panel image}
agent=${2:?agent image}
platform=${3:?linux/amd64 or linux/arm64}
version=${4:?version}
commit=${5:?commit}
previous_panel=${6:-}
previous_agent=${7:-}
[[ -z "$previous_panel" && -z "$previous_agent" || -n "$previous_panel" && -n "$previous_agent" ]]
[[ "$platform" == linux/amd64 || "$platform" == linux/arm64 ]]
case_dir=$(mktemp -d)
fixture="so-check-$(openssl rand -hex 8)"
cleanup() {
    docker rm -fv "$fixture-client" "$fixture-agent" "$fixture-panel" "$fixture" >/dev/null 2>&1 || true
    rm -rf -- "$case_dir"
}
trap cleanup EXIT
for image in "$panel" "$agent"; do
    reported=$(docker run --rm --network none --platform "$platform" "$image" --version)
    [[ "$reported" == *" version=$version commit=$commit date="* ]] || {
        echo "Incorrect release identity for $image" >&2
        exit 1
    }
    printf '%s  %s\n' "$platform" "$reported"
done
docker run --rm --network none --platform "$platform" --entrypoint /usr/local/bin/sing-box \
    "$agent" version | grep 'with_v2ray_api'
cp "$(dirname "$0")/exercise.py" "$case_dir/"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$case_dir/fixture.key" \
    -out "$case_dir/fixture.crt" -days 1 -subj /CN=fixture.invalid \
    -addext subjectAltName=DNS:fixture.invalid >/dev/null 2>&1
openssl rand -hex 24 | tr -d '\n' >"$case_dir/admin"
printf 'ADMIN_INITIAL_PASS=%s\n' "$(cat "$case_dir/admin")" >"$case_dir/panel.env"
docker run -d --name "$fixture" --network none -v "$case_dir:/case" \
    python:3.13-alpine python -u /case/exercise.py serve >/dev/null
exercise() { docker exec "$fixture" python -u /case/exercise.py "$@"; }
shared=(--platform "$platform" --network "container:$fixture")
start_panel() {
    docker run -d --name "$fixture-panel" "${shared[@]}" --env-file "$case_dir/panel.env" \
        -v "$case_dir/panel-data:/app/data" -e GITHUB_API_URL=http://127.0.0.1:1 "$1" >/dev/null
}
start_agent() {
    docker run -d --name "$fixture-agent" "${shared[@]}" --env-file "$case_dir/agent.env" \
        -v "$case_dir/agent-data:/var/lib/node-agent" \
        -e PANEL_URL=ws://127.0.0.1:8080/api/v1/agent/ws -e PUBLIC_IP_REFRESH_INTERVAL=off \
        "$1" >/dev/null
}
mkdir "$case_dir/panel-data" "$case_dir/agent-data"
if [[ -n "$previous_panel" ]]; then
    start_panel "$previous_panel"
    exercise legacy-init
    start_agent "$previous_agent"
    exercise upgrade legacy 0
else
    start_panel "$panel"
    exercise init
    start_agent "$agent"
    exercise online
    docker exec "$fixture-agent" /usr/local/bin/node-agent --healthcheck
fi

admin_pids() {
    docker exec "$fixture-agent" sh -ec '
        for file in /proc/[0-9]*/comm; do
            name=$(cat "$file" 2>/dev/null) || continue
            case "$name" in snell-server|shadow-tls) echo "$name $file";; esac
        done' | sort
}
client=(-v "$case_dir/client.json:/client.json:ro" -v "$case_dir/fixture.crt:/fixture.crt:ro"
    --entrypoint /usr/local/bin/sing-box)
docker run --rm "${shared[@]}" "${client[@]}" "$agent" check -c /client.json
docker run -d --name "$fixture-client" "${shared[@]}" "${client[@]}" \
    "$agent" run -c /client.json >/dev/null

# Optional upgrade rehearsal with old images, the same data directories,
# the original subscription and an unchanged client.
if [[ -n "$previous_panel" ]]; then
    exercise download
    exercise upgrade legacy 1
    docker stop -t 30 "$fixture-panel" >/dev/null
    docker rm -v "$fixture-panel" >/dev/null
    start_panel "$panel"
    phase=mixed
    # Reuse the current Agent as the initial image to test its fallback
    # against an old Panel, followed by a fresh protocol negotiation.
    if [[ "$previous_agent" == "$agent" ]]; then phase=renegotiate; fi
    exercise upgrade "$phase" 1
    exercise download
    exercise upgrade "$phase" 2
    docker stop -t 30 "$fixture-agent" >/dev/null
    docker rm -v "$fixture-agent" >/dev/null
    start_agent "$agent"
    exercise upgrade current 2
    exercise download
    exercise upgrade current 3
    docker restart -t 30 "$fixture-agent" >/dev/null
    exercise upgrade current 3
    echo "Verified rolling upgrade on $platform"
    exit 0
fi
before=$(admin_pids)
[[ "$before" == *snell-server* && "$before" == *shadow-tls* ]]
# Test the immediate reload path without waiting for a collector tick.
exercise reload
[[ "$before" == "$(admin_pids)" ]]
exercise echo
exercise download
docker restart -t 30 "$fixture-agent" >/dev/null
exercise verify 2

# A running Agent can serve the existing credentials without the Panel.
docker stop -t 30 "$fixture-panel" >/dev/null
exercise download
# Allow the offline collector to persist its sample before reconnect.
sleep 12
docker start "$fixture-panel" >/dev/null
exercise recover 3
exercise download
exercise verify 4
# Follow one more reconnect and collection period to catch duplicate replay.
docker restart -t 30 "$fixture-panel" >/dev/null
exercise recover 4
sleep 12
exercise verify 4
exercise clean
# Hard-stop the disposable container after the durable credits have settled.
docker kill --signal KILL "$fixture-agent" >/dev/null
docker start "$fixture-agent" >/dev/null
exercise interrupted
echo "Verified transport and accounting on $platform"
