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
docker run -d --name "$fixture-panel" "${shared[@]}" --env-file "$case_dir/panel.env" \
    -e GITHUB_API_URL=http://127.0.0.1:1 "$panel" >/dev/null
exercise init
docker run -d --name "$fixture-agent" "${shared[@]}" --env-file "$case_dir/agent.env" \
    -e PANEL_URL=ws://127.0.0.1:8080/api/v1/agent/ws -e PUBLIC_IP_REFRESH_INTERVAL=off \
    "$agent" >/dev/null
exercise online
docker exec "$fixture-agent" /usr/local/bin/node-agent --healthcheck

admin_pids() {
    docker exec "$fixture-agent" sh -ec '
        for file in /proc/[0-9]*/comm; do
            name=$(cat "$file" 2>/dev/null) || continue
            case "$name" in snell-server|shadow-tls) echo "$name $file";; esac
        done' | sort
}
before=$(admin_pids)
[[ "$before" == *snell-server* && "$before" == *shadow-tls* ]]
client=(-v "$case_dir/client.json:/client.json:ro" -v "$case_dir/fixture.crt:/fixture.crt:ro"
    --entrypoint /usr/local/bin/sing-box)
docker run --rm "${shared[@]}" "${client[@]}" "$agent" check -c /client.json
docker run -d --name "$fixture-client" "${shared[@]}" "${client[@]}" \
    "$agent" run -c /client.json >/dev/null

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
