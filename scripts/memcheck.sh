#!/usr/bin/env bash
# Memory check: start the CentralMCP image with N fake upstream MCP servers,
# configure them through the admin UI, drive some client traffic and report
# the container's memory use. Needs docker and curl. Everything it starts is
# removed on exit.
#
#   scripts/memcheck.sh              # 15 servers, 20 tools each
#   SERVERS=30 TOOLS=40 CALLS=200 scripts/memcheck.sh
set -euo pipefail

SERVERS=${SERVERS:-15}
TOOLS=${TOOLS:-20}
CALLS=${CALLS:-100}
PORT=${PORT:-18089}
PASSWORD=memcheck-password
NAME=cmcp-memcheck
BASE=http://127.0.0.1:$PORT
WORK=$(mktemp -d)

cleanup() {
  docker rm -f "$NAME" "$NAME-fake" >/dev/null 2>&1 || true
  docker volume rm "$NAME-data" >/dev/null 2>&1 || true
  docker network rm "$NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

cd "$(dirname "$0")/.."

echo "building images"
docker build -q -t centralmcp:memcheck . >/dev/null
docker build -q -t centralmcp-fakeupstream:memcheck -f - . >/dev/null <<'DOCKERFILE'
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /fakeupstream ./scripts/fakeupstream
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /fakeupstream /fakeupstream
ENTRYPOINT ["/fakeupstream"]
DOCKERFILE

docker network create "$NAME" >/dev/null
docker run -d --name "$NAME-fake" --network "$NAME" centralmcp-fakeupstream:memcheck \
  -addr :9000 -servers "$SERVERS" -tools "$TOOLS" >/dev/null
docker run -d --name "$NAME" --network "$NAME" -p "127.0.0.1:$PORT:8080" -v "$NAME-data:/data" \
  -e CENTRALMCP_SECRET_KEY="$(head -c 32 /dev/urandom | base64)" \
  -e CENTRALMCP_ADMIN_PASSWORD="$PASSWORD" centralmcp:memcheck >/dev/null

for _ in $(seq 1 50); do curl -sf "$BASE/healthz" >/dev/null && break; sleep 0.2; done
curl -sf "$BASE/healthz" >/dev/null || { docker logs "$NAME"; exit 1; }
idle=$(docker stats --no-stream --format '{{.MemUsage}}' "$NAME" | cut -d/ -f1)

jar=$WORK/cookies
csrf() { curl -s -b "$jar" "$BASE/admin/servers" | grep -o 'name="csrf" value="[^"]*"' | head -1 | sed 's/.*value="//; s/"$//'; }
curl -s -c "$jar" -b "$jar" -o /dev/null -d "password=$PASSWORD" "$BASE/admin/login"
token=$(csrf)

echo "configuring $SERVERS servers"
ids=()
for i in $(seq 1 "$SERVERS"); do
  loc=$(curl -s -b "$jar" -o /dev/null -w '%{redirect_url}' --data-urlencode "csrf=$token" \
    -d "name=fake$i" -d "url=http://$NAME-fake:9000/s$i/mcp" -d transport=streamable_http \
    -d auth_mode=none -d enabled=on "$BASE/admin/servers")
  id=${loc##*/servers/}; ids+=("server=${id%%\?*}")
done
loc=$(curl -s -b "$jar" -o /dev/null -w '%{redirect_url}' --data-urlencode "csrf=$token" \
  -d slug=bench -d name=Bench "$BASE/admin/namespaces")
ns=${loc##*/namespaces/}; ns=${ns%%\?*}
members=$(IFS='&'; echo "${ids[*]}")
curl -s -b "$jar" -o /dev/null --data-urlencode "csrf=$token" -d slug=bench -d name=Bench \
  --data "$members" "$BASE/admin/namespaces/$ns"
key=$(curl -s -b "$jar" --data-urlencode "csrf=$token" -d key_name=memcheck "$BASE/admin/namespaces/$ns/keys" \
  | grep -o 'cmcp_[A-Za-z0-9_-]*' | head -1)

mcp() { # method, params, [session]
  curl -s -D "$WORK/headers" "$BASE/n/bench/mcp" -H "Authorization: Bearer $key" \
    -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    -H 'Mcp-Protocol-Version: 2025-11-25' ${3:+-H "Mcp-Session-Id: $3"} \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}"
}
echo "driving client traffic"
mcp initialize '{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"memcheck","version":"1"}}' >/dev/null
session=$(grep -i '^mcp-session-id:' "$WORK/headers" | tr -d '\r' | cut -d' ' -f2)
mcp notifications/initialized '{}' "$session" >/dev/null
tools=$(mcp tools/list '{}' "$session" | grep -o '"name":"fake[0-9]*__tool_[0-9]*"' | wc -l)
for c in $(seq 1 "$CALLS"); do
  s=$(( (c % SERVERS) + 1 )); t=$(( (c % TOOLS) + 1 ))
  mcp tools/call "{\"name\":\"fake${s}__tool_${t}\",\"arguments\":{\"text\":\"hello \",\"times\":50}}" "$session" >/dev/null
done
sleep 3

loaded=$(docker stats --no-stream --format '{{.MemUsage}}' "$NAME" | cut -d/ -f1)
health=$(curl -s "$BASE/healthz")
size=$(docker image ls centralmcp:memcheck --format '{{.Size}}')
echo
echo "image size:            $size"
echo "upstream servers:      $SERVERS ($TOOLS tools each), $tools tools listed"
echo "tool calls:            $CALLS"
echo "RSS idle:              $idle"
echo "RSS after traffic:     $loaded"
echo "healthz:               $health"
