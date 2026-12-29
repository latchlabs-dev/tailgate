#!/bin/sh
# Run only in a disposable Docker namespace. No base image or host mounts.
set -eu
cd "$(dirname "$0")"
export GOTOOLCHAIN=local
test "$(go env GOVERSION)" = go1.27.4
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -mod=readonly -c -o "$d/test"
printf 'FROM scratch\nCOPY test /test\n' > "$d/Dockerfile"
img=$(docker build --network none -q "$d")
trap 'docker image rm "$img" >/dev/null; rm -rf "$d"' EXIT
docker run --rm --network none --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW \
  --device /dev/net/tun --tmpfs /tmp --read-only -e ISOLATED_TUN_TEST=1 "$img" /test -test.v
