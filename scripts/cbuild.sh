#!/bin/sh
# Cross-compile sippr for x86_64-unknown-freebsd via the docker host.
# Mounts are not shared with the docker host, so sources go in via tar pipe
# and the binary comes back the same way.
set -eu

export DOCKER_HOST="${DOCKER_HOST:-tcp://192.0.2.20:2375}"
IMAGE="${IMAGE:-hustcer/rust-cross-freebsd}"
TRIPLE="x86_64-unknown-freebsd"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/target/$TRIPLE/release/sippr"

echo ">> building for $TRIPLE in $IMAGE on $DOCKER_HOST"
tar cz -C "$ROOT" --exclude=target --exclude=.git . \
  | docker run --rm -i --entrypoint sh -w /src "$IMAGE" -c "
      tar xzf - &&
      cargo build --release --target $TRIPLE &&
      tar cz -C target/$TRIPLE/release sippr
    " | tar xz -C "$ROOT/target"

# Re-assemble the conventional output path for convenience.
mkdir -p "$(dirname "$OUT")"
mv "$ROOT/target/sippr" "$OUT" 2>/dev/null || true
echo ">> binary: $OUT"
