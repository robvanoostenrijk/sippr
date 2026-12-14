# sippr container image: a static (musl) binary on `scratch`.
#
#   docker build -t sippr .
#   docker run -d --name sippr --network host \
#     -v /path/to/sippr.toml:/etc/sippr/sippr.toml:ro \
#     -v sippr-state:/var/lib/sippr \
#     sippr
#
# sippr runs in the foreground as PID 1 and logs to stderr.

FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
# Alpine's Rust targets musl and links statically, so the binary needs no libc.
# /etc/passwd: privileges.user = "nobody" is looked up there (getpwnam).
# /var/lib/sippr: the state directory, writable after the privilege drop.
RUN cargo build --release --locked \
 && mkdir -p /out/etc/sippr /out/var/lib/sippr \
 && cp target/release/sippr /out/sippr \
 && cp sippr.toml /out/etc/sippr/sippr.toml \
 && echo 'nobody:x:65534:65534:nobody:/:/sbin/nologin' > /out/etc/passwd \
 && chown 65534:65534 /out/var/lib/sippr

FROM scratch
COPY --from=build /out/ /
ENTRYPOINT ["/sippr"]
# Replaced as a whole by arguments after the image name: repeat --config and
# --state when adding flags.
CMD ["--config", "/etc/sippr/sippr.toml", "--state", "/var/lib/sippr/registrations.json"]
