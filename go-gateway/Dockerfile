# ---------------------------------------------------------------------------
# Build stage - static Go binary with no runtime dependencies.
# ---------------------------------------------------------------------------
FROM golang:1.24-alpine AS builder

WORKDIR /src

ENV CGO_ENABLED=0
ENV GOOS=linux
ENV GOFLAGS=-mod=mod

COPY go.mod ./
COPY main.go ./
COPY static ./static

RUN go build -trimpath -ldflags="-s -w" -o /out/gateway .

# ---------------------------------------------------------------------------
# Runtime stage - Debian slim with the audit tools the presets rely on.
#   uname, df, whoami -> coreutils (base image)
#   ss, ip            -> iproute2
#   nmap              -> nmap (connect scan works as non-root)
#   uptime            -> procps
#   curl              -> operational debugging and health checks
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        iproute2 \
        nmap \
        procps \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 10001 saptrishi \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin saptrishi

COPY --from=builder /out/gateway /usr/local/bin/gateway

ENV PORT=8000
ENV RUST_GUARDIAN_URL=http://rust-guardian:8001
ENV PYTHON_AI_URL=http://python-ai:8002
ENV AUDIT_TIMEOUT_SECONDS=15
ENV HOME=/home/saptrishi

USER 10001

EXPOSE 8000

CMD ["/usr/local/bin/gateway"]
