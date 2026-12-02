# syntax=docker/dockerfile:1

# ---------- build stage ----------
# The floating `1-slim-bookworm` tag tracks current stable Rust, which keeps
# Cargo.lock (regenerated with a recent toolchain) buildable.
FROM rust:1-slim-bookworm AS builder
WORKDIR /build

RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Warm the dependency cache with a stub binary.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
    && printf 'fn main() {}\n' > src/main.rs \
    && cargo build --release \
    && rm -rf src

# Drop in the real source and rebuild only the crate itself.
COPY src ./src
RUN touch src/main.rs && cargo build --release

# ---------- runtime stage ----------
FROM debian:bookworm-slim
WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 guardian \
    && useradd --uid 10001 --gid guardian --no-create-home --shell /usr/sbin/nologin guardian

COPY --from=builder /build/target/release/rust-guardian /usr/local/bin/rust-guardian
RUN chmod 0755 /usr/local/bin/rust-guardian

USER 10001:10001
ENV PORT=8001
EXPOSE 8001

CMD ["/usr/local/bin/rust-guardian"]
