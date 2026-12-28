# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder
WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY crates/sampati-ce/Cargo.toml crates/sampati-ce/Cargo.toml
COPY crates/sampati-core/Cargo.toml crates/sampati-core/Cargo.toml

# Pre-compile third-party Cargo crates (including rusqlite) into a cacheable layer.
RUN mkdir -p crates/sampati-ce/src crates/sampati-core/src \
    && printf 'pub fn _stub() {}\n' > crates/sampati-core/src/lib.rs \
    && printf 'fn main() {}\n' > crates/sampati-ce/src/main.rs \
    && cargo build --release --locked --bin sampati-ce \
    && rm -rf crates/sampati-ce/src crates/sampati-core/src \
       target/release/sampati-ce* target/release/libsampati_* \
       target/release/deps/sampati_* target/release/deps/libsampati_* \
       target/release/.fingerprint/sampati-*

COPY crates ./crates
RUN touch crates/sampati-core/src/lib.rs crates/sampati-ce/src/main.rs \
    && cargo build --release --locked --bin sampati-ce

FROM node:22-bookworm-slim AS runtime
WORKDIR /app

ENV SAMPATI_ENV=production \
    SAMPATI_BIND_ADDR=0.0.0.0:8000 \
    SAMPATI_DATABASE_PATH=/app/data/sampati.db \
    SAMPATI_STORAGE_DIR=/app/data/evidence_blobs \
    SAMPATI_PLUGINS_DIR=/app/plugins

RUN groupadd -r -g 1001 sampati \
    && useradd -r -u 1001 -g sampati -d /app -s /usr/sbin/nologin sampati \
    && mkdir -p /app/data/evidence_blobs /app/plugins /app/evals \
    && chown -R sampati:sampati /app

COPY --from=builder /build/target/release/sampati-ce /usr/local/bin/sampati-ce
COPY --chown=sampati:sampati evals ./evals
COPY --chown=sampati:sampati plugins ./bundled-plugins
COPY --chmod=0755 docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

USER sampati
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8000/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["sampati-ce", "serve"]
