FROM node:24-slim AS web
WORKDIR /src/web
RUN corepack enable && corepack prepare pnpm@10.34.9 --activate
COPY web/ ./
RUN pnpm install --frozen-lockfile --ignore-scripts
RUN VAELKEEP_UI=static pnpm build

FROM rust:1.100-slim-bookworm AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake pkg-config perl && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
COPY --from=web /src/web/build /src/web/build
RUN cargo build --release --locked -p vaelkeep-server --features embed-ui \
    && strip target/release/vaelkeep-server

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 vaelkeep \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin vaelkeep \
    && install -d -m 0700 -o vaelkeep -g vaelkeep /data
COPY --from=builder /src/target/release/vaelkeep-server /usr/local/bin/vaelkeep-server
WORKDIR /data
ENV VAELKEEP_LISTEN=0.0.0.0:8787
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=3s --start-period=30s --retries=3 \
    CMD curl -fsS -H "Host: 127.0.0.1:8787" http://127.0.0.1:8787/health || exit 1
USER vaelkeep
ENTRYPOINT ["/usr/local/bin/vaelkeep-server"]
