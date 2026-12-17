FROM rust:1-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release -p passgate-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
  && rm -rf /var/lib/apt/lists/* \
  && useradd -r -s /usr/sbin/nologin -d /var/lib/passgate -m passgate
COPY --from=builder /src/target/release/passgate-server /usr/local/bin/passgate-server
USER passgate
WORKDIR /var/lib/passgate
EXPOSE 8787 8788
ENTRYPOINT ["/usr/local/bin/passgate-server"]
