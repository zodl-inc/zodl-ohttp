FROM rust:1.100.1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e AS builder

RUN rustc --version | grep -q '^rustc 1\.100\.1 '

RUN apt-get update && apt-get install -y pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN cargo build --release --locked

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
# emSign roots distrusted (eMudhra intermediates' keys disclosed); see gateway/Dockerfile.
RUN apt-get update && apt-get upgrade -y && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/* && \
    sed -i -E 's@^(mozilla/emSign[^/]*\.crt)$@!\1@' /etc/ca-certificates.conf && \
    update-ca-certificates --fresh >/dev/null && \
    ! grep -q '^mozilla/emSign' /etc/ca-certificates.conf && \
    ! ls /etc/ssl/certs | grep -qi emsign

COPY --from=builder /build/target/release/ohttp-relay-simulator /usr/local/bin/

ENV PORT=8081
ENV GATEWAY_URL=http://ohttp-gateway:8080
ENV RUST_LOG=info

EXPOSE 8081
CMD ["ohttp-relay-simulator"]
