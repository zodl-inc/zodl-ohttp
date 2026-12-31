# ohttp-e2e image: the e2e client for manual checks, or for a periodic scripted loop that runs one
# real exchange through each relay. Build context: repository root (the client crate is a path
# dependency). Python stays in the runtime image so that such a loop can be scripted.
FROM rust:1.100.1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e AS builder
WORKDIR /build
RUN rustc --version | grep -q '^rustc 1\.100\.1 '
COPY client ./client
COPY e2e-client ./e2e-client
# The image carries no OHTTP configuration: the e2e client reads it at runtime from its
# environment (OHTTP_E2E_*_MAINNET / _TESTNET, see e2e-client/README.md).
RUN cd e2e-client && cargo build --release --locked

FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/e2e-client/target/release/ohttp-e2e /usr/local/bin/ohttp-e2e
USER 65534:65534
ENTRYPOINT ["ohttp-e2e"]
