# ohttp-e2e image: the e2e client for manual checks, or for a periodic scripted loop that runs one
# real exchange through each relay. Build context: repository root (the client crate is a path
# dependency). Python stays in the runtime image so that such a loop can be scripted.
FROM rust:1.100.1-slim@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS builder
WORKDIR /build
COPY client ./client
COPY e2e-client ./e2e-client
# The image carries no OHTTP configuration: the e2e client reads it at runtime from its
# environment (OHTTP_E2E_*_MAINNET / _TESTNET, see e2e-client/README.md).
RUN cd e2e-client && cargo build --release --locked

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/e2e-client/target/release/ohttp-e2e /usr/local/bin/ohttp-e2e
USER 65534:65534
ENTRYPOINT ["ohttp-e2e"]
