# Static musl build of the attachment proxy; the toolchain is pinned by digest.
FROM rust:1.99-alpine@sha256:0cce0a5e0e8ba67b455257a3a02a1d99005f382748789d6464460028810f1627 AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY proto ./proto
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --release --locked --target x86_64-unknown-linux-musl && \
    cp target/x86_64-unknown-linux-musl/release/pontoon-proxy /pontoon-proxy

FROM scratch
COPY --from=builder /pontoon-proxy /pontoon-proxy
