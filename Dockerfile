# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
#
# The AWS plugin for Scarab: gives a Step a short-lived AWS credential through
# IAM Roles Anywhere. An org admin installs it like any plugin: manifest.json
# from this repository at a commit, and this image pinned by digest. The
# plugin runtime runs it in the `scarab-plugins` namespace under the
# restricted Pod Security profile. .github/workflows/image.yml publishes it as
# ghcr.io/scarab-ci/plugin-aws.
#
# Distroless, uid 65532, nothing but the binary, libc and CA roots: it writes
# nothing, so it runs on the read-only root the runtime sets, and it has no
# shell.
#
#   docker build -t plugin-aws .

# The version of rust-toolchain.toml. Every image here is pinned by digest.
FROM rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS chef

RUN apt-get update && apt-get install -y --no-install-recommends \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

COPY rust-toolchain.toml ./
RUN rustc --version
RUN cargo install cargo-chef --locked --version 0.1.78

FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
COPY --from=planner /src/recipe.json recipe.json
RUN cargo chef cook --release --locked --recipe-path recipe.json

COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN cargo build --release --locked --bin scarab-plugin-aws \
    && cp target/release/scarab-plugin-aws /usr/local/bin/scarab-plugin-aws

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f AS plugin
COPY --from=builder /usr/local/bin/scarab-plugin-aws /usr/local/bin/scarab-plugin-aws
# Numeric, so `runAsNonRoot` can verify it without resolving a name (the
# restricted profile; the runtime also sets runAsUser 65532).
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/scarab-plugin-aws"]
