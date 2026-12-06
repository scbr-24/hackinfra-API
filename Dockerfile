FROM rust:1-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p platform

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libgcc-s1 git \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/platform /usr/local/bin/platform
ENV BIND_ADDR=0.0.0.0:8080
EXPOSE 8080
CMD ["platform"]
