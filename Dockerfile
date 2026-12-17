FROM rust:1.85-slim AS builder
WORKDIR /app
COPY Cargo.toml ./
COPY crates ./crates
RUN cargo build -p permitguard-cli --release

FROM gcr.io/distroless/cc-debian12
COPY --from=builder /app/target/release/permitguard /usr/local/bin/permitguard
EXPOSE 8545
ENTRYPOINT ["/usr/local/bin/permitguard"]
CMD ["proxy", "--port", "8545"]
