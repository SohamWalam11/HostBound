# The `hostbound` command line in a small image.
#   docker run --rm -i -v "$PWD:/work" ghcr.io/sohamwalam11/hostbound run app.wasm --wasi < in.txt
#   docker run --rm ghcr.io/sohamwalam11/hostbound audit
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p hostbound-cli

# glibc + libgcc only, no shell: the binary is the whole image.
FROM gcr.io/distroless/cc-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/SohamWalam11/HostBound" \
      org.opencontainers.image.description="Run untrusted WebAssembly on Wasmtime with bounded host cost." \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"
COPY --from=build /src/target/release/hostbound /usr/local/bin/hostbound
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/hostbound"]
CMD ["--help"]
