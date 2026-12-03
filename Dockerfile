# Two images from one build:
#   docker build --target control -t agents-control .   # control plane
#   docker build --target site    -t agents-site    .   # public landing page
# Both run as non-root on distroless with one binary each.

FROM rust:1.100-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked --bins

FROM gcr.io/distroless/cc-debian12:nonroot AS control
COPY --from=build /src/target/release/agents-control /app/agents-control
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/app/agents-control", "/config/control.yaml"]

FROM gcr.io/distroless/cc-debian12:nonroot AS site
COPY --from=build /src/target/release/agents-site /app/agents-site
COPY site /app/site
ENV SITE_DIR=/app/site BIND=0.0.0.0:8080
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/app/agents-site"]
