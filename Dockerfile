# Five images from one build:
#   docker build --target control -t agents-control .   # control plane (also `migrate`)
#   docker build --target gateway -t agents-gateway .   # tool gateway
#   docker build --target site    -t agents-site    .   # public landing page
#   docker build --target runner  -t agents-runner  .   # what runs inside an agent pod
#   docker build --target mcp     -t agents-mcp     .   # the MCP door
#   docker build --target fetcher -t agents-fetcher .   # the one pod with internet
# All run as non-root on distroless with one binary each.

FROM rust:1.100-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked --bins

FROM gcr.io/distroless/cc-debian12:nonroot AS control
COPY --from=build /src/target/release/agents-control /app/agents-control
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/app/agents-control"]
CMD ["/config/control.yaml"]

FROM gcr.io/distroless/cc-debian12:nonroot AS gateway
COPY --from=build /src/target/release/agents-gateway /app/agents-gateway
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/app/agents-gateway"]
CMD ["/config/gateway.yaml"]

FROM gcr.io/distroless/cc-debian12:nonroot AS site
COPY --from=build /src/target/release/agents-site /app/agents-site
COPY site /app/site
ENV SITE_DIR=/app/site BIND=0.0.0.0:8080
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/app/agents-site"]

FROM gcr.io/distroless/cc-debian12:nonroot AS mcp
COPY --from=build /src/target/release/agents-mcp /app/agents-mcp
ENV BIND=0.0.0.0:8080
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/app/agents-mcp"]

FROM gcr.io/distroless/cc-debian12:nonroot AS fetcher
COPY --from=build /src/target/release/agents-fetcher /app/agents-fetcher
ENV BIND=0.0.0.0:8080
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/app/agents-fetcher"]

FROM gcr.io/distroless/cc-debian12:nonroot AS runner
COPY --from=build /src/target/release/agents-runner /app/agents-runner
USER 65532:65532
ENTRYPOINT ["/app/agents-runner"]
