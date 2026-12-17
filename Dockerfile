# Five images from one build:
#   docker build --target control -t agents-control .   # control plane (also `migrate`)
#   docker build --target gateway -t agents-gateway .   # tool gateway
#   docker build --target site    -t agents-site    .   # public landing page
#   docker build --target runner  -t agents-runner  .   # what runs inside an agent pod
#   docker build --target mcp     -t agents-mcp     .   # the MCP door
#   docker build --target fetcher -t agents-fetcher .   # the one pod with internet
#   docker build --target workstation -t agents-workstation .   # the one pod with a shell
#   docker build --target observer -t agents-observer .   # read-only facts for monitoring agents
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

FROM gcr.io/distroless/cc-debian12:nonroot AS attio
COPY --from=build /src/target/release/agents-attio /app/agents-attio
ENV BIND=0.0.0.0:8080
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/app/agents-attio"]

# The agent's shell needs a real toolset: curl, DNS, TLS and the usual text
# tools. Installed in its own layer so the runtime is a plain filesystem copy
# and nothing from the package manager survives into the running pod.
FROM debian:bookworm-slim AS tools
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      curl ca-certificates dnsutils netcat-openbsd openssl jq less procps iproute2 \
      grep sed gawk file tar gzip unzip coreutils findutils diffutils \
 && rm -rf /var/lib/apt/lists/*

FROM gcr.io/distroless/cc-debian12:nonroot AS workstation
COPY --from=tools /usr/bin/ /usr/bin/
COPY --from=tools /bin/ /bin/
COPY --from=tools /usr/lib/x86_64-linux-gnu/ /usr/lib/x86_64-linux-gnu/
COPY --from=tools /usr/share/ /usr/share/
COPY --from=build /src/target/release/agents-workstation /app/agents-workstation
ENV BIND=0.0.0.0:8080
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/app/agents-workstation"]

FROM gcr.io/distroless/cc-debian12:nonroot AS observer
COPY --from=build /src/target/release/agents-observer /app/agents-observer
ENV BIND=0.0.0.0:8080
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/app/agents-observer"]

FROM gcr.io/distroless/cc-debian12:nonroot AS runner
COPY --from=build /src/target/release/agents-runner /app/agents-runner
USER 65532:65532
ENTRYPOINT ["/app/agents-runner"]
