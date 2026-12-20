# Build images are read from versions.json.
# Deliberately no floating default: a direct docker build must pass the pin.
ARG GO_BUILDER_IMAGE
ARG PYTHON_TOOLING_IMAGE
ARG TRIVY_IMAGE=scanner-image-must-be-pinned
FROM ${GO_BUILDER_IMAGE} AS build
WORKDIR /src
ENV GOTOOLCHAIN=local CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
ARG TARGETOS=linux
ARG TARGETARCH
RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -mod=readonly -trimpath -buildvcs=false -o /out/caddy ./cmd/caddy \
    && GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -mod=readonly -trimpath -buildvcs=false -o /out/accessctl ./cmd/accessctl \
    && GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -mod=readonly -trimpath -buildvcs=false -o /out/test-upstream ./cmd/test-upstream \
    && mkdir -p /out/data /out/config

FROM scratch AS test-upstream
COPY --from=build /out/test-upstream /test-upstream
USER 65532:65532
EXPOSE 8080 8081
ENTRYPOINT ["/test-upstream"]

FROM ${PYTHON_TOOLING_IMAGE} AS e2e-client
COPY scripts/smoke.py /smoke.py
COPY scripts/network_probe.py /network_probe.py
COPY scripts/e2e_client.py /e2e_client.py
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 65532:65532
WORKDIR /tmp
ENTRYPOINT ["python3", "-I", "/e2e_client.py"]

FROM scratch AS gateway-base
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/caddy /caddy
COPY --from=build /out/accessctl /accessctl
COPY --from=build --chown=65532:65532 /out/data /data
COPY --from=build --chown=65532:65532 /out/config /config
COPY config/Caddyfile /etc/caddy/Caddyfile
ENV XDG_DATA_HOME=/data XDG_CONFIG_HOME=/config
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/caddy"]
CMD ["run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]

# The fixture is inside the image, so daemon-local mounts are never required.
FROM gateway-base AS e2e-gateway
COPY examples/e2e/Caddyfile /etc/caddy/Caddyfile

# Explicit local state demonstration; initialization remains an offline CLI step.
FROM gateway-base AS state-gateway
COPY examples/state/Caddyfile /etc/caddy/Caddyfile

FROM gateway-base AS state-e2e-gateway
COPY examples/state-e2e/Caddyfile /etc/caddy/Caddyfile

# Browser E2E (test only): a gateway with a localhost relying party and a
# static test driver binary. Neither is a product image.
FROM gateway-base AS browser-e2e-gateway
COPY examples/browser-e2e/Caddyfile /etc/caddy/Caddyfile

FROM build AS browser-build
RUN go test -mod=readonly -c -tags browser -trimpath -buildvcs=false -o /out/browser-e2e.test ./e2e/browser

FROM scratch AS browser-e2e-driver
COPY --from=build /out/accessctl /accessctl
COPY --from=browser-build /out/browser-e2e.test /browser-e2e.test
USER 65532:65532
ENTRYPOINT ["/browser-e2e.test", "-test.v", "-test.count=1"]

# Image scan: the exact product filesystem is scanned by the pinned
# Trivy with a database downloaded for this run (SCAN_ID busts the cache).
# Reports leave through `docker build --output type=local`, so no daemon-side
# mount or socket is needed. This stage never becomes part of an image.
FROM ${TRIVY_IMAGE} AS image-scan-run
COPY --from=gateway-base / /rootfs
ARG SCAN_ID
RUN test -n "${SCAN_ID}" && mkdir -p /out \
    && trivy rootfs --quiet --cache-dir /tmp/trivy --scanners vuln --format json --output /out/vulnerabilities.json /rootfs \
    && trivy rootfs --quiet --cache-dir /tmp/trivy --skip-db-update --format cyclonedx --output /out/sbom.cdx.json /rootfs \
    && trivy version --cache-dir /tmp/trivy --format json > /out/scanner.json \
    && printf '%s\n' "${SCAN_ID}" > /out/scan-id

FROM scratch AS image-scan
COPY --from=image-scan-run /out/ /

# Keep the default build target closed; public fixture paths require an explicit target.
FROM gateway-base AS gateway
