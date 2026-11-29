# syntax=docker/dockerfile:1
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/centralmcp ./cmd/centralmcp \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/centralmcp /centralmcp
# The database lives in /data; it must be writable by the nonroot user so a
# fresh named volume inherits that ownership.
COPY --from=build --chown=nonroot:nonroot /out/data /data
ENV CENTRALMCP_ADDR=:8080 \
    CENTRALMCP_DATA_DIR=/data \
    GOMEMLIMIT=40MiB
VOLUME ["/data"]
EXPOSE 8080
USER nonroot:nonroot
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["/centralmcp", "healthcheck"]
ENTRYPOINT ["/centralmcp"]
