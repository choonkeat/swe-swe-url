# syntax=docker/dockerfile:1
FROM golang:1.24 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/swe-swe-url ./cmd/swe-swe-url

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/swe-swe-url /swe-swe-url
# Commit your allowlist next to the Dockerfile, or set ALLOWED_KEYS instead.
COPY --chown=nonroot:nonroot allowed_keys* /etc/swe-swe-url/
ENV ALLOWED_KEYS_FILE=/etc/swe-swe-url/allowed_keys \
    LISTEN_ADDR=:8080
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/swe-swe-url", "server"]
