# syntax=docker/dockerfile:1

FROM golang:1.27.5-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
# go.mod replaces hysteria and goproxy with local third_party modules, so they
# must be present before go mod download resolves the module graph.
COPY third_party ./third_party
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -tags with_utls -trimpath -o /out/protator ./cmd/protator \
    && mkdir -p /out/app/config /out/app/data \
    && cp -r config/. /out/app/config/

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=build --chown=nonroot:nonroot /out/protator /app/protator
COPY --from=build --chown=nonroot:nonroot /out/app /app
EXPOSE 8888 8443 1080 9090 8899
VOLUME ["/app/data"]
ENTRYPOINT ["/app/protator"]
CMD ["-config", "/app/config/config.toml"]
