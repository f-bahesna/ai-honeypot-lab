# One image builds every lab binary; compose picks which one to run.
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/ ./cmd/... && mkdir -p /data

# distroless: no shell, no package manager, runs as uid 65532 (nonroot).
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ /usr/local/bin/
# Empty, owned by nonroot: a named volume mounted here inherits this owner.
COPY --from=build --chown=65532:65532 --chmod=0700 /data /data
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/api"]
