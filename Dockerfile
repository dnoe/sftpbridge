FROM --platform=$BUILDPLATFORM mirror.gcr.io/library/golang:1.25-bookworm AS build
ARG TARGETOS=linux
ARG TARGETARCH

WORKDIR /src
COPY go.mod go.sum ./
COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/sftpbridge ./cmd/sftpbridge

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/sftpbridge /sftpbridge

ENTRYPOINT ["/sftpbridge"]
