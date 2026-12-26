# === Build stage ===
FROM --platform=$BUILDPLATFORM golang:1.25.5 AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

# copy source
COPY . .

ARG TARGETOS
ARG TARGETARCH

# Build binary
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} \
    go build -ldflags="-s -w -buildid=" -trimpath -o proxy .

# === Final stage ===
FROM alpine:latest

# Add custom cerificates support
RUN apk add --no-cache ca-certificates

WORKDIR /app

# Copy binary from builder
COPY --from=builder /app/proxy .
RUN chmod +x proxy

EXPOSE 9990

CMD ["./proxy"]
