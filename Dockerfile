# Build stage
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS builder

ARG TARGETARCH

WORKDIR /app

# Copy go mod files
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build the binary
RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -ldflags="-w -s" -o auth-service ./cmd/api

# Production stage
FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

# Security update - CACHE_BUST is set by CI to force fresh apk upgrade
ARG CACHE_BUST
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates

# Create non-root user
RUN addgroup -g 1000 app && \
    adduser -D -u 1000 -G app app

WORKDIR /app

# Copy binary from builder
COPY --from=builder /app/auth-service .

# Change ownership to app user
RUN chown -R app:app /app

USER app

EXPOSE 8084

CMD ["./auth-service"]
