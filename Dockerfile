# Multi-stage build for lightweight security scanner
FROM golang:1.21-alpine AS builder

# Install build dependencies
RUN apk add --no-cache git ca-certificates

# Set working directory
WORKDIR /app

# Copy go mod and sum files
COPY go.mod go.sum ./

# Download dependencies
RUN go mod download

# Copy source code
COPY . .

# Build the scanner binary
RUN CGO_ENABLED=0 GOOS=linux go build -a -installsuffix cgo -o scanner ./cmd/scanner

# Final stage - minimal runtime image
FROM alpine:latest

# Install runtime dependencies
RUN apk --no-cache add ca-certificates

# Create non-root user
RUN adduser -D -s /bin/sh scanner

# Set working directory
WORKDIR /app

# Copy binary from builder stage
COPY --from=builder /app/scanner .

# Change ownership to scanner user
RUN chown scanner:scanner /app/scanner

# Switch to scanner user
USER scanner

# Expose no ports (this is a CLI tool)
# EXPOSE directive not needed

# Set entrypoint
ENTRYPOINT ["./scanner"]

# Default command shows help
CMD ["--help"]