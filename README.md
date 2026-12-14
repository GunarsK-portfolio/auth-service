# Auth Service

![CI](https://github.com/GunarsK-portfolio/auth-service/workflows/CI/badge.svg)
[![Go Report Card](https://goreportcard.com/badge/github.com/GunarsK-portfolio/auth-service)](https://goreportcard.com/report/github.com/GunarsK-portfolio/auth-service)
[![codecov](https://codecov.io/gh/GunarsK-portfolio/auth-service/graph/badge.svg)](https://codecov.io/gh/GunarsK-portfolio/auth-service)
[![CodeRabbit](https://img.shields.io/coderabbit/prs/github/GunarsK-portfolio/auth-service?label=CodeRabbit&color=2ea44f)](https://coderabbit.ai)

JWT-based authentication service with refresh token support.

## Features

- User login
- JWT access and refresh tokens with RBAC scopes
- Role-based access control (RBAC) with hierarchical permissions
- Token refresh endpoint (profile and scopes reloaded from the database)
- Redis-based session management
- Password hashing with bcrypt
- RESTful API with Swagger documentation

## Tech Stack

- **Language**: Go 1.27.5
- **Framework**: Gin
- **Database**: PostgreSQL (GORM)
- **Cache**: Redis
- **Documentation**: Swagger/OpenAPI

## Prerequisites

- Go 1.27.5+
- Node.js 22+ and npm 11.10+
- PostgreSQL (or use Docker Compose)
- Redis (or use Docker Compose)
- LocalStack SQS (or use Docker Compose)

## Project Structure

```text
auth-service/
├── cmd/
│   └── api/              # Application entrypoint
├── internal/
│   ├── config/           # Configuration
│   ├── email/            # Email rendering and queueing
│   ├── handlers/         # HTTP handlers
│   ├── middleware/       # HTTP middleware
│   ├── models/           # Data models
│   ├── repository/       # Data access layer
│   ├── routes/           # Route registration
│   └── service/          # Business logic
├── pkg/
│   └── redis/            # Redis utilities
└── docs/                 # Swagger documentation
```

## Quick Start

### Using Docker Compose

```bash
docker compose up -d
```

### Local Development

1. Create `.env` from `.env.example` with the shared credentials:

```bash
# From infrastructure directory
task env:sync
```

1. Start infrastructure (if not running):

```bash
# From infrastructure directory
docker compose up -d postgres redis localstack flyway
```

1. Run the service:

```bash
go run cmd/api/main.go
```

## Available Commands

Using Task:

```bash
# Development
task dev:swagger         # Generate Swagger documentation
task dev:install-tools   # Install dev tools (golangci-lint, govulncheck, etc.)

# Build and run
task build               # Build binary
task test                # Run tests
task test:coverage       # Run tests with coverage report
task clean               # Clean build artifacts

# Code quality
task format              # Format code with golangci-lint fmt
task tidy                # Tidy go.mod
task verify              # Verify downloaded dependencies
task lint                # Run golangci-lint
task vet                 # Run go vet

# Security
task security:scan       # Run gosec security scanner
task security:vuln       # Check for vulnerabilities with govulncheck

# Docker
task docker:build        # Build Docker image
task docker:run          # Run service with Docker Compose
task docker:stop         # Stop the Docker Compose stack
task docker:logs         # View Docker container logs

# CI/CD
task ci:all              # Install tools, format, tidy, vet, then ci:checks
task ci:checks           # Run the CI checks in parallel
task ci:fix              # Auto-fix formatting, go.mod and Markdown
```

Using Go directly:

```bash
go run cmd/api/main.go                   # Run
go build -o bin/auth cmd/api/main.go     # Build
go test ./...                             # Test
```

## API Endpoints

### Health Check

Base URL: `http://localhost:8084`

- `GET /health` - Service health status
- `GET /livez` - Liveness, answers without checking dependencies

### Authentication

Base URL: `http://localhost:8084/api/v1/auth`

- `POST /login` - Login and receive tokens
- `POST /refresh` - Refresh access token
- `POST /logout` - Logout and invalidate tokens
- `POST /validate` - Validate an access token
- `GET /token-status` - Remaining access token lifetime and claims
- `POST /send-verification` - Send an email verification link
- `POST /verify-email` - Verify an email address
- `PATCH /profile` - Update username, email or display name
- `POST /change-password` - Change password
- `POST /forgot-password` - Send a password reset link
- `POST /reset-password` - Reset password with a token

### Example: Login

```bash
curl -X POST http://localhost:8084/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -H "Origin: https://localhost:8443" \
  -d '{
    "identifier": "user@example.com",
    "password": "securepassword"
  }'
```

Response:

```json
{
  "success": true,
  "expires_in": 900,
  "user_id": 1,
  "username": "admin"
}
```

**Note**: Tokens are set as httpOnly cookies (`access_token`, `refresh_token`).
They are not returned in the response body for security.

## Swagger Documentation

When running, Swagger UI is available at:

- `http://localhost:8084/swagger/index.html`

## Environment Variables

See [`.env.example`](.env.example) for all configuration options with detailed documentation.

Key configuration groups:

- **Database**: PostgreSQL connection settings
- **Redis**: Session store configuration
- **JWT**: Token signing and expiry settings
- **Cookie**: HttpOnly cookie configuration for secure auth
- **Queue**: The `emails` SQS queue pair for verification and reset emails
- **Admin bootstrap**: Credentials of the admin user created at startup if
  none exists
- **Server**: Port, environment, logging
- **CORS**: Allowed origins for cross-origin requests

## Security

### Cookie-Based Authentication

Authentication tokens are stored in httpOnly cookies to prevent XSS attacks.
Tokens are not exposed to JavaScript and are automatically sent with requests.

| Setting | Development | Production |
| ------- | ----------- | ---------- |
| `COOKIE_DOMAIN` | `""` (localhost) | `.yourdomain.com` |
| `COOKIE_SECURE` | `false` | `true` (HTTPS only) |
| `COOKIE_SAMESITE` | `Lax` | `Strict` |

### Redis TLS

- **Production**: TLS encryption is **enabled** for Redis connections when
  `ENVIRONMENT=production`
- **Development/Staging**: TLS is **disabled** for local Redis connections

**Important**: Production Redis servers must support TLS when
`ENVIRONMENT=production`.

## Development

### Running Tests

```bash
task test
# or
go test ./...
```

### Generating Swagger Docs

```bash
task dev:swagger
# or
swag init -g cmd/api/main.go -o docs
```

### Building

```bash
task build
# or
go build -o bin/auth cmd/api/main.go
```

## RBAC (Role-Based Access Control)

Users can be assigned roles, and roles define permissions (scopes) for resources.

### Permission Levels

Hierarchical permission levels: `none` < `read` < `edit` < `delete`

- **none**: No access
- **read**: View only
- **edit**: View and modify
- **delete**: Full access (view, modify, delete)

### How It Works

1. **Login**: User's role scopes are fetched from DB and embedded in JWT tokens
2. **Refresh**: Scopes are fetched from DB again and embedded in the new tokens
3. **Role Changes**: Take effect on the next refresh

### Token Claims

```json
{
  "user_id": 1,
  "username": "admin",
  "scopes": {
    "profile": "edit",
    "projects": "delete",
    "skills": "read"
  },
  "exp": 1234567890
}
```

### Database Tables

- `auth.roles` - Role definitions (admin, viewer, etc.)
- `auth.resources` - Protected resources (profile, projects, etc.)
- `auth.role_scopes` - Maps roles to resources with permission levels

## Integration

This service is used by the admin-api for authentication. Protected
endpoints in admin-api validate JWT tokens issued by this service.

## License

[MIT](LICENSE)
