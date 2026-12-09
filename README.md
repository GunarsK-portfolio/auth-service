# Auth Service

![CI](https://github.com/GunarsK-portfolio/auth-service/workflows/CI/badge.svg)
[![Go Report Card](https://goreportcard.com/badge/github.com/GunarsK-portfolio/auth-service)](https://goreportcard.com/report/github.com/GunarsK-portfolio/auth-service)
[![codecov](https://codecov.io/gh/GunarsK-portfolio/auth-service/graph/badge.svg)](https://codecov.io/gh/GunarsK-portfolio/auth-service)
[![CodeRabbit](https://img.shields.io/coderabbit/prs/github/GunarsK-portfolio/auth-service?label=CodeRabbit&color=2ea44f)](https://coderabbit.ai)

JWT-based authentication service with refresh token support.

## Features

- User registration and login
- JWT access and refresh tokens with RBAC scopes
- Role-based access control (RBAC) with hierarchical permissions
- Token refresh endpoint (scopes preserved from refresh token)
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

## Project Structure

```text
auth-service/
├── cmd/
│   └── api/              # Application entrypoint
├── internal/
│   ├── config/           # Configuration
│   ├── database/         # Database connection
│   ├── handlers/         # HTTP handlers
│   ├── middleware/       # HTTP middleware
│   ├── models/           # Data models
│   ├── repository/       # Data access layer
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

1. Copy environment file:

```bash
cp .env.example .env
```

1. Update `.env` with your configuration:

```env
PORT=8084
DB_HOST=localhost
DB_PORT=5432
DB_USER=portfolio_user
DB_PASSWORD=portfolio_pass
DB_NAME=portfolio
REDIS_HOST=localhost
REDIS_PORT=6379
REDIS_PASSWORD=
ENVIRONMENT=development
JWT_SECRET=your-secret-key-change-in-production
JWT_ACCESS_EXPIRY=15m
JWT_REFRESH_EXPIRY=168h
```

1. Start infrastructure (if not running):

```bash
# From infrastructure directory
docker compose up -d postgres redis flyway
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

Base URL: `http://localhost:8084/api/v1/auth`

### Health Check

- `GET /health` - Service health status

### Authentication

- `POST /register` - Register new user
- `POST /login` - Login and receive tokens
- `POST /refresh` - Refresh access token
- `POST /logout` - Logout and invalidate tokens

### Example: Register

```bash
curl -X POST http://localhost:8084/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "username": "newuser",
    "email": "user@example.com",
    "password": "securepassword",
    "role_code": "read-only"
  }'
```

### Example: Login

```bash
curl -X POST http://localhost:8084/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "email": "user@example.com",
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
- **Registration**: Denied role codes for self-registration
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
2. **Refresh**: Scopes are preserved from the refresh token (no DB query needed)
3. **Role Changes**: Take effect on next login (not during active session)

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
