# Testing Guide

## Overview

The auth-service uses Go's standard `testing` package for unit tests.
This is a JWT authentication service that handles user login, token refresh,
logout, and session management via Redis.

Current coverage: 72% on service, 73% on handlers, 100% on middleware, 48% on config

## Quick Commands

```bash
# Run all tests
go test ./...

# Run with coverage
go test -cover ./...

# Run service tests only
go test -v ./internal/service/

# Run handler tests only
go test -v ./internal/handlers/

# Generate coverage report
go test -coverprofile=coverage.out ./...
go tool cover -html=coverage.out -o coverage.html

# Run specific test
go test -v -run TestLogin_Success ./internal/service/

# Run all Login tests
go test -v -run TestLogin ./internal/service/
```

## Test Files

**`internal/service/auth_test.go`** - 69 tests

| Category | Tests | Coverage |
| -------- | ----- | -------- |
| Constructor | 1 | Service initialization |
| Login | 8 | Success, user not found, wrong password, empty credentials, Redis failure, context cancellation, email identifier, email claims in token |
| Login Remember Me | 2 | remember_me stored in Redis, default false stored |
| Scopes | 5 | Login with scopes, login with nil scopes, GetUserScopes error, refresh keeps scopes, refresh refetches scopes from DB |
| Logout | 7 | Success, invalid/expired token, session not found, Redis failure, cleans remember_me and grace keys |
| Refresh Token | 10 | Success, invalid/expired token, malformed session ID, not in Redis, mismatch, Redis failure, grace token accepted/expired, double rotation |
| Refresh Remember Me | 3 | Preserves true, preserves false, defaults false on Redis miss |
| Concurrency | 2 | Concurrent logins, concurrent refresh |
| Verify Email | 4 | Success, token not found, password reset token rejected, email mismatch |
| Update Profile | 5 | Display name, email change resets verification, email taken, username change, username taken |
| Change Password | 4 | Success, wrong current password, too short, too long |
| Send Verification | 3 | Already verified, email not configured, rate limit |
| Forgot Password | 6 | Success, user not found, email not verified, email not configured, rate limit, DB error |
| Reset Password | 7 | Success, token not found, token expired, too short, too long, DB error, invalidates sessions |
| Bootstrap Admin | 2 | Creates the verified admin with the admin role, skips when an admin exists |

**`internal/handlers/auth_test.go`** - 57 tests

| Category | Tests | Coverage |
| -------- | ----- | -------- |
| Login | 7 | Success with cookies, scopes in response, invalid credentials, missing identifier/password, invalid JSON, email identifier |
| Login Remember Me | 3 | Persistent cookies when true, session cookies when false, default false |
| Logout | 7 | Success (cookie), success (header), no token, no session cookie, service error, invalid token, session not found |
| Refresh | 4 | Success with new cookies, no token, no session cookie, invalid token |
| Refresh Remember Me | 2 | Preserves remember_me preference, session cookies when not remembered |
| Validate | 3 | Success with claims, invalid token, missing token |
| TokenStatus | 5 | Success with scopes (cookie), success (header), no token, invalid token, expired token |
| extractToken | 2 | Valid bearer, Bearer scheme required (subtests) |
| Constructor | 1 | NewAuthHandler initialization |
| Cookie Priority | 2 | Cookie preferred over header for logout/token-status |
| Security | 2 | Tokens not exposed in response body (login, refresh) |
| Forgot Password | 8 | Success, always 200, missing/disallowed origin, rate limited, missing/invalid email, internal error still 200 |
| Reset Password | 8 | Success, token not found, token expired, too long, missing token/password, too short, service error |
| Update Profile | 2 | Username change, username taken 409 |
| redactPII | 1 | Email and string masking |

**`internal/config/config_test.go`** - 5 tests

| Category | Tests | Coverage |
| -------- | ----- | -------- |
| Admin Bootstrap | 5 | Unset, set, half-set panics, invalid email panics, password outside 8-72 bytes panics |

**`internal/handlers/cookie_test.go`** - 6 tests

| Category | Tests | Coverage |
| -------- | ----- | -------- |
| SetAuthCookies | 2 | Persistent cookies (dev/prod config), session cookies (MaxAge=0) |
| ClearAuthCookies | 1 | Cookie expiration (MaxAge=-1) |
| GetAccessToken | 1 | Extract access_token from cookie |
| GetRefreshToken | 1 | Extract refresh_token from cookie |
| Missing Cookie | 1 | Returns empty string for missing cookie |

**`internal/middleware/csrf_test.go`** - 22 tests

| Category | Tests | Coverage |
| -------- | ----- | -------- |
| Safe Methods | 3 | GET, HEAD, OPTIONS pass without validation |
| Valid Origin | 3 | Valid origin, trailing slash, case insensitive |
| Invalid Origin | 3 | Invalid origin blocked, wrong port blocked, Origin: null blocked |
| Referer Fallback | 2 | Valid referer passes, invalid referer blocked |
| Missing Headers | 1 | No origin or referer blocked (CSRF protection) |
| State-Changing | 3 | PUT, DELETE, PATCH validated |
| Helper Functions | 6 | extractOrigin URL parsing, malformed URL handling, null/empty string |

Tests are organized in: `auth_test.go` (service), `auth_test.go` (handlers),
`cookie_test.go`, `csrf_test.go`, `config_test.go`.

**Note**: JWT tests are in portfolio-common. See `portfolio-common/TESTING.md`.

## Key Testing Patterns

**Mock Repository**: Function fields allow per-test behavior customization

```go
mockRepo := &mockUserRepository{
    findByUsernameFunc: func(
        ctx context.Context, username string,
    ) (*models.User, error) {
        return &models.User{
            ID:           1,
            Username:     "testuser",
            PasswordHash: hashedPassword,
        }, nil
    },
    getUserScopesFunc: func(
        ctx context.Context, userID int64,
    ) (map[string]string, error) {
        return map[string]string{"profile": "edit"}, nil
    },
}
```

**Mock Redis**: Uses miniredis for in-memory Redis simulation

```go
func setupTestRedis(t *testing.T) (*redis.Client, *miniredis.Miniredis) {
    mr, err := miniredis.Run()
    if err != nil {
        t.Fatalf("Failed to create miniredis: %v", err)
    }
    client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
    return client, mr
}
```

**Cookie Testing**: Uses httptest.NewRecorder and gin.CreateTestContext

```go
w := httptest.NewRecorder()
c, _ := gin.CreateTestContext(w)
c.Request = httptest.NewRequest("GET", "/", nil)
c.Request.AddCookie(&http.Cookie{Name: "access_token", Value: "test"})

helper := NewCookieHelper(config)
token := helper.GetAccessToken(c)
```

**Test Helpers**: Factory functions for consistent test data

```go
service, mr, mockRepo, mockVerify := setupTestAuthService(t)
defer mr.Close()

passwordHash := hashPassword(t, "testpassword")
```

## Test Categories

### Success Cases

- Full login flow with token generation and Redis storage
- Logout with token removal from Redis
- Token refresh with rotation (old token invalidated)

### Error Cases

- User not found in database
- Wrong password (bcrypt mismatch)
- Empty username or password
- Invalid/malformed JWT tokens
- Expired tokens (access and refresh)
- Token not stored in Redis
- Token mismatch (different token in Redis)
- Redis unavailable
- Context cancellation

### Edge Cases

- Concurrent login attempts (thread safety)
- Concurrent refresh with same token (race conditions)
- Cookie extraction from missing cookies

## Service Characteristics

The auth-service is an HTTP API (not a worker):

- **Input**: HTTP requests with credentials or cookies
- **Processing**: Validate credentials → Generate JWT → Store in Redis → Set cookies
- **Output**: HTTP response with auth cookies

### Authentication Flow

1. **Login**: Validate credentials → Fetch scopes → Generate tokens
   → Store remember_me → Set cookies
2. **Refresh**: Validate cookie → Check Redis → Read remember_me
   → Reload user and scopes from DB → Set cookies
3. **Logout**: Parse token → Delete from Redis → Delete remember_me → Clear cookies
4. **Validate**: Parse token → Verify signature → Return TTL and claims

### Token Management

- Access tokens: Short-lived (15m default), httpOnly cookie, includes scopes
- Refresh tokens: Long-lived (7d default), stored in Redis, includes scopes
- Token rotation: Refresh generates new pair, invalidates old, reloads scopes
- Remember me: Stored in Redis, controls cookie persistence (session vs persistent)
- Scopes: Fetched from DB on login and on every refresh

## Contributing Tests

1. Follow naming: `Test<FunctionName>_<Scenario>`
2. Use section markers for organization
3. Mock only the repository/Redis methods needed for each test
4. Verify coverage: `go test -cover ./...`
5. Run CI: `task ci:all`
