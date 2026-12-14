// Package config handles configuration loading for the auth service.
package config

import (
	"log/slog"
	"os"
	"time"

	"github.com/go-playground/validator/v10"

	common "github.com/GunarsK-portfolio/portfolio-common/config"
)

// Config holds all configuration for the auth service.
type Config struct {
	common.DatabaseConfig
	common.ServiceConfig
	common.RedisConfig
	common.JWTConfig
	common.CookieConfig
	common.SQSConfig
	VerifyRateLimitMax    int64
	VerifyRateLimitWindow time.Duration
	AdminBootstrap        *AdminBootstrap
}

// AdminBootstrap holds the credentials the admin user is created with when none exists.
type AdminBootstrap struct {
	Email    string
	Password string
}

// Load reads configuration from environment variables.
func Load() *Config {
	cfg := &Config{
		DatabaseConfig:        common.NewDatabaseConfig(),
		ServiceConfig:         common.NewServiceConfig(8084),
		RedisConfig:           common.NewRedisConfig(),
		JWTConfig:             common.NewJWTConfig(),
		CookieConfig:          common.NewCookieConfig(),
		SQSConfig:             common.NewSQSConfig(),
		VerifyRateLimitMax:    parseIntOrDefault("VERIFY_RATE_LIMIT_MAX", 3),
		VerifyRateLimitWindow: parseDurationOrDefault("VERIFY_RATE_LIMIT_WINDOW", time.Hour),
		AdminBootstrap:        loadAdminBootstrap(),
	}

	// Defense-in-depth: Explicitly verify JWT secret is configured
	//nolint:staticcheck // Explicit field access for security clarity
	if cfg.JWTConfig.Secret == "" {
		panic("JWT secret must be configured")
	}

	return cfg
}

// loadAdminBootstrap reads ADMIN_BOOTSTRAP_EMAIL and ADMIN_BOOTSTRAP_PASSWORD; nil when both are unset.
func loadAdminBootstrap() *AdminBootstrap {
	email := os.Getenv("ADMIN_BOOTSTRAP_EMAIL")
	password := os.Getenv("ADMIN_BOOTSTRAP_PASSWORD")

	if email == "" && password == "" {
		return nil
	}
	if email == "" || password == "" {
		panic("ADMIN_BOOTSTRAP_EMAIL and ADMIN_BOOTSTRAP_PASSWORD must be set together")
	}
	// Same rule as the profile endpoint's email binding; the column is VARCHAR(100).
	if err := validator.New().Var(email, "email,max=100"); err != nil {
		panic("ADMIN_BOOTSTRAP_EMAIL must be a valid email of at most 100 characters")
	}
	// bcrypt reads at most 72 bytes; the minimum matches change-password's.
	if n := len(password); n < 8 || n > 72 {
		panic("ADMIN_BOOTSTRAP_PASSWORD must be 8 to 72 bytes")
	}

	return &AdminBootstrap{Email: email, Password: password}
}

func parseIntOrDefault(key string, defaultVal int64) int64 {
	if n := common.GetEnvInt64(key, defaultVal); n > 0 {
		return n
	}
	slog.Warn("Non-positive integer for env var, using default", "key", key, "default", defaultVal)
	return defaultVal
}

func parseDurationOrDefault(key string, defaultVal time.Duration) time.Duration {
	if d := common.GetEnvDuration(key, defaultVal); d > 0 {
		return d
	}
	slog.Warn("Non-positive duration for env var, using default", "key", key, "default", defaultVal)
	return defaultVal
}
