package config

import (
	"strings"
	"testing"
)

func assertPanicNames(t *testing.T, want string, fn func()) {
	t.Helper()
	defer func() {
		r := recover()
		if r == nil {
			t.Fatalf("no panic, want one naming %s", want)
		}
		if msg, ok := r.(string); !ok || !strings.Contains(msg, want) {
			t.Errorf("panic = %v, want it to name %s", r, want)
		}
	}()
	fn()
}

// =============================================================================
// Admin Bootstrap Tests
// =============================================================================

func TestLoadAdminBootstrap_Unset(t *testing.T) {
	t.Setenv("ADMIN_BOOTSTRAP_EMAIL", "")
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", "")

	if got := loadAdminBootstrap(); got != nil {
		t.Errorf("loadAdminBootstrap() = %+v, want nil", got)
	}
}

func TestLoadAdminBootstrap_Set(t *testing.T) {
	t.Setenv("ADMIN_BOOTSTRAP_EMAIL", "admin@example.com")
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", "bootstrap-pass")

	got := loadAdminBootstrap()
	if got == nil {
		t.Fatal("loadAdminBootstrap() = nil, want the pair")
	}
	if got.Email != "admin@example.com" || got.Password != "bootstrap-pass" {
		t.Errorf("loadAdminBootstrap() = %+v, want the env values", got)
	}
}

func TestLoadAdminBootstrap_HalfSetPanics(t *testing.T) {
	tests := []struct {
		name     string
		email    string
		password string
	}{
		{"email only", "admin@example.com", ""},
		{"password only", "", "bootstrap-pass"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("ADMIN_BOOTSTRAP_EMAIL", tt.email)
			t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", tt.password)

			assertPanicNames(t, "set together", func() { loadAdminBootstrap() })
		})
	}
}

func TestLoadAdminBootstrap_InvalidEmailPanics(t *testing.T) {
	tests := []struct {
		name  string
		email string
	}{
		{"not an email", "admin"},
		{"trailing newline", "admin@example.com\n"},
		{"over 100 characters", "admin@" + strings.Repeat("a", 50) + "." + strings.Repeat("b", 40) + ".com"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("ADMIN_BOOTSTRAP_EMAIL", tt.email)
			t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", "bootstrap-pass")

			assertPanicNames(t, "ADMIN_BOOTSTRAP_EMAIL", func() { loadAdminBootstrap() })
		})
	}
}

func TestLoadAdminBootstrap_PasswordLengthPanics(t *testing.T) {
	tests := []struct {
		name     string
		password string
	}{
		{"too short", strings.Repeat("a", 7)},
		{"too long", strings.Repeat("a", 73)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("ADMIN_BOOTSTRAP_EMAIL", "admin@example.com")
			t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", tt.password)

			assertPanicNames(t, "8 to 72 bytes", func() { loadAdminBootstrap() })
		})
	}
}
