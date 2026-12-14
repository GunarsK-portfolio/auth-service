// Package service contains business logic for the auth service.
package service

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/GunarsK-portfolio/auth-service/internal/email"
	"github.com/GunarsK-portfolio/auth-service/internal/models"
	"github.com/GunarsK-portfolio/auth-service/internal/repository"
	"github.com/GunarsK-portfolio/portfolio-common/jwt"
	"github.com/GunarsK-portfolio/portfolio-common/logger"
	jwtlib "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

const (
	redisRefreshTokenPrefix      = "refresh_token:%d:%s"
	redisRefreshTokenGracePrefix = "refresh_token_grace:%d:%s"
	redisRememberMePrefix        = "remember_me:%d:%s"
	refreshGracePeriod           = 5 * time.Minute
)

// adminUsername and adminRoleCode name the account BootstrapAdmin creates.
const (
	adminUsername = "admin"
	adminRoleCode = "admin"
)

var (
	ErrInvalidCredentials  = errors.New("invalid credentials")
	ErrUserNotFound        = errors.New("user not found")
	ErrUsernameTaken       = errors.New("username already taken")
	ErrEmailTaken          = errors.New("email already taken")
	ErrPasswordTooLong     = errors.New("password exceeds 72 bytes")
	ErrInvalidRefreshToken = errors.New("invalid refresh token")
	ErrSessionNotFound     = errors.New("session not found")
	ErrInvalidToken        = errors.New("invalid or expired token")
	ErrAlreadyVerified     = errors.New("email already verified")
	ErrTokenNotFound       = errors.New("verification token not found")
	ErrTokenEmailMismatch  = errors.New("verification token email does not match current email")
	ErrRateLimited         = errors.New("rate limit exceeded")
	ErrPasswordMismatch    = errors.New("current password is incorrect")
	ErrEmailNotConfigured  = errors.New("email service not configured")
	ErrTokenExpired        = errors.New("token has expired")
)

// LoginResponse contains JWT tokens returned after successful login.
type LoginResponse struct {
	AccessToken   string            `json:"access_token"`
	RefreshToken  string            `json:"refresh_token"`
	ExpiresIn     int64             `json:"expires_in"`
	UserID        int64             `json:"-"`
	Username      string            `json:"-"`
	Email         string            `json:"-"`
	EmailVerified bool              `json:"-"`
	DisplayName   string            `json:"-"`
	Scopes        map[string]string `json:"-"`
	RememberMe    bool              `json:"-"`
	SessionID     string            `json:"-"`
}

// ProfileUpdateRequest contains fields for updating user profile.
type ProfileUpdateRequest struct {
	Username    *string `json:"username"`
	Email       *string `json:"email"`
	DisplayName *string `json:"display_name"`
}

// ProfileResponse contains user profile data.
type ProfileResponse struct {
	UserID        int64   `json:"user_id"`
	Username      string  `json:"username"`
	Email         string  `json:"email"`
	EmailVerified bool    `json:"email_verified"`
	DisplayName   *string `json:"display_name"`
}

// ChangePasswordRequest contains data for changing password.
type ChangePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// AuthService defines authentication operations.
type AuthService interface {
	Login(ctx context.Context, identifier, password string, rememberMe bool) (*LoginResponse, error)
	Logout(ctx context.Context, token, sessionID string) error
	RefreshToken(ctx context.Context, refreshToken, sessionID string) (*LoginResponse, error)
	ValidateTokenWithClaims(token string) (int64, *jwt.Claims, error)
	SendVerification(ctx context.Context, userID int64, emailFromClaims, origin string) error
	VerifyEmail(ctx context.Context, token string) error
	UpdateProfile(ctx context.Context, userID int64, req ProfileUpdateRequest) (*ProfileResponse, error)
	ChangePassword(ctx context.Context, userID int64, req ChangePasswordRequest) error
	ForgotPassword(ctx context.Context, email, origin string) error
	ResetPassword(ctx context.Context, token, newPassword string) error
	BootstrapAdmin(ctx context.Context, email, password string) (bool, error)
}

type authService struct {
	db                    *gorm.DB
	userRepo              repository.UserRepository
	verifyRepo            repository.VerificationTokenRepository
	jwtService            jwt.Service
	jwtSecret             string
	redis                 *redis.Client
	emailClient           email.Sender
	log                   *slog.Logger
	verifyRateLimitMax    int64
	verifyRateLimitWindow time.Duration
	userRoleRepo          repository.UserRoleRepository
}

// NewAuthService creates a new AuthService instance.
func NewAuthService(
	db *gorm.DB,
	userRepo repository.UserRepository,
	verifyRepo repository.VerificationTokenRepository,
	userRoleRepo repository.UserRoleRepository,
	jwtService jwt.Service,
	jwtSecret string,
	redisClient *redis.Client,
	emailClient email.Sender,
	log *slog.Logger,
	verifyRateLimitMax int64,
	verifyRateLimitWindow time.Duration,
) AuthService {
	return &authService{
		db:                    db,
		userRepo:              userRepo,
		verifyRepo:            verifyRepo,
		userRoleRepo:          userRoleRepo,
		jwtService:            jwtService,
		jwtSecret:             jwtSecret,
		redis:                 redisClient,
		emailClient:           emailClient,
		log:                   log,
		verifyRateLimitMax:    verifyRateLimitMax,
		verifyRateLimitWindow: verifyRateLimitWindow,
	}
}

// txRepos is the repository set a transaction body writes through.
type txRepos struct {
	user     repository.UserRepository
	verify   repository.VerificationTokenRepository
	userRole repository.UserRoleRepository
}

// runInTx runs fn on repositories bound to one transaction, or on the service's own when db is nil (tests).
func (s *authService) runInTx(ctx context.Context, fn func(r txRepos) error) error {
	if s.db == nil {
		return fn(txRepos{user: s.userRepo, verify: s.verifyRepo, userRole: s.userRoleRepo})
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return fn(txRepos{
			user:     repository.NewUserRepository(tx),
			verify:   repository.NewVerificationTokenRepository(tx),
			userRole: repository.NewUserRoleRepository(tx),
		})
	})
}

func (s *authService) Login(ctx context.Context, identifier, password string, rememberMe bool) (*LoginResponse, error) {
	user, err := s.userRepo.FindByUsernameOrEmail(ctx, identifier)
	if err != nil {
		return nil, ErrInvalidCredentials
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		return nil, ErrInvalidCredentials
	}

	scopes, err := s.userRepo.GetUserScopes(ctx, user.ID)
	if err != nil {
		return nil, fmt.Errorf("failed to get user scopes: %w", err)
	}

	accessToken, refreshToken, displayName, err := s.signTokenPair(user, scopes)
	if err != nil {
		return nil, err
	}

	refreshExpiry := s.jwtService.GetRefreshExpiry()
	sessionID := uuid.New().String()

	if _, err := s.redis.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
		pipe.Set(ctx, fmt.Sprintf(redisRefreshTokenPrefix, user.ID, sessionID), refreshToken, refreshExpiry)
		pipe.Set(ctx, fmt.Sprintf(redisRememberMePrefix, user.ID, sessionID), rememberFlag(rememberMe), refreshExpiry)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("failed to store session: %w", err)
	}

	return &LoginResponse{
		AccessToken:   accessToken,
		RefreshToken:  refreshToken,
		ExpiresIn:     int64(s.jwtService.GetAccessExpiry().Seconds()),
		UserID:        user.ID,
		Username:      user.Username,
		Email:         user.Email,
		EmailVerified: user.EmailVerified,
		DisplayName:   displayName,
		Scopes:        scopes,
		RememberMe:    rememberMe,
		SessionID:     sessionID,
	}, nil
}

func (s *authService) Logout(ctx context.Context, token, sessionID string) error {
	claims, err := s.jwtService.ValidateToken(token)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}

	deleted, err := s.redis.Del(ctx,
		fmt.Sprintf(redisRefreshTokenPrefix, claims.UserID, sessionID),
		fmt.Sprintf(redisRefreshTokenGracePrefix, claims.UserID, sessionID),
		fmt.Sprintf(redisRememberMePrefix, claims.UserID, sessionID),
	).Result()
	if err != nil {
		return fmt.Errorf("failed to invalidate session: %w", err)
	}
	if deleted == 0 {
		return ErrSessionNotFound
	}

	return nil
}

func (s *authService) RefreshToken(ctx context.Context, refreshToken, sessionID string) (*LoginResponse, error) {
	if _, err := uuid.Parse(sessionID); err != nil {
		return nil, ErrInvalidRefreshToken
	}

	claims, err := s.jwtService.ValidateToken(refreshToken)
	if err != nil {
		return nil, ErrInvalidRefreshToken
	}

	storedToken, err := s.redis.Get(ctx, fmt.Sprintf(redisRefreshTokenPrefix, claims.UserID, sessionID)).Result()
	if errors.Is(err, redis.Nil) {
		return nil, ErrInvalidRefreshToken
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read refresh token: %w", err)
	}
	if storedToken != refreshToken {
		graceToken, graceErr := s.redis.Get(ctx, fmt.Sprintf(redisRefreshTokenGracePrefix, claims.UserID, sessionID)).Result()
		if graceErr != nil || graceToken != refreshToken {
			return nil, ErrInvalidRefreshToken
		}
	}

	rememberMe := false
	if val, err := s.redis.Get(ctx, fmt.Sprintf(redisRememberMePrefix, claims.UserID, sessionID)).Result(); errors.Is(err, redis.Nil) {
		// Key not found, keep default false
	} else if err != nil {
		return nil, fmt.Errorf("failed to read remember_me preference: %w", err)
	} else {
		rememberMe = val == "1"
	}

	// Fetch fresh user data from DB so profile changes (email, display_name,
	// email_verified) are picked up immediately on token refresh.
	user, err := s.userRepo.FindByID(ctx, claims.UserID)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch user for refresh: %w", err)
	}

	// Re-fetch scopes so role changes are also picked up
	freshScopes, err := s.userRepo.GetUserScopes(ctx, claims.UserID)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch scopes for refresh: %w", err)
	}

	accessToken, newRefreshToken, _, err := s.signTokenPair(user, freshScopes)
	if err != nil {
		return nil, err
	}

	refreshExpiry := s.jwtService.GetRefreshExpiry()

	if _, err := s.redis.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
		pipe.Set(ctx, fmt.Sprintf(redisRefreshTokenGracePrefix, claims.UserID, sessionID), storedToken, refreshGracePeriod)
		pipe.Set(ctx, fmt.Sprintf(redisRefreshTokenPrefix, claims.UserID, sessionID), newRefreshToken, refreshExpiry)
		pipe.Set(ctx, fmt.Sprintf(redisRememberMePrefix, claims.UserID, sessionID), rememberFlag(rememberMe), refreshExpiry)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("failed to update session: %w", err)
	}

	return &LoginResponse{
		AccessToken:  accessToken,
		RefreshToken: newRefreshToken,
		ExpiresIn:    int64(s.jwtService.GetAccessExpiry().Seconds()),
		RememberMe:   rememberMe,
		SessionID:    sessionID,
	}, nil
}

func (s *authService) ValidateTokenWithClaims(token string) (int64, *jwt.Claims, error) {
	claims, err := s.jwtService.ValidateToken(token)
	if err != nil {
		return 0, nil, err
	}

	ttl := int64(time.Until(claims.ExpiresAt.Time).Seconds())
	if ttl < 0 {
		ttl = 0
	}

	return ttl, claims, nil
}

// BootstrapAdmin creates the verified admin user unless any user holds the admin role, reporting whether it did.
func (s *authService) BootstrapAdmin(ctx context.Context, emailAddr, password string) (bool, error) {
	exists, err := s.userRoleRepo.HasRoleHolder(ctx, adminRoleCode)
	if err != nil {
		return false, fmt.Errorf("failed to look up admin role holders: %w", err)
	}
	if exists {
		return false, nil
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return false, fmt.Errorf("failed to hash password: %w", err)
	}

	user := &models.User{
		Username:      adminUsername,
		Email:         emailAddr,
		PasswordHash:  string(hash),
		EmailVerified: true,
	}

	if err := s.runInTx(ctx, func(r txRepos) error {
		if err := r.user.Create(ctx, user); err != nil {
			return fmt.Errorf("failed to create admin user: %w", err)
		}
		if err := r.userRole.AssignRole(ctx, user.ID, adminRoleCode); err != nil {
			return fmt.Errorf("failed to assign admin role: %w", err)
		}
		return nil
	}); err != nil {
		return false, err
	}

	return true, nil
}

func (s *authService) SendVerification(ctx context.Context, userID int64, emailFromClaims, origin string) error {
	user, err := s.userRepo.FindByID(ctx, userID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrUserNotFound
		}
		return fmt.Errorf("failed to find user: %w", err)
	}

	if user.EmailVerified {
		return ErrAlreadyVerified
	}

	if s.emailClient == nil {
		return ErrEmailNotConfigured
	}

	if err := s.checkRateLimit(ctx, fmt.Sprintf("verify_ratelimit:%d", userID)); err != nil {
		return err
	}

	// Always generate a fresh token since we can't recover raw from hash.
	// Delete any existing unused verification token first.
	if delErr := s.verifyRepo.DeleteByUserIDAndType(ctx, userID, models.TokenTypeEmailVerification); delErr != nil {
		return fmt.Errorf("failed to delete old verification token: %w", delErr)
	}

	rawToken, err := generateVerificationToken()
	if err != nil {
		return fmt.Errorf("failed to generate verification token: %w", err)
	}
	vt := &models.VerificationToken{
		UserID: userID,
		Email:  user.Email,
		Token:  models.HashToken(rawToken),
		Type:   models.TokenTypeEmailVerification,
	}
	if createErr := s.verifyRepo.Create(ctx, vt); createErr != nil {
		return fmt.Errorf("failed to store verification token: %w", createErr)
	}

	verifyURL := fmt.Sprintf("%s/verify-email?token=%s", origin, rawToken)

	return s.emailClient.SendVerificationEmail(ctx, user.Email, user.Username, verifyURL)
}

func (s *authService) VerifyEmail(ctx context.Context, token string) error {
	tokenHash := models.HashToken(token)
	vt, err := s.verifyRepo.FindByTokenAndType(ctx, tokenHash, models.TokenTypeEmailVerification)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrTokenNotFound
		}
		return fmt.Errorf("failed to find verification token: %w", err)
	}

	// Defense-in-depth: constant-time compare after DB lookup.
	// Redundant with the WHERE clause but guards against future refactors
	// that might change lookup semantics (e.g. removing the hash filter).
	if subtle.ConstantTimeCompare([]byte(tokenHash), []byte(vt.Token)) != 1 {
		return ErrTokenNotFound
	}

	user, err := s.userRepo.FindByID(ctx, vt.UserID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrUserNotFound
		}
		return fmt.Errorf("failed to find user: %w", err)
	}

	// Reject if user changed email since token was created
	if user.Email != vt.Email {
		return ErrTokenEmailMismatch
	}

	user.EmailVerified = true
	return s.runInTx(ctx, func(r txRepos) error {
		if err := r.user.Update(ctx, user); err != nil {
			return fmt.Errorf("failed to update email verified status: %w", err)
		}
		if err := r.verify.MarkUsed(ctx, vt.ID); err != nil {
			if errors.Is(err, repository.ErrTokenAlreadyUsed) {
				return ErrTokenNotFound
			}
			return fmt.Errorf("failed to mark verification token as used: %w", err)
		}
		return nil
	})
}

func (s *authService) UpdateProfile(ctx context.Context, userID int64, req ProfileUpdateRequest) (*ProfileResponse, error) {
	user, err := s.userRepo.FindByID(ctx, userID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("failed to find user: %w", err)
	}

	emailChanged := req.Email != nil && *req.Email != user.Email
	if emailChanged {
		existing, err := s.userRepo.FindByEmail(ctx, *req.Email)
		if err == nil && existing != nil {
			return nil, ErrEmailTaken
		}
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("failed to check email uniqueness: %w", err)
		}

		user.Email = *req.Email
		user.EmailVerified = false
	}

	usernameChanged := req.Username != nil && *req.Username != user.Username
	if usernameChanged {
		existing, err := s.userRepo.FindByUsername(ctx, *req.Username)
		if err == nil && existing != nil {
			return nil, ErrUsernameTaken
		}
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("failed to check username uniqueness: %w", err)
		}
		user.Username = *req.Username
	}

	if req.DisplayName != nil {
		user.DisplayName = req.DisplayName
	}

	if err := s.runInTx(ctx, func(r txRepos) error {
		if err := r.user.Update(ctx, user); err != nil {
			return fmt.Errorf("failed to update profile: %w", err)
		}

		if emailChanged {
			if err := r.verify.DeleteByUserID(ctx, userID); err != nil {
				return fmt.Errorf("failed to delete old verification token: %w", err)
			}
			token, err := generateVerificationToken()
			if err != nil {
				return fmt.Errorf("failed to generate verification token: %w", err)
			}
			vt := &models.VerificationToken{
				UserID: userID,
				Email:  *req.Email,
				Token:  models.HashToken(token),
				Type:   models.TokenTypeEmailVerification,
			}
			if err := r.verify.Create(ctx, vt); err != nil {
				return fmt.Errorf("failed to store verification token: %w", err)
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}

	return &ProfileResponse{
		UserID:        user.ID,
		Username:      user.Username,
		Email:         user.Email,
		EmailVerified: user.EmailVerified,
		DisplayName:   user.DisplayName,
	}, nil
}

// checkPasswordLength enforces the 8-byte minimum and bcrypt's 72-byte input limit.
func checkPasswordLength(password string) error {
	if len(password) < 8 {
		return errors.New("password must be at least 8 characters")
	}
	if len(password) > 72 {
		return ErrPasswordTooLong
	}
	return nil
}

func (s *authService) ChangePassword(ctx context.Context, userID int64, req ChangePasswordRequest) error {
	if err := checkPasswordLength(req.NewPassword); err != nil {
		return err
	}

	user, err := s.userRepo.FindByID(ctx, userID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrUserNotFound
		}
		return fmt.Errorf("failed to find user: %w", err)
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.CurrentPassword)); err != nil {
		return ErrPasswordMismatch
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	user.PasswordHash = string(hash)
	if err := s.userRepo.Update(ctx, user); err != nil {
		return fmt.Errorf("failed to update password: %w", err)
	}

	if err := s.invalidateAllSessions(ctx, userID); err != nil {
		return fmt.Errorf("failed to invalidate sessions: %w", err)
	}

	return nil
}

func (s *authService) ForgotPassword(ctx context.Context, emailAddr, origin string) error {
	if s.emailClient == nil {
		return ErrEmailNotConfigured
	}

	if err := s.checkRateLimit(ctx, fmt.Sprintf("reset_ratelimit:%s", emailAddr)); err != nil {
		return err
	}

	user, err := s.userRepo.FindByEmail(ctx, emailAddr)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil // Don't leak whether email exists
		}
		return fmt.Errorf("failed to find user: %w", err)
	}

	if !user.EmailVerified {
		return nil // Only allow reset for verified emails
	}

	// Delete any existing unused password reset tokens for this user
	if err := s.verifyRepo.DeleteByUserIDAndType(ctx, user.ID, models.TokenTypePasswordReset); err != nil {
		return fmt.Errorf("failed to delete existing reset token: %w", err)
	}

	rawToken, err := generateVerificationToken()
	if err != nil {
		return fmt.Errorf("failed to generate reset token: %w", err)
	}

	expiresAt := time.Now().Add(1 * time.Hour)
	vt := &models.VerificationToken{
		UserID:    user.ID,
		Email:     user.Email,
		Token:     models.HashToken(rawToken),
		Type:      models.TokenTypePasswordReset,
		ExpiresAt: &expiresAt,
	}
	if err := s.verifyRepo.Create(ctx, vt); err != nil {
		return fmt.Errorf("failed to store reset token: %w", err)
	}

	resetURL := fmt.Sprintf("%s/reset-password?token=%s", origin, rawToken)
	return s.emailClient.SendPasswordResetEmail(ctx, user.Email, user.Username, resetURL)
}

func (s *authService) ResetPassword(ctx context.Context, token, newPassword string) error {
	if err := checkPasswordLength(newPassword); err != nil {
		return err
	}

	tokenHash := models.HashToken(token)
	vt, err := s.verifyRepo.FindByTokenAndType(ctx, tokenHash, models.TokenTypePasswordReset)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrTokenNotFound
		}
		return fmt.Errorf("failed to find reset token: %w", err)
	}

	// Defense-in-depth: constant-time compare after DB lookup.
	// Redundant with the WHERE clause but guards against future refactors
	// that might change lookup semantics (e.g. removing the hash filter).
	if subtle.ConstantTimeCompare([]byte(tokenHash), []byte(vt.Token)) != 1 {
		return ErrTokenNotFound
	}

	if vt.ExpiresAt != nil && time.Now().After(*vt.ExpiresAt) {
		_ = s.verifyRepo.MarkUsed(ctx, vt.ID)
		return ErrTokenExpired
	}

	user, err := s.userRepo.FindByID(ctx, vt.UserID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrUserNotFound
		}
		return fmt.Errorf("failed to find user: %w", err)
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	user.PasswordHash = string(hash)

	if err := s.runInTx(ctx, func(r txRepos) error {
		if err := r.user.Update(ctx, user); err != nil {
			return fmt.Errorf("failed to update password: %w", err)
		}
		if err := r.verify.MarkUsed(ctx, vt.ID); err != nil {
			if errors.Is(err, repository.ErrTokenAlreadyUsed) {
				return ErrTokenNotFound
			}
			return fmt.Errorf("failed to mark reset token as used: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}

	// Best-effort: password is already changed, don't fail the operation
	// if session invalidation has issues (e.g. Redis outage)
	if err := s.invalidateAllSessions(ctx, vt.UserID); err != nil {
		logger.FromContext(ctx, s.log).Error("failed to invalidate sessions after password reset", "user_id", vt.UserID, "error", err)
	}

	return nil
}

// signTokenPair signs the access and refresh tokens for user, returning the display name they carry.
func (s *authService) signTokenPair(user *models.User, scopes map[string]string) (accessToken, refreshToken, displayName string, err error) {
	if user.DisplayName != nil {
		displayName = *user.DisplayName
	}

	accessToken, err = s.signToken(user.ID, user.Username, user.Email, user.EmailVerified, displayName, scopes, s.jwtService.GetAccessExpiry())
	if err != nil {
		return "", "", "", err
	}

	refreshToken, err = s.signToken(user.ID, user.Username, user.Email, user.EmailVerified, displayName, scopes, s.jwtService.GetRefreshExpiry())
	if err != nil {
		return "", "", "", err
	}

	return accessToken, refreshToken, displayName, nil
}

// rememberFlag is the value stored under a session's remember_me key.
func rememberFlag(rememberMe bool) string {
	if rememberMe {
		return "1"
	}
	return "0"
}

// signToken creates a JWT with email fields populated. Uses golang-jwt directly
// because portfolio-common's GenerateAccessToken/GenerateRefreshToken don't
// support email/emailVerified claims.
func (s *authService) signToken(userID int64, username, userEmail string, emailVerified bool, displayName string, scopes map[string]string, expiry time.Duration) (string, error) {
	if userID <= 0 {
		return "", fmt.Errorf("user ID must be positive")
	}
	if username == "" {
		return "", fmt.Errorf("username cannot be empty")
	}

	var scopesCopy map[string]string
	if scopes != nil {
		scopesCopy = make(map[string]string, len(scopes))
		for k, v := range scopes {
			scopesCopy[k] = v
		}
	}

	now := time.Now()
	claims := jwt.Claims{
		UserID:        userID,
		Username:      username,
		Email:         userEmail,
		EmailVerified: emailVerified,
		DisplayName:   displayName,
		Scopes:        scopesCopy,
		RegisteredClaims: jwtlib.RegisteredClaims{
			ExpiresAt: jwtlib.NewNumericDate(now.Add(expiry)),
			IssuedAt:  jwtlib.NewNumericDate(now),
		},
	}

	token := jwtlib.NewWithClaims(jwtlib.SigningMethodHS256, claims)
	return token.SignedString([]byte(s.jwtSecret))
}

func (s *authService) checkRateLimit(ctx context.Context, key string) error {
	count, err := s.redis.Incr(ctx, key).Result()
	if err != nil {
		return fmt.Errorf("failed to check rate limit: %w", err)
	}
	if count == 1 {
		if err := s.redis.Expire(ctx, key, s.verifyRateLimitWindow).Err(); err != nil {
			s.redis.Del(ctx, key)
			return fmt.Errorf("failed to set rate limit expiry: %w", err)
		}
	}
	if count > s.verifyRateLimitMax {
		return ErrRateLimited
	}
	return nil
}

func (s *authService) invalidateAllSessions(ctx context.Context, userID int64) error {
	prefix := fmt.Sprintf(redisRefreshTokenPrefix, userID, "")
	iter := s.redis.Scan(ctx, 0, prefix+"*", 100).Iterator()
	for key := range iter.Vals(ctx) {
		if err := s.redis.Del(ctx, key).Err(); err != nil {
			return fmt.Errorf("failed to delete session key: %w", err)
		}
		sessionID := key[len(prefix):]
		if err := s.redis.Del(ctx, fmt.Sprintf(redisRefreshTokenGracePrefix, userID, sessionID)).Err(); err != nil {
			return fmt.Errorf("failed to delete grace key: %w", err)
		}
		if err := s.redis.Del(ctx, fmt.Sprintf(redisRememberMePrefix, userID, sessionID)).Err(); err != nil {
			return fmt.Errorf("failed to delete remember_me key: %w", err)
		}
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("failed to scan sessions: %w", err)
	}
	return nil
}

func generateVerificationToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
