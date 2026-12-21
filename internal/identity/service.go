// Package identity owns credentials and refresh session transactions.
package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nuttakulsv/go-starter-production/internal/httpx"
	"github.com/nuttakulsv/go-starter-production/internal/token"
)

// TokenPair is returned by successful sign-in and token rotation operations.
type TokenPair struct {
	TokenType    string `json:"tokenType"`
	AccessToken  string `json:"accessToken"`
	ExpiresIn    int64  `json:"expiresIn"`
	RefreshToken string `json:"refreshToken"`
}

// RegisterInput contains a validated registration request.
type RegisterInput struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Name     string `json:"name"`
}

// LoginInput contains validated login credentials.
type LoginInput struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// ChangePasswordInput contains the authenticated identity and both passwords.
type ChangePasswordInput struct {
	Claims          token.Claims
	CurrentPassword string
	NewPassword     string
	// UserAuthorization carries the original bearer header for split-mode forwarding.
	UserAuthorization string `json:"-"`
}

// Metrics contains optional concurrency-safe counter callbacks.
type Metrics struct {
	// LoginFailure increments auth_login_failures for rejected credentials.
	LoginFailure func()
	// RefreshReuse increments auth_refresh_reuse after revocation commits.
	RefreshReuse func()
}

// Service implements session operations against a shared PostgreSQL pool.
type Service struct {
	pool       *pgxpool.Pool
	issuer     *token.Issuer
	refreshTTL time.Duration
	passwords  *hashGate
	dummyHash  string
	metrics    Metrics
}

// New constructs a service and prepares the dummy password hash.
func New(ctx context.Context, pool *pgxpool.Pool, issuer *token.Issuer, refreshTTL time.Duration, hashConcurrency int, metrics Metrics) (*Service, error) {
	if hashConcurrency < 1 || refreshTTL < time.Second {
		return nil, errors.New("invalid identity configuration")
	}
	s := &Service{pool: pool, issuer: issuer, refreshTTL: refreshTTL, passwords: newHashGate(hashConcurrency), metrics: metrics}
	hash, err := s.passwords.hash(ctx, uuid.NewString())
	if err != nil {
		return nil, err
	}
	s.dummyHash = hash
	return s, nil
}

// HashLoad returns the current number of active password hashes and queued waiters.
func (s *Service) HashLoad() (active, waiting int) {
	return len(s.passwords.active), len(s.passwords.waiting)
}

// HashRejections returns the cumulative number of password capacity rejections.
func (s *Service) HashRejections() uint64 { return s.passwords.rejected.Load() }

// Register atomically creates a normal user and their first refresh family.
func (s *Service) Register(ctx context.Context, input RegisterInput) (TokenPair, error) {
	hash, err := s.passwords.hash(ctx, input.Password)
	if err != nil {
		return TokenPair{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return TokenPair{}, err
	}
	defer rollback(tx)
	u, err := scanUser(tx.QueryRow(ctx, `
		INSERT INTO users (email, password_hash, name) VALUES ($1, $2, $3)
		ON CONFLICT (email) DO NOTHING RETURNING `+userColumns, input.Email, hash, input.Name))
	if errors.Is(err, pgx.ErrNoRows) {
		return TokenPair{}, errEmailTaken
	}
	if err != nil {
		return TokenPair{}, err
	}
	return s.issueAndCommit(ctx, tx, u, uuid.NewString())
}

// Login verifies either the stored hash or the dummy hash before opening a
// transaction, then serializes issuance with credential changes.
func (s *Service) Login(ctx context.Context, input LoginInput) (TokenPair, error) {
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	u, err := scanUser(s.pool.QueryRow(lookupCtx, "SELECT "+userColumns+" FROM users WHERE email = $1", input.Email))
	cancel()
	unknown := errors.Is(err, pgx.ErrNoRows)
	if err != nil && !unknown {
		return TokenPair{}, err
	}
	hash := u.passwordHash
	if unknown {
		hash = s.dummyHash
	}
	match, err := s.passwords.verify(ctx, input.Password, hash)
	if err != nil {
		return TokenPair{}, err
	}
	if unknown || !match {
		return TokenPair{}, s.loginFailure()
	}

	ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return TokenPair{}, err
	}
	defer rollback(tx)
	if err := lockUser(ctx, tx, u.id); err != nil {
		return TokenPair{}, err
	}
	current, err := scanUser(tx.QueryRow(ctx, "SELECT "+userColumns+" FROM users WHERE id = $1", u.id))
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (current.passwordHash != hash || current.version != u.version)) {
		return TokenPair{}, s.loginFailure()
	}
	if err != nil {
		return TokenPair{}, err
	}
	return s.issueAndCommit(ctx, tx, current, uuid.NewString())
}

func (s *Service) loginFailure() error {
	if s.metrics.LoginFailure != nil {
		s.metrics.LoginFailure()
	}
	return errCredentials
}

// Refresh rotates an unspent token within its original family.
func (s *Service) Refresh(ctx context.Context, raw string) (TokenPair, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return TokenPair{}, err
	}
	defer rollback(tx)

	stored, err := scanRefresh(tx.QueryRow(ctx, "SELECT "+refreshColumns+" FROM refresh_tokens WHERE token_hash = $1", refreshDigest(raw)))
	if errors.Is(err, pgx.ErrNoRows) {
		return TokenPair{}, errRefreshInvalid
	}
	if err != nil {
		return TokenPair{}, err
	}
	if err := lockUser(ctx, tx, stored.userID); err != nil {
		return TokenPair{}, err
	}
	// READ COMMITTED sees the row as it stands after the preceding transaction.
	stored, err = scanRefresh(tx.QueryRow(ctx, "SELECT "+refreshColumns+" FROM refresh_tokens WHERE id = $1", stored.id))
	if errors.Is(err, pgx.ErrNoRows) {
		return TokenPair{}, errRefreshInvalid
	}
	if err != nil {
		return TokenPair{}, err
	}
	now := time.Now()
	if stored.revokedAt != nil {
		return TokenPair{}, s.replay(ctx, tx, stored, now)
	}
	if !stored.expiresAt.After(now) {
		return TokenPair{}, errRefreshExpired
	}
	tag, err := tx.Exec(ctx, "UPDATE refresh_tokens SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL", stored.id, now)
	if err != nil {
		return TokenPair{}, err
	}
	if tag.RowsAffected() == 0 {
		var exists bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM refresh_tokens WHERE id = $1)", stored.id).Scan(&exists); err != nil {
			return TokenPair{}, err
		}
		if !exists {
			return TokenPair{}, errRefreshInvalid
		}
		return TokenPair{}, s.replay(ctx, tx, stored, now)
	}
	u, err := scanUser(tx.QueryRow(ctx, "SELECT "+userColumns+" FROM users WHERE id = $1", stored.userID))
	if errors.Is(err, pgx.ErrNoRows) {
		return TokenPair{}, errCredentials
	}
	if err != nil {
		return TokenPair{}, err
	}
	return s.issueAndCommit(ctx, tx, u, stored.familyID)
}

func (s *Service) replay(ctx context.Context, tx pgx.Tx, stored refreshRow, now time.Time) error {
	if err := revokeFamily(ctx, tx, stored.familyID, now); err != nil {
		return err
	}
	// Replay is an authentication failure but its revocation is a successful write.
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if s.metrics.RefreshReuse != nil {
		s.metrics.RefreshReuse()
	}
	httpx.Logger(ctx).WarnContext(ctx, "Refresh token reuse detected", "userId", stored.userID, "familyId", stored.familyID)
	return errRefreshReused
}

// Logout revokes the family of a known token, including a previously spent token.
func (s *Service) Logout(ctx context.Context, raw string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer rollback(tx)
	stored, err := scanRefresh(tx.QueryRow(ctx, "SELECT "+refreshColumns+" FROM refresh_tokens WHERE token_hash = $1", refreshDigest(raw)))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := lockUser(ctx, tx, stored.userID); err != nil {
		return err
	}
	if err := revokeFamily(ctx, tx, stored.familyID, time.Now()); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ChangePassword replaces credentials and all existing refresh families in one transaction.
func (s *Service) ChangePassword(ctx context.Context, input ChangePasswordInput) (TokenPair, error) {
	claims := input.Claims
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	u, err := scanUser(s.pool.QueryRow(lookupCtx, "SELECT "+userColumns+" FROM users WHERE id = $1", claims.Subject))
	cancel()
	if errors.Is(err, pgx.ErrNoRows) {
		return TokenPair{}, errTokenInvalid
	}
	if err != nil {
		return TokenPair{}, err
	}
	if u.version != claims.Version {
		return TokenPair{}, errTokenInvalid
	}
	match, err := s.passwords.verify(ctx, input.CurrentPassword, u.passwordHash)
	if err != nil {
		return TokenPair{}, err
	}
	if !match {
		return TokenPair{}, errCurrentPassword
	}
	hash, err := s.passwords.hash(ctx, input.NewPassword)
	if err != nil {
		return TokenPair{}, err
	}

	ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return TokenPair{}, err
	}
	defer rollback(tx)
	if err := lockUser(ctx, tx, u.id); err != nil {
		return TokenPair{}, err
	}
	// The verified hash and token version must still match under the lock.
	updated, err := scanUser(tx.QueryRow(ctx, `
		UPDATE users SET password_hash = $2, token_version = token_version + 1, updated_at = now()
		WHERE id = $1 AND password_hash = $3 AND token_version = $4 RETURNING `+userColumns,
		u.id, hash, u.passwordHash, claims.Version))
	if errors.Is(err, pgx.ErrNoRows) {
		return TokenPair{}, errTokenInvalid
	}
	if err != nil {
		return TokenPair{}, err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM refresh_tokens WHERE user_id = $1", u.id); err != nil {
		return TokenPair{}, err
	}
	return s.issueAndCommit(ctx, tx, updated, uuid.NewString())
}

func refreshDigest(raw string) string {
	digest := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func (s *Service) issueAndCommit(ctx context.Context, tx pgx.Tx, u user, family string) (TokenPair, error) {
	now := time.Now()
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return TokenPair{}, err
	}
	raw := base64.RawURLEncoding.EncodeToString(random[:])
	if err := cleanupExpired(ctx, tx, u.id, now); err != nil {
		return TokenPair{}, err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO refresh_tokens (user_id, family_id, token_hash, expires_at) VALUES ($1,$2,$3,$4)`,
		u.id, family, refreshDigest(raw), now.Add(s.refreshTTL)); err != nil {
		return TokenPair{}, err
	}
	access, err := s.issuer.Issue(token.Claims{Subject: u.id, Role: u.role, Version: u.version}, now)
	if err != nil {
		return TokenPair{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return TokenPair{}, err
	}
	return TokenPair{TokenType: "Bearer", AccessToken: access, ExpiresIn: s.issuer.ExpiresIn(), RefreshToken: raw}, nil
}
