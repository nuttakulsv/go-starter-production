// Package app configures and runs the application process.
package app

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/nuttakulsv/go-starter-production/internal/httpx"
	"github.com/nuttakulsv/go-starter-production/internal/postgres"
	"github.com/nuttakulsv/go-starter-production/internal/token"
)

// Target selects the responsibilities of this process.
type Target string

const (
	// TargetAll serves all application operations in one process.
	TargetAll Target = "all"
	// TargetAPI serves public operations and delegates identity work.
	TargetAPI Target = "api"
	// TargetIdentity serves private identity operations.
	TargetIdentity Target = "identity"
)

// Config contains validated startup settings. Tracing exporters read OTEL_*
// directly from the environment when configured.
type Config struct {
	AppEnv                   string
	Target                   Target
	BindAddress              string
	Port                     int
	ManagementPort           int
	LogLevel                 slog.Level
	HTTPLogLevel             *slog.Level
	Database                 postgres.Config
	AccessTokenTTL           time.Duration
	RefreshTokenTTL          time.Duration
	CORSOrigins              []string
	TrustProxy               string
	TrustedProxies           []netip.Prefix
	BodyLimit                int64
	RateLimitMax             int
	AuthRateLimitMax         int
	SwaggerEnabled           bool
	PprofEnabled             bool
	ManagementBindAddress    string
	AdminEmail               string
	AdminPassword            string
	IdentityURL              *url.URL
	InternalToken            string
	JWTPrivateKeyFile        string
	JWTPublicKeysFile        string
	MaxInFlight              int
	HashConcurrency          int
	TraceSamplingProbability float64
	TracingDisabled          bool
	ShutdownPropagationDelay time.Duration
}

const defaultTrustedProxies = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,100.64.0.0/10,127.0.0.0/8,fc00::/7,fe80::/10,::1/128"

// LoadConfig reads the optional .env, the process environment and the target
// flag. All configuration errors are returned together without rejected values.
func LoadConfig(args []string) (Config, error) {
	fileValues, fileErr := readDotEnv(".env")
	lookup := func(key string) (string, bool) {
		if value, ok := os.LookupEnv(key); ok {
			return value, true
		}
		value, ok := fileValues[key]
		return value, ok
	}
	cfg, err := parseConfig(lookup, args)
	return cfg, errors.Join(fileErr, err)
}

type configReader struct {
	lookup func(string) (string, bool)
	errs   []error
}

func (r *configReader) fail(key, message string) {
	r.errs = append(r.errs, fmt.Errorf("%s: %s", key, message))
}

func (r *configReader) value(key, fallback string) string {
	if value, ok := r.lookup(key); ok {
		return value
	}
	return fallback
}

func (r *configReader) choice(key, fallback string, choices ...string) string {
	value := r.value(key, fallback)
	for _, choice := range choices {
		if value == choice {
			return value
		}
	}
	r.fail(key, "must be one of "+strings.Join(choices, ", "))
	return fallback
}

func (r *configReader) integer(key string, fallback, min, max int) int {
	value, err := strconv.Atoi(r.value(key, strconv.Itoa(fallback)))
	if err != nil || value < min || value > max {
		r.fail(key, fmt.Sprintf("must be an integer between %d and %d", min, max))
		return fallback
	}
	return value
}

func (r *configReader) duration(key, fallback string) time.Duration {
	value, err := parseDuration(r.value(key, fallback))
	if err != nil || value < time.Second {
		r.fail(key, "must be a duration of at least 1s (units s, m, h, d)")
		value, _ = parseDuration(fallback)
	}
	return value
}

func parseDuration(value string) (time.Duration, error) {
	if len(value) < 2 {
		return 0, errors.New("invalid duration")
	}
	units := map[byte]time.Duration{'s': time.Second, 'm': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour}
	unit := units[value[len(value)-1]]
	n, err := strconv.ParseInt(value[:len(value)-1], 10, 64)
	if err != nil || unit == 0 || n < 0 || n > math.MaxInt64/int64(unit) {
		return 0, errors.New("invalid duration")
	}
	return time.Duration(n) * unit, nil
}

func parseSize(value string) (int64, error) {
	number := strings.TrimRight(value, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
	unit := strings.ToUpper(strings.TrimPrefix(value, number))
	units := map[string]int64{"": 1, "B": 1, "KB": 1 << 10, "MB": 1 << 20, "GB": 1 << 30, "TB": 1 << 40}
	multiplier := units[unit]
	n, err := strconv.ParseInt(number, 10, 64)
	if err != nil || multiplier == 0 || n < 1 || n > math.MaxInt64/multiplier {
		return 0, errors.New("invalid size")
	}
	return n * multiplier, nil
}

func splitValues(value string) []string {
	var values []string
	for _, entry := range strings.Split(value, ",") {
		if entry = httpx.Strip(entry); entry != "" {
			values = append(values, entry)
		}
	}
	return values
}

func parseConfig(lookup func(string) (string, bool), args []string) (Config, error) {
	r := configReader{lookup: lookup}
	cfg := Config{AppEnv: r.choice("APP_ENV", "dev", "dev", "prod")}
	target := r.value("TARGET", "all")
	flags := flag.NewFlagSet("starter", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&target, "target", target, "all, api or identity")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		r.fail("command line", "expected only -target=all, -target=api or -target=identity")
	}
	switch Target(target) {
	case TargetAll, TargetAPI, TargetIdentity:
		cfg.Target = Target(target)
	default:
		r.fail("TARGET", "must be all, api or identity")
	}
	cfg.BindAddress = r.value("BIND_ADDRESS", "")
	cfg.Port = r.integer("PORT", 8080, 1, 65535)
	cfg.ManagementPort = r.integer("MANAGEMENT_PORT", 8081, 1, 65535)
	if cfg.Port == cfg.ManagementPort {
		r.fail("MANAGEMENT_PORT", "must differ from PORT")
	}
	if err := cfg.LogLevel.UnmarshalText([]byte(r.value("LOG_LEVEL", "INFO"))); err != nil {
		r.fail("LOG_LEVEL", "must be a valid slog level (DEBUG, INFO, WARN, ERROR)")
	}

	if value, ok := lookup("LOGGING_LEVEL_HTTP"); ok {
		var level slog.Level
		if err := level.UnmarshalText([]byte(value)); err != nil {
			r.fail("LOGGING_LEVEL_HTTP", "must be a valid slog level (DEBUG, INFO, WARN, ERROR)")
		} else {
			cfg.HTTPLogLevel = &level
		}
	}

	cfg.Database = postgres.Config{
		URL: r.value("DATABASE_URL", ""), Username: r.value("DATABASE_USERNAME", ""),
		Password: r.value("DATABASE_PASSWORD", ""),
		MaxConns: int32(r.integer("DATABASE_POOL_MAX", 10, 1, math.MaxInt32)), //nolint:gosec // bounded to MaxInt32 by integer()
	}
	if _, err := cfg.Database.PoolConfig(); err != nil {
		r.errs = append(r.errs, err)
	}
	cfg.AccessTokenTTL = r.duration("ACCESS_TOKEN_TTL", "15m")
	cfg.RefreshTokenTTL = r.duration("REFRESH_TOKEN_TTL", "30d")
	cfg.CORSOrigins = splitValues(r.value("CORS_ORIGINS", ""))
	for _, origin := range cfg.CORSOrigins {
		if !validOrigin(origin) {
			r.fail("CORS_ORIGINS", "must contain valid origin patterns")
			break
		}
	}
	cfg.TrustProxy = r.choice("TRUST_PROXY", "none", "none", "native")
	for _, address := range splitValues(r.value("TRUSTED_PROXIES", defaultTrustedProxies)) {
		prefix, err := netip.ParsePrefix(address)
		if err != nil {
			r.fail("TRUSTED_PROXIES", "must contain CIDR prefixes")
			continue
		}
		cfg.TrustedProxies = append(cfg.TrustedProxies, prefix.Masked())
	}
	var err error
	cfg.BodyLimit, err = parseSize(r.value("BODY_LIMIT", "100KB"))
	if err != nil {
		r.fail("BODY_LIMIT", "must be a positive byte size (B, KB, MB, GB, TB)")
	}
	cfg.RateLimitMax = r.integer("RATE_LIMIT_MAX", 100, 1, math.MaxInt32)
	cfg.AuthRateLimitMax = r.integer("AUTH_RATE_LIMIT_MAX", 10, 1, math.MaxInt32)
	cfg.SwaggerEnabled, err = strconv.ParseBool(r.value("SWAGGER_ENABLED", strconv.FormatBool(cfg.AppEnv != "prod")))
	if err != nil {
		r.fail("SWAGGER_ENABLED", "must be a boolean")
	}
	// Profiles expose goroutine stacks and can pin a CPU for their duration: dev only unless asked for.
	cfg.PprofEnabled, err = strconv.ParseBool(r.value("PPROF_ENABLED", strconv.FormatBool(cfg.AppEnv == "dev")))
	if err != nil {
		r.fail("PPROF_ENABLED", "must be a boolean")
	}
	managementBind := ""
	if cfg.AppEnv == "dev" {
		managementBind = "127.0.0.1"
	}
	cfg.ManagementBindAddress = r.value("MANAGEMENT_BIND_ADDRESS", managementBind)
	cfg.TraceSamplingProbability = 1
	if cfg.AppEnv == "prod" {
		cfg.TraceSamplingProbability = 0.1
	}

	cfg.TraceSamplingProbability, err = strconv.ParseFloat(r.value("MANAGEMENT_TRACING_SAMPLING_PROBABILITY", strconv.FormatFloat(cfg.TraceSamplingProbability, 'f', -1, 64)), 64)
	if err != nil || math.IsNaN(cfg.TraceSamplingProbability) || cfg.TraceSamplingProbability < 0 || cfg.TraceSamplingProbability > 1 {
		r.fail("MANAGEMENT_TRACING_SAMPLING_PROBABILITY", "must be a probability between 0 and 1")
	}
	tracingEnabled, err := strconv.ParseBool(r.value("MANAGEMENT_TRACING_ENABLED", "true"))
	if err != nil {
		r.fail("MANAGEMENT_TRACING_ENABLED", "must be a boolean")
	}
	cfg.TracingDisabled = !tracingEnabled

	cfg.AdminEmail = httpx.NormalizeEmail(r.value("ADMIN_EMAIL", ""))
	cfg.AdminPassword = r.value("ADMIN_PASSWORD", "")
	var adminValidation httpx.Validation
	adminValidation.Email("ADMIN_EMAIL", &cfg.AdminEmail)
	adminValidation.Size("ADMIN_EMAIL", &cfg.AdminEmail, 0, 254)
	for _, issue := range adminValidation {
		r.fail(issue.Path, issue.Message)
	}
	if cfg.AdminPassword != "" && httpx.UTF16Length(cfg.AdminPassword) < 8 {
		r.fail("ADMIN_PASSWORD", "must be at least 8 characters")
	}

	if identityURL := r.value("IDENTITY_URL", ""); identityURL != "" {
		parsed, err := url.Parse(identityURL)
		if err != nil || !isHTTPURL(parsed) || parsed.RawQuery != "" || parsed.Fragment != "" {
			r.fail("IDENTITY_URL", "must be an absolute HTTP or HTTPS URL")
		} else {
			cfg.IdentityURL = parsed
		}
	} else if cfg.Target == TargetAPI {
		r.fail("IDENTITY_URL", "is required for the api target")
	}
	cfg.InternalToken = r.value("INTERNAL_TOKEN", "")
	if err := validateInternalToken(cfg.Target, cfg.InternalToken); err != nil {
		r.errs = append(r.errs, err)
	}
	cfg.JWTPrivateKeyFile = r.value("JWT_PRIVATE_KEY_FILE", "")
	if cfg.Target == TargetAPI {
		cfg.JWTPrivateKeyFile = ""
	} else if cfg.JWTPrivateKeyFile != "" {
		if !validPrivateKey(cfg.JWTPrivateKeyFile) {
			r.fail("JWT_PRIVATE_KEY_FILE", "must contain a readable PKCS#8 PEM Ed25519 private key")
		}
	} else if cfg.Target == TargetAll || cfg.Target == TargetIdentity {
		r.fail("JWT_PRIVATE_KEY_FILE", "is required for the all and identity targets")
	}
	cfg.JWTPublicKeysFile = r.value("JWT_PUBLIC_KEYS_FILE", "")
	if cfg.Target == TargetAPI {
		cfg.JWTPublicKeysFile = ""
	} else if cfg.JWTPublicKeysFile != "" && !validPublicKeys(cfg.JWTPublicKeysFile) {
		r.fail("JWT_PUBLIC_KEYS_FILE", "must contain a readable Ed25519 public JWK set")
	}
	cfg.MaxInFlight = r.integer("MAX_IN_FLIGHT", 64, 1, math.MaxInt32)
	cfg.HashConcurrency = r.integer("HASH_CONCURRENCY", min(2, runtime.GOMAXPROCS(0)), 1, math.MaxInt32)
	cfg.ShutdownPropagationDelay, err = time.ParseDuration(r.value("SHUTDOWN_PROPAGATION_DELAY", "1s"))
	if err != nil || cfg.ShutdownPropagationDelay < 0 {
		r.fail("SHUTDOWN_PROPAGATION_DELAY", "must be a nonnegative duration")
	}
	if err := errors.Join(r.errs...); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func validateInternalToken(target Target, value string) error {
	if value == "" {
		if target == TargetAPI || target == TargetIdentity {
			return errors.New("INTERNAL_TOKEN: is required for the api and identity targets")
		}
		return nil
	}
	if len(value) < 32 {
		return errors.New("INTERNAL_TOKEN: must be at least 32 characters")
	}
	if strings.IndexFunc(value, func(r rune) bool { return r <= ' ' || r >= 127 }) >= 0 {
		return errors.New("INTERNAL_TOKEN: must contain only visible ASCII characters")
	}
	return nil
}

func isHTTPURL(u *url.URL) bool {
	if u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		return err == nil && n >= 1 && n <= 65535
	}
	return true
}

func validOrigin(origin string) bool {
	if origin == "*" || origin == "null" {
		return true
	}
	// Spring permits a wildcard port in an origin pattern.
	origin = strings.TrimSuffix(origin, ":[*]")
	u, err := url.Parse(origin)
	return err == nil && isHTTPURL(u) && (u.Path == "" || u.Path == "/") && u.RawQuery == "" && u.Fragment == ""
}

func validPrivateKey(path string) bool {
	_, err := token.LoadPrivateKey(path)
	return err == nil
}

func validPublicKeys(path string) bool {
	_, err := token.LoadPublicKeys(path)
	return err == nil
}

func readDotEnv(path string) (map[string]string, error) {
	values := make(map[string]string)
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return values, nil
	}
	if err != nil {
		return values, errors.New("could not read .env")
	}
	defer file.Close()
	var errs []error
	scanner := bufio.NewScanner(file)
	for line := 1; scanner.Scan(); line++ {
		text := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\ufeff"))
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		text = strings.TrimPrefix(text, "export ")
		key, value, ok := strings.Cut(text, "=")
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if !ok || key == "" || strings.ContainsAny(key, " \t") {
			errs = append(errs, fmt.Errorf("invalid .env assignment on line %d", line))
			continue
		}
		if strings.HasPrefix(value, "'") || strings.HasPrefix(value, "\"") {
			if len(value) < 2 || value[0] != value[len(value)-1] {
				errs = append(errs, fmt.Errorf("invalid .env quoting on line %d", line))
				continue
			}
			value = value[1 : len(value)-1]
		}
		values[key] = value
	}
	if scanner.Err() != nil {
		errs = append(errs, errors.New("could not read .env completely"))
	}
	return values, errors.Join(errs...)
}
