package app

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func privateKeyFile(t *testing.T) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func parseValues(values map[string]string, args ...string) (Config, error) {
	return parseConfig(func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}, args)
}

func TestConfigDefaults(t *testing.T) {
	cfg, err := parseValues(map[string]string{
		"DATABASE_URL":         "postgres://localhost/starter",
		"JWT_PRIVATE_KEY_FILE": privateKeyFile(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AppEnv != "dev" || cfg.Target != TargetAll || cfg.Port != 8080 || cfg.ManagementPort != 8081 || cfg.BindAddress != "" || cfg.InternalToken != "" ||
		cfg.LogLevel.String() != "INFO" || cfg.Database.MaxConns != 10 ||
		cfg.AccessTokenTTL != 15*time.Minute || cfg.RefreshTokenTTL != 30*24*time.Hour ||
		cfg.BodyLimit != 102400 || cfg.RateLimitMax != 100 || cfg.AuthRateLimitMax != 10 ||
		!cfg.SwaggerEnabled || cfg.TraceSamplingProbability != 1 || cfg.MaxInFlight != 64 ||
		cfg.HashConcurrency != min(2, runtime.GOMAXPROCS(0)) || len(cfg.TrustedProxies) != 9 || cfg.TrustProxy != "none" {
		t.Fatal("unexpected defaults")
	}
}

func TestConfigOverrides(t *testing.T) {
	values := map[string]string{
		"APP_ENV": "prod", "TARGET": "identity", "PORT": "1234", "MANAGEMENT_PORT": "1235",
		"LOG_LEVEL": "DEBUG", "DATABASE_URL": "jdbc:postgresql://localhost/starter",
		"DATABASE_USERNAME": "user", "DATABASE_PASSWORD": "secret", "DATABASE_POOL_MAX": "3",
		"ACCESS_TOKEN_TTL": "1s", "REFRESH_TOKEN_TTL": "2d", "CORS_ORIGINS": " https://a.example.com , ,https://*.example.com ",
		"TRUST_PROXY": "native", "TRUSTED_PROXIES": "127.0.0.0/8, ::1/128", "BODY_LIMIT": "2MB",
		"RATE_LIMIT_MAX": "9", "AUTH_RATE_LIMIT_MAX": "2", "SWAGGER_ENABLED": "true",
		"ADMIN_EMAIL": " Admin@EXAMPLE.COM ", "ADMIN_PASSWORD": "😀😀😀😀",
		"IDENTITY_URL": "http://localhost:9090", "MAX_IN_FLIGHT": "8", "HASH_CONCURRENCY": "1",
		"BIND_ADDRESS": "127.0.0.1", "INTERNAL_TOKEN": strings.Repeat("t", 32),
		"SHUTDOWN_PROPAGATION_DELAY": "0s",
		"LOGGING_LEVEL_HTTP":         "WARN",
		"MANAGEMENT_TRACING_ENABLED": "false",
	}
	cfg, err := parseValues(values, "-target=api")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AppEnv != "prod" || cfg.TraceSamplingProbability != 0.1 || !cfg.SwaggerEnabled ||
		cfg.Target != TargetAPI || cfg.Port != 1234 || cfg.ManagementPort != 1235 || cfg.LogLevel.String() != "DEBUG" ||
		cfg.BindAddress != values["BIND_ADDRESS"] || cfg.InternalToken != values["INTERNAL_TOKEN"] ||
		cfg.Database.Username != "user" || cfg.Database.Password != "secret" || cfg.Database.MaxConns != 3 ||
		cfg.AccessTokenTTL != time.Second || cfg.RefreshTokenTTL != 48*time.Hour || cfg.BodyLimit != 2<<20 ||
		cfg.TrustProxy != "native" || len(cfg.TrustedProxies) != 2 || cfg.AdminEmail != "admin@example.com" ||
		cfg.AdminPassword != "😀😀😀😀" || cfg.RateLimitMax != 9 || cfg.AuthRateLimitMax != 2 ||
		cfg.MaxInFlight != 8 || cfg.HashConcurrency != 1 || cfg.IdentityURL.String() != values["IDENTITY_URL"] ||
		cfg.ShutdownPropagationDelay != 0 || cfg.HTTPLogLevel == nil || *cfg.HTTPLogLevel != slog.LevelWarn || !cfg.TracingDisabled {
		t.Fatal("unexpected overrides")
	}
	if !reflect.DeepEqual(cfg.CORSOrigins, []string{"https://a.example.com", "https://*.example.com"}) {
		t.Fatalf("CORS origins: %v", cfg.CORSOrigins)
	}
	delete(values, "SWAGGER_ENABLED")
	values["MANAGEMENT_TRACING_SAMPLING_PROBABILITY"] = "0.25"
	cfg, err = parseValues(values, "-target=api")
	if err != nil || cfg.SwaggerEnabled || cfg.TraceSamplingProbability != 0.25 {
		t.Fatal("production docs should default to disabled")
	}
}

func TestConfigReportsEveryProblemWithoutSecrets(t *testing.T) {
	const shortPassword = "pw-1234"
	const databaseSecret = "dbsecret-123"
	const urlSecret = "urlsecret-123"
	const internalSecret = "internal-secret-123"
	values := map[string]string{
		"APP_ENV": "staging", "TARGET": "all", "PORT": "invalid", "MANAGEMENT_PORT": "-1",
		"LOG_LEVEL": "TRACE-invalid", "DATABASE_URL": "postgres://user:" + urlSecret + "@localhost:invalid/db",
		"DATABASE_PASSWORD": databaseSecret, "DATABASE_POOL_MAX": "0", "ACCESS_TOKEN_TTL": "0s",
		"REFRESH_TOKEN_TTL": "9999999999999999999d", "CORS_ORIGINS": "not-an-origin",
		"TRUST_PROXY": "bad", "TRUSTED_PROXIES": "bad-cidr", "BODY_LIMIT": "9999999999999999999TB",
		"RATE_LIMIT_MAX": "0", "AUTH_RATE_LIMIT_MAX": "-1", "SWAGGER_ENABLED": "maybe",
		"ADMIN_EMAIL": "invalid", "ADMIN_PASSWORD": shortPassword, "IDENTITY_URL": "file:///secret",
		"INTERNAL_TOKEN":       internalSecret,
		"JWT_PUBLIC_KEYS_FILE": "/nonexistent", "MAX_IN_FLIGHT": "0", "HASH_CONCURRENCY": "0",
		"SHUTDOWN_PROPAGATION_DELAY": "-1s",
		"LOGGING_LEVEL_HTTP":         "invalid", "MANAGEMENT_TRACING_SAMPLING_PROBABILITY": "NaN", "MANAGEMENT_TRACING_ENABLED": "invalid",
	}
	_, err := parseValues(values)
	if err == nil {
		t.Fatal("invalid configuration accepted")
	}
	message := err.Error()
	for key := range values {
		if key == "TARGET" || key == "DATABASE_PASSWORD" {
			continue
		}
		if !strings.Contains(message, key+":") && !strings.Contains(message, key+" ") {
			t.Errorf("missing issue for %s", key)
		}
	}
	if !strings.Contains(message, "JWT_PRIVATE_KEY_FILE") {
		t.Error("missing private key issue")
	}
	for _, secret := range []string{shortPassword, databaseSecret, urlSecret, internalSecret} {
		if strings.Contains(message, secret) {
			t.Error("configuration error exposed a secret")
		}
	}
}

func TestConfigTargetRequirements(t *testing.T) {
	_, err := parseValues(map[string]string{"TARGET": "api", "DATABASE_URL": "postgres://localhost/starter"})
	if err == nil || !strings.Contains(err.Error(), "IDENTITY_URL") || strings.Contains(err.Error(), "JWT_PRIVATE_KEY_FILE") {
		t.Fatalf("API target validation: %v", err)
	}
	_, err = parseValues(map[string]string{"TARGET": "invalid", "DATABASE_URL": "postgres://localhost/starter"})
	if err == nil || !strings.Contains(err.Error(), "TARGET") {
		t.Fatalf("invalid target validation: %v", err)
	}
	cfg, err := parseValues(map[string]string{
		"TARGET": "api", "DATABASE_URL": "postgres://localhost/starter", "IDENTITY_URL": "http://identity:8090",
		"INTERNAL_TOKEN":       strings.Repeat("t", 32),
		"JWT_PRIVATE_KEY_FILE": "/unmounted-private-key.pem", "JWT_PUBLIC_KEYS_FILE": "/unmounted-public-keys.json",
	})
	if err != nil || cfg.JWTPrivateKeyFile != "" || cfg.JWTPublicKeysFile != "" {
		t.Fatalf("API must use only remote verification keys: %v", err)
	}
}

func TestConfigInternalTokenPerTarget(t *testing.T) {
	key := privateKeyFile(t)
	for _, target := range []Target{TargetAll, TargetAPI, TargetIdentity} {
		t.Run(string(target), func(t *testing.T) {
			for _, test := range []struct {
				name  string
				value string
				valid bool
			}{
				{"absent", "", target == TargetAll},
				{"short", strings.Repeat("s", 31), false},
				{"minimum", strings.Repeat("t", 32), true},
				{"longer", strings.Repeat("a", 64), true},
				{"invalid header", strings.Repeat("s", 32) + "\nsecret", false},
			} {
				t.Run(test.name, func(t *testing.T) {
					values := map[string]string{
						"TARGET": string(target), "DATABASE_URL": "postgres://localhost/starter",
						"JWT_PRIVATE_KEY_FILE": key, "IDENTITY_URL": "http://identity:8090",
					}
					if test.value != "" {
						values["INTERNAL_TOKEN"] = test.value
					}
					cfg, err := parseValues(values)
					if test.valid {
						if err != nil || cfg.InternalToken != test.value {
							t.Fatal("valid token configuration rejected")
						}
						return
					}
					if err == nil || !strings.Contains(err.Error(), "INTERNAL_TOKEN") {
						t.Fatal("missing token configuration error")
					}
					if test.value != "" && strings.Contains(err.Error(), test.value) {
						t.Fatal("configuration error exposed the internal token")
					}
				})
			}
		})
	}
}

func TestDotEnvPrecedence(t *testing.T) {
	t.Chdir(t.TempDir())
	key := privateKeyFile(t)
	data := "PORT=5678\nTARGET=all\nDATABASE_URL=postgres://localhost/starter\nJWT_PRIVATE_KEY_FILE=" + key + "\nADMIN_PASSWORD='  secret  '\n"
	if err := os.WriteFile(".env", []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PORT", "4321")
	t.Setenv("DATABASE_URL", "postgres://localhost/starter")
	t.Setenv("JWT_PRIVATE_KEY_FILE", key)
	t.Setenv("ADMIN_PASSWORD", "  secret  ")
	cfg, err := LoadConfig([]string{"-target=all"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != 4321 || cfg.AdminPassword != "  secret  " {
		t.Fatal("environment precedence or password preservation failed")
	}
	values, err := readDotEnv(".env")
	if err != nil || values["PORT"] != "5678" || values["ADMIN_PASSWORD"] != "  secret  " {
		t.Fatal("dotenv did not parse file")
	}
}

func TestPprofAndManagementBindDefaults(t *testing.T) {
	base := map[string]string{"DATABASE_URL": "postgres://localhost/starter", "JWT_PRIVATE_KEY_FILE": privateKeyFile(t)}
	dev, err := parseValues(base)
	if err != nil {
		t.Fatal(err)
	}
	if !dev.PprofEnabled || dev.ManagementBindAddress != "127.0.0.1" {
		t.Fatalf("dev: pprof=%v bind=%q", dev.PprofEnabled, dev.ManagementBindAddress)
	}
	prod := map[string]string{"APP_ENV": "prod", "DATABASE_URL": "postgres://localhost/starter",
		"JWT_PRIVATE_KEY_FILE": privateKeyFile(t)}
	cfg, err := parseValues(prod)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PprofEnabled || cfg.ManagementBindAddress != "" {
		t.Fatalf("prod must not expose pprof by default: pprof=%v bind=%q", cfg.PprofEnabled, cfg.ManagementBindAddress)
	}
	prod["PPROF_ENABLED"] = "true"
	if cfg, err = parseValues(prod); err != nil || !cfg.PprofEnabled {
		t.Fatalf("explicit opt-in: %v %v", cfg.PprofEnabled, err)
	}
}
