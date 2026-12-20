package data

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/mattn/go-sqlite3"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
	"gorm.io/driver/mysql"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/mengbin92/user-center/internal/biz"
	"github.com/mengbin92/user-center/internal/conf"
)

// Data owns the long-lived MySQL and Redis clients shared by every repository.
// Repositories never open a second pool.
type Data struct {
	db     *gorm.DB
	redis  *redis.Client
	log    *zap.Logger
	conf   *conf.Data
	secure *conf.Security

	// Per-organization schema routing. Tenant pools are opened lazily and
	// cached; the platform pool above stays the default for every request that
	// is not bound to a tenant. See tenancy.go.
	tenancy    *conf.Tenancy
	driver     string
	baseSource string
	tenantDir  string
	tenantTemp bool
	attached   map[string]bool
	tenants    map[int64]*gorm.DB
	tenantsMu  sync.Mutex
}

func init() {
	// SQLite LOWER() is ASCII-only. Mirror the SCIM protocol's Unicode equality.
	sql.Register("uc_sqlite", &sqlite3.SQLiteDriver{ConnectHook: func(c *sqlite3.SQLiteConn) error {
		return c.RegisterFunc("uc_equal_fold", strings.EqualFold, true)
	}})
}

func NewData(dataConf *conf.Data, sec *conf.Security, log *zap.Logger) (*Data, func(), error) {
	driver := "mysql"
	if dataConf != nil && dataConf.Database != nil {
		driver = dataConf.Database.Driver
	}
	if driver == "" {
		driver = "mysql"
	}
	if driver != "mysql" && driver != "sqlite" && driver != "sqlite3" {
		return nil, nil, fmt.Errorf("unsupported database driver %q", driver)
	}
	if driver == "mysql" || sec != nil && sec.CookieSecure {
		if err := validateProductionSecrets(sec); err != nil {
			return nil, nil, err
		}
	}
	if dataConf != nil && dataConf.GetTenancy().GetSchemaIsolation() {
		if err := validateTenantPrefix(dataConf.GetTenancy().GetSchemaPrefix()); err != nil {
			return nil, nil, err
		}
	}
	var dial gorm.Dialector
	baseSource := ""
	switch driver {
	case "sqlite", "sqlite3":
		source := "file::memory:?cache=shared"
		if dataConf != nil && dataConf.Database != nil && dataConf.Database.Source != "" {
			source = dataConf.Database.Source
		}
		// SQLite serialises writers. Without a busy timeout a second writer
		// fails immediately with "database is locked", which surfaces as a 503
		// (dependency unavailable) instead of the expected conflict. CI is
		// slower than a laptop, so the window is wide enough to hit it.
		source = withSQLiteBusyTimeout(source)
		baseSource = source
		if path := strings.TrimPrefix(source, "file:"); path != source {
			if i := strings.IndexByte(path, '?'); i >= 0 {
				path = path[:i]
			}
			if dir := filepath.Dir(path); dir != "." && dir != "" {
				if err := os.MkdirAll(dir, 0o750); err != nil {
					return nil, nil, fmt.Errorf("create sqlite dir: %w", err)
				}
			}
		}
		dial = sqlite.Dialector{DriverName: "uc_sqlite", DSN: source}
	default:
		source := "usercenter:usercenter@tcp(127.0.0.1:3306)/usercenter?parseTime=true&loc=UTC&charset=utf8mb4"
		if dataConf != nil && dataConf.Database != nil && dataConf.Database.Source != "" {
			source = dataConf.Database.Source
		}
		if dataConf != nil && dataConf.GetTenancy().GetSchemaIsolation() {
			if err := validateTenantMySQLSource(source, dataConf.GetTenancy().GetSchemaPrefix()); err != nil {
				return nil, nil, err
			}
		}
		baseSource = source
		dial = mysql.Open(source)
	}
	db, err := gorm.Open(tenantDialector{Dialector: dial}, &gorm.Config{
		Logger:  logger.Default.LogMode(logger.Silent),
		NowFunc: func() time.Time { return time.Now().UTC() },
	})
	if err != nil {
		return nil, nil, fmt.Errorf("open database: %w", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		return nil, nil, fmt.Errorf("database handle: %w", err)
	}
	maxOpen := 20
	maxIdle := 10
	if dataConf != nil && dataConf.Database != nil {
		if dataConf.Database.MaxOpenConns > 0 {
			maxOpen = int(dataConf.Database.MaxOpenConns)
		}
		if dataConf.Database.MaxIdleConns > 0 {
			maxIdle = int(dataConf.Database.MaxIdleConns)
		}
	}
	sqlDB.SetMaxOpenConns(maxOpen)
	sqlDB.SetMaxIdleConns(maxIdle)
	sqlDB.SetConnMaxLifetime(time.Hour)

	var tenancy *conf.Tenancy
	if dataConf != nil {
		tenancy = dataConf.Tenancy
	}
	d := &Data{
		db: db, log: log, conf: dataConf, secure: sec,
		tenancy: tenancy, driver: driver, baseSource: baseSource,
		attached: make(map[string]bool),
		tenants:  make(map[int64]*gorm.DB),
	}
	if d.IsolationEnabled() {
		if err := d.validateRegisteredSchemas(); err != nil {
			_ = sqlDB.Close()
			return nil, nil, fmt.Errorf("validate tenant schema registry: %w", err)
		}
	}
	d.registerTenantRouting()
	if d.IsolationEnabled() && (driver == "sqlite" || driver == "sqlite3") {
		if err := d.setSQLiteTenantDir(); err != nil {
			_ = sqlDB.Close()
			return nil, nil, err
		}
		// SQLite has no schemas. Each tenant gets its own database file and its
		// own pool instead of an ATTACH, because an ATTACH is connection-local
		// and forcing a single connection deadlocks nested transactions.
		sqlDB.SetMaxOpenConns(4)
	}
	cleanupRedis := func() {}
	if dataConf != nil && dataConf.Redis != nil && dataConf.Redis.Addr != "" {
		rc := redis.NewClient(&redis.Options{
			Addr:     dataConf.Redis.Addr,
			Password: dataConf.Redis.Password,
			DB:       int(dataConf.Redis.Db),
		})
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := rc.Ping(ctx).Err(); err != nil {
			_ = rc.Close()
			_ = sqlDB.Close()
			d.closeTenantPools()
			return nil, nil, fmt.Errorf("configured redis is unavailable: %w", err)
		} else {
			d.redis = rc
			cleanupRedis = func() { _ = rc.Close() }
		}
	}
	cleanup := func() {
		cleanupRedis()
		d.closeTenantPools()
		_ = sqlDB.Close()
	}
	return d, cleanup, nil
}

func validateProductionSecrets(sec *conf.Security) error {
	if sec == nil {
		return fmt.Errorf("production security configuration is required")
	}
	for _, field := range []struct{ name, value string }{
		{"SESSION_SECRET", sec.SessionSecret},
		{"CSRF_SECRET", sec.CsrfSecret},
		{"MFA_ENCRYPTION_KEY", sec.MfaEncryptionKey},
	} {
		value := strings.TrimSpace(field.value)
		if len(value) < 32 || strings.HasPrefix(value, "sample-") || strings.HasPrefix(value, "dev-") || strings.HasPrefix(value, "development-") {
			return fmt.Errorf("%s must be a non-sample secret of at least 32 bytes in production", field.name)
		}
	}
	return nil
}

func (d *Data) DB() *gorm.DB { return d.db }

func (d *Data) challengeSecret() string {
	if d.secure != nil && d.secure.SessionSecret != "" {
		return d.secure.SessionSecret
	}
	return "development-only-challenge-secret"
}

func (d *Data) SessionSecret() string {
	if d.secure != nil {
		return d.secure.SessionSecret
	}
	return ""
}

func (d *Data) CSRFSecret() string {
	if d.secure != nil {
		return d.secure.CsrfSecret
	}
	return ""
}

func (d *Data) Redis() *redis.Client { return d.redis }

// AutoMigrate is used by tests and development SQLite only. Production schema
// changes go through versioned SQL migrations.
func (d *Data) AutoMigrate() error {
	if err := d.db.AutoMigrate(models()...); err != nil {
		return err
	}
	return d.db.Exec("UPDATE organizations SET event_revision = COALESCE((SELECT MAX(aggregate_revision) FROM event_outbox WHERE aggregate_type = 'organization' AND aggregate_id = organizations.id),0) WHERE event_revision = 0").Error
}

func (d *Data) InTx(ctx context.Context, fn func(context.Context, biz.Tx) error) error {
	return d.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return fn(ctx, tx)
	})
}

func (d *Data) dbOr(tx biz.Tx) *gorm.DB {
	if g, ok := tx.(*gorm.DB); ok && g != nil {
		return g
	}
	return d.db
}

type Clock struct{}

func (Clock) Now() time.Time { return time.Now().UTC() }

type IDs struct{}

func (IDs) NewID() string { return uuid.NewString() }

type SecretBox struct {
	key []byte
}

func NewSecretBox(sec *conf.Security) *SecretBox {
	raw := ""
	if sec != nil {
		raw = sec.MfaEncryptionKey
	}
	sum := sha256.Sum256([]byte(raw))
	return &SecretBox{key: sum[:]}
}

func (s *SecretBox) Encrypt(v string) (string, error) {
	return encryptString(v, s.key)
}

func (s *SecretBox) Decrypt(v string) (string, error) {
	return decryptString(v, s.key)
}

func models() []any {
	return []any{
		&userPO{}, &credentialPO{}, &passwordHistoryPO{}, &mfaPO{}, &externalIdentityPO{},
		&sessionPO{}, &sessionRolePO{}, &securityEventPO{}, &flowCompletionPO{},
		&policyStatePO{}, &resourcePO{}, &permissionPO{}, &rolePO{},
		&roleGrantPO{}, &roleInheritancePO{}, &assignmentPO{}, &delegationPO{}, &constraintPO{},
		&menuPO{}, &auditEventPO{}, &authSettingsPO{}, &emailSettingsPO{},
		&exportJobPO{}, &outboxEventPO{}, &deliveryPO{}, &integrationClientPO{}, &legacyImportBatchPO{}, &organizationPO{}, &organizationMemberPO{}, &organizationDepartmentPO{}, &organizationInvitationPO{}, &oidcClientPO{}, &oidcCodePO{}, &oidcRefreshPO{}, &oidcGrantPO{}, &oidcConsentPO{}, &oidcConsentRequestPO{}, &webauthnCredentialPO{}, &legalHoldPO{},
		&scimTokenPO{}, &scimIdentityPO{}, &scimGroupPO{}, &scimGroupMemberPO{},
		&directorySourcePO{}, &directoryRunPO{}, &directoryObjectPO{}, &tenantSchemaPO{},
	}
}

// withSQLiteBusyTimeout appends mattn/go-sqlite3's busy timeout so concurrent
// writers wait instead of failing. It is idempotent and only affects SQLite.
func withSQLiteBusyTimeout(source string) string {
	sep := "?"
	if _, raw, ok := strings.Cut(source, "?"); ok {
		opts, _ := url.ParseQuery(raw)
		if opts.Has("_busy_timeout") || opts.Has("_timeout") {
			return source
		}
		sep = "&"
	}
	return source + sep + "_busy_timeout=10000"
}
