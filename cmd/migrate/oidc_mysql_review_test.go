package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mengbin92/user-center/internal/conf"
	"github.com/mengbin92/user-center/internal/data"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestOIDCMySQLMigrations(t *testing.T) {
	dsn := os.Getenv("USER_CENTER_MYSQL_TEST_DSN")
	if dsn == "" {
		t.Skip("set USER_CENTER_MYSQL_TEST_DSN to an isolated MySQL test database")
	}
	secret := "isolated-mysql-test-secret-at-least-32-bytes"
	d, cleanup, err := data.NewData(&conf.Data{Database: &conf.Database{Driver: "mysql", Source: dsn}}, &conf.Security{SessionSecret: secret, CsrfSecret: secret, MfaEncryptionKey: secret}, zap.NewNop())
	require.NoError(t, err)
	t.Cleanup(cleanup)
	// Upgrade a populated pre-binding database, then race two migrators.
	dir := t.TempDir()
	files, err := filepath.Glob("../../migrations/mysql/*.sql")
	require.NoError(t, err)
	for _, path := range files {
		name := filepath.Base(path)
		if name >= "021_" {
			continue
		}
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), raw, 0600))
	}
	require.NoError(t, runSQLMigrations(d.DB(), dir, zap.NewNop()))
	legacy := []string{data.IDs{}.NewID(), data.IDs{}.NewID()}
	for _, id := range legacy {
		require.NoError(t, d.DB().Exec("INSERT INTO iam_sessions (id,user_id,application_code,credential_hash,issued_at,last_seen_at,expires_at,idle_expires_at) VALUES (?,1,'fixture',?,NOW(),NOW(),NOW(),NOW())", id, id).Error)
	}
	t.Cleanup(func() { require.NoError(t, d.DB().Exec("DELETE FROM iam_sessions WHERE id IN ?", legacy).Error) })
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- runSQLMigrations(d.DB(), "../../migrations/mysql", zap.NewNop()) }()
	}
	require.NoError(t, <-results)
	require.NoError(t, <-results)
	require.NoError(t, runSQLMigrations(d.DB(), "../../migrations/mysql", zap.NewNop()))
	require.NoError(t, data.SeedCatalog(d.DB()))
	for _, table := range []string{"oidc_authorization_codes", "oidc_refresh_tokens"} {
		require.True(t, d.DB().Migrator().HasColumn(table, "identity_version"))
	}
	require.True(t, d.DB().Migrator().HasColumn("oidc_refresh_tokens", "family_id"))
	// V2.4: consent, logout whitelist, invitations and tenant exports.
	for _, table := range []string{"oidc_consents", "oidc_consent_requests", "organization_invitations", "webauthn_credentials", "user_legal_holds"} {
		require.True(t, d.DB().Migrator().HasTable(table), "%s", table)
	}
	for _, column := range []struct{ table, name string }{
		{"oidc_clients", "post_logout_redirect_uris"},
		{"oidc_clients", "session_bound"},
		{"oidc_grants", "grant_ref"},
		{"oidc_grants", "service_owner"},
		{"iam_sessions", "oidc_sid"},
		{"oidc_consent_requests", "session_id"},
		{"oidc_consent_requests", "session_bound"},
		{"oidc_authorization_codes", "session_id"},
		{"integration_clients", "oidc_client_ids"},
		{"event_outbox", "target_client_id"},
		{"event_outbox", "target_service_owner"},
		{"export_jobs", "organization_id"},
		{"users", "anonymized_at"},
	} {
		require.True(t, d.DB().Migrator().HasColumn(column.table, column.name), "%s.%s", column.table, column.name)
	}
	for _, column := range []struct{ table, name string }{
		{"iam_roles", "context_type"},
		{"iam_roles", "context_id"},
		{"iam_user_roles", "context_type"},
		{"iam_user_roles", "context_id"},
		{"iam_audit_events", "organization_id"},
	} {
		require.True(t, d.DB().Migrator().HasColumn(column.table, column.name), "%s.%s", column.table, column.name)
	}
	var unbound int64
	require.NoError(t, d.DB().Table("iam_sessions").Where("id IN ? AND oidc_sid IS NULL", legacy).Count(&unbound).Error)
	require.EqualValues(t, 2, unbound)
	var nullable string
	require.NoError(t, d.DB().Raw("SELECT IS_NULLABLE FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'iam_sessions' AND column_name = 'oidc_sid'").Scan(&nullable).Error)
	require.Equal(t, "YES", nullable)
	require.True(t, d.DB().Migrator().HasIndex("iam_sessions", "uk_iam_sessions_oidc_sid"))
	var versions int64
	require.NoError(t, d.DB().Table("schema_migrations").Count(&versions).Error)
	require.GreaterOrEqual(t, versions, int64(6))
}
