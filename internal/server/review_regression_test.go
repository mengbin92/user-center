package server_test

import (
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/mengbin92/user-center/internal/biz"
	"github.com/mengbin92/user-center/internal/conf"
)

func regressionHarness(t *testing.T) *harness {
	h := newHarness(t)
	require.Equal(t, http.StatusOK, h.login("root", "ChangeMe-12345").Code)
	fixtureStepUp(h)
	return h
}

func TestRegressionPreparedSchemaVisibility(t *testing.T) {
	h := newHarnessFor(t, &conf.Data{
		Database: &conf.Database{Driver: "sqlite", Source: "file:" + filepath.Join(t.TempDir(), "platform.db")},
		Tenancy:  &conf.Tenancy{SchemaIsolation: true},
	})
	ctx := t.Context()
	org, err := h.svc.Organizations.CreateOrganization(ctx, nil, &biz.Organization{Code: "review-cut", Name: "Review"})
	require.NoError(t, err)
	db := h.d.DB()
	require.NoError(t, db.Exec("INSERT INTO iam_audit_events (event_id, organization_id, action, result, occurred_at) VALUES (?, ?, ?, ?, ?)", "old-event", org.ID, "review.cut", "success", time.Now()).Error)
	filter := biz.AuditFilter{Action: "review.cut", Limit: 10}
	_, before, err := h.svc.Audit.List(ctx, nil, filter)
	require.NoError(t, err)
	require.EqualValues(t, 1, before)
	_, err = h.d.EnsureTenantSchema(ctx, org.ID)
	require.NoError(t, err)
	_, after, err := h.svc.Audit.List(ctx, nil, filter)
	require.NoError(t, err)
	var retained int64
	require.NoError(t, db.Table("iam_audit_events").Where("event_id = ?", "old-event").Count(&retained).Error)
	t.Logf("platform rows=%d, visible before=%d after DDL=%d", retained, before, after)
	require.EqualValues(t, 1, retained)
	require.Equal(t, before, after, "DDL alone must not switch the authoritative copy")
	require.Error(t, h.d.CheckTenantCutover(ctx))
}
