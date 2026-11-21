package server_test

import (
	"context"
	"net/http"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/mengbin92/user-center/internal/biz"
	"github.com/mengbin92/user-center/internal/conf"
	"github.com/mengbin92/user-center/internal/data"
	"github.com/mengbin92/user-center/platform/tenant"
)

// Schema isolation at the HTTP boundary. The bearer token decides which
// physical schema a SCIM request may touch; even a known id from another
// tenant must resolve to 404 because the mapping lives in the other schema.

func TestTenantSchemaIsolationAtHTTPBoundary(t *testing.T) {
	dir := t.TempDir()
	h := newHarnessFor(t, &conf.Data{
		Database: &conf.Database{
			Driver: "sqlite", Source: "file:" + filepath.Join(dir, "platform.db") + "?_fk=1",
		},
		Tenancy: &conf.Tenancy{SchemaIsolation: true},
	})
	require.True(t, h.d.IsolationEnabled())

	require.Equal(t, http.StatusOK, h.login("root", "ChangeMe-12345").Code)
	orgA := orgByCode(t, h, "iso-a")
	orgB := orgByCode(t, h, "iso-b")
	tokenA, _ := scimToken(t, h, orgA, "idp-a")
	tokenB, _ := scimToken(t, h, orgB, "idp-b")

	userA := scimCreateUser(t, h, tokenA, "iso-alice", "iso-alice@example.com", "a-1")
	userB := scimCreateUser(t, h, tokenB, "iso-bob", "iso-bob@example.com", "b-1")

	// Each tenant has its own schema and the platform schema holds no tenant
	// identity rows at all.
	require.Len(t, h.d.TenantSchemas(), 2)
	var platformCount int64
	require.NoError(t, h.d.DB().Table("scim_identities").Count(&platformCount).Error)
	require.Zero(t, platformCount)

	// A's token sees its own object but not B's, and B's token sees its own.
	rec := h.do(http.MethodGet, "/scim/v2/Users/"+userA["id"].(string), nil, tokenA, false)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = h.do(http.MethodGet, "/scim/v2/Users/"+userB["id"].(string), nil, tokenA, false)
	require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	rec = h.do(http.MethodGet, "/scim/v2/Users/"+userB["id"].(string), nil, tokenB, false)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// A tenant's list only contains its own provisioned objects.
	listA := h.do(http.MethodGet, "/scim/v2/Users", nil, tokenA, false)
	require.Equal(t, http.StatusOK, listA.Code, listA.Body.String())
	require.Equal(t, float64(1), decode[map[string]any](t, listA)["totalResults"])

	// Governance credentials stay on the platform schema: they are bound to an
	// organization but are not tenant data themselves.
	var tokenCount int64
	require.NoError(t, h.d.DB().Table("scim_tokens").Count(&tokenCount).Error)
	require.Equal(t, int64(2), tokenCount)
}

// The cutover claim is that tenant rows no longer live on the platform
// schema. These assertions check the tables that used to be shared.
func TestTenantRowsLeaveThePlatformSchema(t *testing.T) {
	dir := t.TempDir()
	h := newHarnessFor(t, &conf.Data{
		Database: &conf.Database{
			Driver: "sqlite", Source: "file:" + filepath.Join(dir, "platform.db") + "?_fk=1",
		},
		Tenancy: &conf.Tenancy{SchemaIsolation: true},
	})
	require.Equal(t, http.StatusOK, h.login("root", "ChangeMe-12345").Code)
	orgID := orgByCode(t, h, "iso-cutover")

	var platformMembers, platformOrgRoles, platformOrgAudits int64
	require.NoError(t, h.d.DB().Table("organization_members").Count(&platformMembers).Error)
	require.Zero(t, platformMembers, "memberships must not stay on the platform schema")
	require.NoError(t, h.d.DB().Table("iam_roles").Where("context_type = ?", "organization").Count(&platformOrgRoles).Error)
	require.Zero(t, platformOrgRoles, "organization roles must not stay on the platform schema")
	require.NoError(t, h.d.DB().Table("iam_audit_events").Where("organization_id > 0").Count(&platformOrgAudits).Error)
	require.Zero(t, platformOrgAudits, "organization audit rows must not stay on the platform schema")

	tenantCtx := tenant.With(context.Background(), mustParseInt(t, orgID))
	tenantDB := h.d.TenantDB(tenantCtx)
	require.NotEqual(t, h.d.DB(), tenantDB)

	var members, roles, audits int64
	require.NoError(t, tenantDB.Table("organization_members").Count(&members).Error)
	require.Equal(t, int64(1), members, "the owner membership belongs to the tenant schema")
	require.NoError(t, tenantDB.Table("iam_roles").Where("context_type = ?", "organization").Count(&roles).Error)
	require.GreaterOrEqual(t, roles, int64(3), "built-in organization roles live in the tenant schema")
	require.NoError(t, tenantDB.Table("iam_audit_events").Count(&audits).Error)
	require.GreaterOrEqual(t, audits, int64(1), "the creation event belongs to the tenant schema")

	// A platform-scoped audit query merges the tenant schemas, so the platform
	// administrator still sees organization activity.
	events, total, err := data.NewAuditRepo(h.d).List(t.Context(), nil, biz.AuditFilter{Action: "organization.create", Limit: 50})
	require.NoError(t, err)
	require.EqualValues(t, 1, total)
	require.Len(t, events, 1)
	detail := "/api/v1/admin/audits/" + events[0].EventID
	res := h.do(http.MethodGet, detail, nil, "", false)
	require.Equal(t, http.StatusOK, res.Code, res.Body.String())
	require.Equal(t, events[0].EventID, decode[map[string]any](t, res)["id"])
	orgPath := "/api/v1/orgs/" + orgID
	res = h.do(http.MethodGet, orgPath, nil, "", false)
	require.Equal(t, http.StatusOK, res.Code, res.Body.String())
	res = h.do(http.MethodPatch, orgPath, map[string]any{
		"name": "Renamed", "expected_revision": decode[map[string]any](t, res)["revision"], "reason": "rename",
	}, "", true)
	require.Equal(t, http.StatusOK, res.Code, res.Body.String())
	res = h.do(http.MethodGet, orgPath+"/audits?action=organization.update", nil, "", false)
	require.Equal(t, http.StatusOK, res.Code, res.Body.String())
	require.Contains(t, res.Body.String(), "organization.update")

	h.svc.Organizations = failingMemberCount{h.svc.Organizations}
	require.Equal(t, http.StatusServiceUnavailable, h.do(http.MethodGet, orgPath, nil, "", false).Code)
	user := iamFixtureUser(t, h, "audit_member")
	require.Equal(t, http.StatusOK, h.login(user.Username, "FixturePass-123").Code)
	require.Equal(t, http.StatusForbidden, h.do(http.MethodGet, detail, nil, "", false).Code)
}

type failingMemberCount struct{ biz.OrganizationRepo }

func (failingMemberCount) CountActiveMembers(context.Context, biz.Tx, int64) (int64, error) {
	return 0, biz.ErrDependency
}

func mustParseInt(t *testing.T, raw string) int64 {
	t.Helper()
	v, err := strconv.ParseInt(raw, 10, 64)
	require.NoError(t, err)
	return v
}

func TestIsolatedOrganizationResumesCreatorReservation(t *testing.T) {
	h := newHarnessFor(t, &conf.Data{
		Database: &conf.Database{Driver: "sqlite", Source: filepath.Join(t.TempDir(), "platform.db")},
		Tenancy:  &conf.Tenancy{SchemaIsolation: true},
	})
	owner := fixtureUserWithEmail(t, h, "provision_owner", "owner@example.com")
	ctx := t.Context()
	reserved, err := h.svc.Organizations.CreateOrganization(ctx, nil, &biz.Organization{
		Code: "reserved-org", Name: "Reserved", Status: biz.OrgStatusProvisioning, CreatedBy: owner.ID,
	})
	require.NoError(t, err)
	settings, err := h.svc.Settings.GetOrganization(ctx, nil)
	require.NoError(t, err)
	settings.QuotaEnabled, settings.CountArchived, settings.MaxOwnedPerUser = true, false, 1
	_, err = h.svc.Settings.SaveOrganization(ctx, nil, settings, settings.Revision)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, h.login("root", "ChangeMe-12345").Code)
	body := map[string]any{"code": reserved.Code, "name": reserved.Name}
	res := h.do(http.MethodPost, "/api/v1/orgs", body, "", true)
	require.Equal(t, http.StatusConflict, res.Code)
	require.Empty(t, h.d.TenantSchemas())
	// A prior attempt can have finished the DDL before failing to activate the organization.
	_, err = h.d.EnsureTenantSchema(ctx, reserved.ID)
	require.NoError(t, err)

	require.Equal(t, http.StatusOK, h.do(http.MethodPost, "/api/v1/auth/logout", nil, "", true).Code)
	require.Equal(t, http.StatusOK, h.login(owner.Username, "InvitePass-123").Code)
	next := h.do(http.MethodPost, "/api/v1/orgs", map[string]any{"code": "another-org", "name": "Another"}, "", true)
	require.Equal(t, http.StatusConflict, next.Code, next.Body.String())
	res = h.do(http.MethodPost, "/api/v1/orgs", body, "", true)
	require.Equal(t, http.StatusOK, res.Code, res.Body.String())
	org := decode[map[string]any](t, res)
	require.Equal(t, strconv.FormatInt(reserved.ID, 10), org["id"])
	require.Equal(t, biz.OrgStatusActive, org["status"])
	fixtureStepUp(h)
	res = h.do(http.MethodPost, "/api/v1/orgs/"+org["id"].(string)+":archive", map[string]any{
		"expected_revision": org["revision"], "reason": "retire recovered organization",
	}, "", true)
	require.Equal(t, http.StatusOK, res.Code, res.Body.String())

	// Archiving releases one slot. Two independent reservations must share that slot.
	statuses := make(chan int, 2)
	for _, code := range []string{"next-org-a", "next-org-b"} {
		go func() {
			statuses <- h.do(http.MethodPost, "/api/v1/orgs", map[string]any{"code": code, "name": code}, "", true).Code
		}()
	}
	require.ElementsMatch(t, []int{http.StatusOK, http.StatusConflict}, []int{<-statuses, <-statuses})
}

func TestIsolatedIAMBackfillUpdatesReadyTenant(t *testing.T) {
	h := newHarnessFor(t, &conf.Data{
		Database: &conf.Database{Driver: "sqlite", Source: filepath.Join(t.TempDir(), "platform.db")},
		Tenancy:  &conf.Tenancy{SchemaIsolation: true},
	})
	require.Equal(t, http.StatusOK, h.login("root", "ChangeMe-12345").Code)
	orgID := mustParseInt(t, createTestOrg(t, h, "backfill-tenant"))
	db := h.d.TenantDB(tenant.With(t.Context(), orgID))
	require.NoError(t, db.Exec("DELETE FROM iam_role_permissions WHERE operation = ?", biz.PermOrgConstraintManage).Error)
	pending, err := h.svc.Organizations.CreateOrganization(t.Context(), nil, &biz.Organization{
		Code: "pending-tenant", Name: "Pending", Status: biz.OrgStatusProvisioning,
	})
	require.NoError(t, err)
	_, err = h.d.EnsureTenantSchema(t.Context(), pending.ID)
	require.NoError(t, err)
	require.NoError(t, h.svc.BackfillOrganizationIAM(t.Context()))
	var grants, copies int64
	require.NoError(t, db.Table("iam_role_permissions").Where("operation = ?", biz.PermOrgConstraintManage).Count(&grants).Error)
	require.Positive(t, grants)
	require.NoError(t, h.d.DB().Table("iam_roles").Where("context_type = ? AND context_id = ?", "organization", orgID).Count(&copies).Error)
	require.Zero(t, copies)
	require.NoError(t, h.d.TenantDB(tenant.With(t.Context(), pending.ID)).Table("iam_roles").Count(&copies).Error)
	require.Zero(t, copies)
}
