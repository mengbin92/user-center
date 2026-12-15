package data

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/mengbin92/user-center/internal/biz"
	"github.com/mengbin92/user-center/platform/tenant"
)

func TestIsolatedAuditListAndDetailUseCurrentCopies(t *testing.T) {
	d := newTenantTestData(t, true)
	ctx := t.Context()
	_, err := d.EnsureTenantSchema(ctx, 7)
	require.NoError(t, err)
	require.NoError(t, d.InTx(ctx, func(ctx context.Context, tx biz.Tx) error { return d.ActivateTenant(ctx, tx, 7, false) }))
	_, err = d.EnsureTenantSchema(ctx, 9)
	require.NoError(t, err)
	require.NoError(t, d.InTx(ctx, func(ctx context.Context, tx biz.Tx) error { return d.ActivateTenant(ctx, tx, 9, false) }))
	repo := NewAuditRepo(d)
	now := time.Now().UTC()
	for _, e := range []biz.AuditEvent{
		{EventID: "platform", Action: "platform", OccurredAt: now},
		{EventID: "migrated", Action: "org", OrganizationID: 7, OccurredAt: now.Add(time.Second)},
		{EventID: "new", Action: "org", OrganizationID: 7, OccurredAt: now.Add(2 * time.Second)},
		{EventID: "peer", Action: "org", OrganizationID: 9, OccurredAt: now.Add(time.Second)},
	} {
		require.NoError(t, repo.Append(ctx, nil, &e))
	}
	// Cutover can retain a platform copy. Archived organizations can also
	// remain on the platform until an operator explicitly migrates them.
	require.NoError(t, d.DB().Create(&auditEventPO{EventID: "migrated", OrganizationID: 7, OccurredAt: now.Add(time.Second)}).Error)
	require.NoError(t, d.DB().Create(&auditEventPO{EventID: "archived", OrganizationID: 8, OccurredAt: now.Add(-time.Second)}).Error)
	t.Run("detail", func(t *testing.T) {
		for _, id := range []string{"new", "migrated", "archived", "platform"} {
			event, err := repo.Get(ctx, nil, id)
			require.NoError(t, err)
			require.Equal(t, id, event.EventID)
			if id == "migrated" {
				require.Equal(t, "org", event.Action)
			}
		}
		_, err := repo.Get(ctx, nil, "absent")
		require.ErrorIs(t, err, biz.ErrResourceNotFound)
	})
	t.Run("pagination", func(t *testing.T) {
		for offset, id := range []string{"new", "peer", "migrated", "platform", "archived"} {
			events, total, err := repo.List(ctx, nil, biz.AuditFilter{Offset: offset, Limit: 1})
			require.NoError(t, err)
			require.EqualValues(t, 5, total)
			require.Len(t, events, 1)
			require.Equal(t, id, events[0].EventID)
		}
	})
}

func TestAdminOrganizationListCountsTenantMemberships(t *testing.T) {
	d := newTenantTestData(t, true)
	ctx := t.Context()
	repo := NewOrganizationRepo(d)
	org, err := repo.CreateOrganization(ctx, nil, &biz.Organization{Code: "ready", Name: "Ready", CreatedBy: 1})
	require.NoError(t, err)
	_, err = d.EnsureTenantSchema(ctx, org.ID)
	require.NoError(t, err)
	require.NoError(t, d.InTx(ctx, func(ctx context.Context, tx biz.Tx) error { return d.ActivateTenant(ctx, tx, org.ID, false) }))
	_, err = repo.AddMember(tenant.With(ctx, org.ID), nil, &biz.OrganizationMember{OrganizationID: org.ID, UserID: 1, Role: biz.OrgRoleOwner})
	require.NoError(t, err)
	_, err = repo.CreateOrganization(ctx, nil, &biz.Organization{Code: "reserved", Name: "Reserved", Status: biz.OrgStatusProvisioning})
	require.NoError(t, err)
	orgs, err := repo.ListAllOrganizations(ctx, nil, "")
	require.NoError(t, err)
	require.Len(t, orgs, 2)
	require.EqualValues(t, 1, orgs[0].MemberCount)
	require.Zero(t, orgs[1].MemberCount)
}

func TestPreparedIsNotReady(t *testing.T) {
	d := newTenantTestData(t, true)
	ctx := t.Context()
	org, err := NewOrganizationRepo(d).CreateOrganization(ctx, nil, &biz.Organization{Code: "switch", Name: "Switch"})
	require.NoError(t, err)
	_, err = d.EnsureTenantSchema(ctx, org.ID)
	require.NoError(t, err)
	require.Error(t, d.CheckTenantCutover(ctx))
	require.NoError(t, d.InTx(ctx, func(ctx context.Context, tx biz.Tx) error { return d.ActivateTenant(ctx, tx, org.ID, false) }))
	_, err = d.EnsureTenantSchema(ctx, org.ID)
	require.NoError(t, err)
	require.NoError(t, d.CheckTenantCutover(ctx))
	d.tenancy.SchemaIsolation = false
	require.Error(t, d.CheckTenantCutover(ctx))
}
