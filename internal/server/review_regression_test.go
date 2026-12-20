package server_test

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/mengbin92/user-center/domain/authorization"
	"github.com/mengbin92/user-center/internal/biz"
	"github.com/mengbin92/user-center/internal/conf"
)

func regressionHarness(t *testing.T) *harness {
	h := newHarness(t)
	require.Equal(t, http.StatusOK, h.login("root", "ChangeMe-12345").Code)
	fixtureStepUp(h)
	return h
}

func TestRegressionCursor(t *testing.T) {
	h := regressionHarness(t)
	feed, state := newDirectoryFeed(t)
	src := createDirectorySource(t, h, orgByCode(t, h, "review-feed"), directoryConfigJSON(t, feed.URL, nil))
	id := src["id"].(string)
	trigger := func(mode string) map[string]any {
		r := h.do("POST", "/api/v1/admin/directory-sources/"+id+":sync", map[string]any{"mode": mode, "reason": "review"}, "", true)
		require.Equal(t, 200, r.Code)
		run := decode[map[string]any](t, r)
		require.Equal(t, "succeeded", run["status"])
		return run
	}
	require.Equal(t, "c0", trigger("full")["cursor_after"])
	state.set(map[string]any{"users": []any{}, "full": true})
	require.Equal(t, "c0", trigger("delta")["cursor_after"])
	got := trigger("full")
	require.Equal(t, "c0", got["cursor_before"])
	next := trigger("delta")
	t.Logf("full after=%q, next delta before=%q", got["cursor_after"], next["cursor_before"])
	require.Equal(t, "c0", next["cursor_before"])
}

func TestRegressionFinishRun(t *testing.T) {
	h := regressionHarness(t)
	feed, _ := newDirectoryFeed(t)
	src := createDirectorySource(t, h, orgByCode(t, h, "review-end"), directoryConfigJSON(t, feed.URL, nil))
	id := src["id"].(string)
	db := h.d.DB()
	require.NoError(t, db.Exec("CREATE TRIGGER fail_report BEFORE UPDATE ON directory_sync_runs BEGIN SELECT RAISE(ABORT, 'review failure'); END").Error)
	r := h.do("POST", "/api/v1/admin/directory-sources/"+id+":sync", map[string]any{"mode": "delta", "reason": "review"}, "", true)
	require.GreaterOrEqual(t, r.Code, 500)
	var cursor, status string
	require.NoError(t, db.Table("directory_sources").Select("cursor_value").Where("id = ?", id).Row().Scan(&cursor))
	require.NoError(t, db.Table("directory_sync_runs").Select("status").Where("source_id = ?", id).Row().Scan(&status))
	t.Logf("HTTP %d, run=%s, cursor=%q", r.Code, status, cursor)
	require.Empty(t, cursor, "must not advance if completion did not commit")
}

type reviewMail struct{ calls int }

func (m *reviewMail) Send(ctx context.Context, to, subject, body string) error {
	m.calls++
	return failingMail{}.Send(ctx, to, subject, body)
}

func TestRegressionActivation(t *testing.T) {
	h := regressionHarness(t)
	m := &reviewMail{}
	h.svc.Mail = m
	r := h.management("POST", "/api/v1/admin/users", map[string]any{"username": "review_activation", "email": "review@example.invalid", "send_activation": true, "reason": "review"}, "", true)
	require.Equal(t, 1, m.calls)
	_, err := h.svc.Users.GetByUsername(t.Context(), nil, "review_activation")
	require.NoError(t, err)
	t.Logf("send failed, user persisted, HTTP %d", r.Code)
	require.Equal(t, http.StatusOK, r.Code)
	require.Equal(t, "failed", decode[map[string]any](t, r)["activation_status"])
}

type reviewUserRepo struct {
	biz.UserRepo
	actorID    int64
	one, batch int
	fail       bool
}

func (u *reviewUserRepo) RolesForUser(ctx context.Context, tx biz.Tx, id int64) ([]biz.RoleRef, error) {
	if id == u.actorID {
		return u.UserRepo.RolesForUser(ctx, tx, id)
	}
	u.one++
	if u.fail {
		return nil, biz.ErrDependency
	}
	return u.UserRepo.RolesForUser(ctx, tx, id)
}

func (u *reviewUserRepo) RolesForUsers(ctx context.Context, tx biz.Tx, ids []int64) (map[int64][]biz.RoleRef, error) {
	u.batch++
	if u.fail {
		return nil, biz.ErrDependency
	}
	return u.UserRepo.RolesForUsers(ctx, tx, ids)
}

func TestRegressionExport(t *testing.T) {
	h := regressionHarness(t)
	for i := range 9 {
		name := fmt.Sprintf("review_user_%d", i)
		_, err := h.svc.Users.Create(t.Context(), nil, &biz.User{Username: name, UsernameNormalized: name, Status: biz.UserStatusEnabled})
		require.NoError(t, err)
	}
	actor, err := h.svc.Users.GetByUsername(t.Context(), nil, "root")
	require.NoError(t, err)
	repo := &reviewUserRepo{UserRepo: h.svc.Users, actorID: actor.ID}
	h.svc.Users = repo
	for _, field := range []string{"id", "roles"} {
		t.Run(field, func(t *testing.T) {
			repo.fail = field == "roles"
			repo.one, repo.batch = 0, 0
			r := h.management("POST", "/api/v1/admin/users:export", map[string]any{"fields": []string{field}, "reason": "review"}, "", true)
			require.True(t, r.Code == 200 || r.Code >= 500)
			status := ""
			if r.Code == 200 {
				status, _ = decode[map[string]any](t, r)["status"].(string)
			}
			t.Logf("%s HTTP %d, status=%s, single=%d batch=%d", field, r.Code, status, repo.one, repo.batch)
			if repo.fail {
				require.Equal(t, 503, r.Code)
				require.Zero(t, repo.one)
				require.Equal(t, 1, repo.batch)
				files, err := filepath.Glob(filepath.Join(h.artDir, "*.csv"))
				require.NoError(t, err)
				require.Len(t, files, 1, "only the earlier successful export should remain")
				require.NotEqual(t, "ready", status)
			} else {
				require.Equal(t, 200, r.Code)
				require.Zero(t, repo.one+repo.batch)
			}
		})
	}
}

func TestRegressionDeliveryLease(t *testing.T) {
	h := regressionHarness(t)
	ctx := t.Context()
	repo := h.svc.Outbox
	client, err := h.svc.IntegrationClients.Create(ctx, nil, &biz.IntegrationClient{ClientID: "test-client", Code: "test-client", ServiceOwner: "test", Status: "active", AllowedMethods: []string{"GetUser"}, EventSubscriptions: []string{"test.event"}})
	require.NoError(t, err)
	now := time.Now().UTC()
	require.NoError(t, repo.Append(ctx, nil, &biz.Event{EventID: "review-event", EventType: "test.event", AggregateType: "user", AggregateID: 1, Payload: "{}", OccurredAt: now}))
	require.NoError(t, repo.EnsureDelivery(ctx, nil, "review-event", client.ClientID, now))
	first, err := repo.DueDeliveries(ctx, nil, now, 1)
	require.NoError(t, err)
	require.Len(t, first, 1)
	before, err := repo.DueDeliveries(ctx, nil, now.Add(time.Second), 1)
	require.NoError(t, err)
	require.Empty(t, before)
	retry := func(version string) int {
		return h.do("POST", "/api/v1/admin/event-deliveries/review-event/subscribers/"+client.ClientID+":retry", map[string]any{"reason": "retry", "expected_revision": version}, "", true).Code
	}
	require.Equal(t, 409, retry("1"))
	after, err := repo.DueDeliveries(ctx, nil, now.Add(2*time.Second), 1)
	require.NoError(t, err)
	require.NoError(t, repo.MarkRetry(ctx, first[0], now.Add(time.Hour), "fixture failure"))
	require.Equal(t, 409, retry("2"))
	require.Equal(t, 200, retry("1"))
	require.Equal(t, 409, retry("1"))
	require.Empty(t, after)
}

func TestIntegrationBatchRetainsOrderAndDuplicates(t *testing.T) {
	h := newHarness(t)
	a := fixtureUserWithEmail(t, h, "lookup_a", "lookup-a@example.invalid")
	b := fixtureUserWithEmail(t, h, "lookup_b", "lookup-b@example.invalid")
	uc := biz.NewIntegrationUsecase(h.svc)
	users, err := uc.BatchGetUsers(t.Context(), []int64{b.ID, 99999999, a.ID, b.ID})
	require.NoError(t, err)
	require.Len(t, users, 3)
	require.Equal(t, []int64{b.ID, a.ID, b.ID}, []int64{users[0].ID, users[1].ID, users[2].ID})
	require.Empty(t, users[0].Email)
	_, err = uc.BatchGetUsers(t.Context(), make([]int64, 101))
	require.Error(t, err)
}

func TestRegressionScopeSummary(t *testing.T) {
	h := newHarness(t)
	actor := iamFixtureUser(t, h, "review_reader")
	scopes := []authorization.Scope{{UserIDs: []int64{21}}, {UserIDs: []int64{31}}}
	ids := []int64{}
	for i, scope := range scopes {
		role := iamFixtureRole(t, h, fmt.Sprintf("review_scope%d", i), biz.Grant{Operation: "identity.user.read", Effect: authorization.Allow, Scope: scope})
		iamFixtureAssign(t, h, actor.ID, role.ID, authorization.Scope{All: true})
		ids = append(ids, role.ID)
	}
	require.Equal(t, http.StatusOK, h.login(actor.Username, "FixturePass-123").Code)
	sessions, err := h.svc.Sessions.ListByUser(t.Context(), nil, actor.ID)
	require.NoError(t, err)
	require.Len(t, sessions, 1)
	active, err := h.svc.Sessions.ListActiveRoleIDs(t.Context(), nil, sessions[0].ID)
	require.NoError(t, err)
	require.ElementsMatch(t, ids, active)
	grants, _, err := h.svc.EffectivePermissions(t.Context(), actor.ID, active)
	require.NoError(t, err)
	var want, got []string
	for _, g := range grants {
		if g.Operation == "identity.user.read" {
			want = append(want, g.Scope)
		}
	}
	require.Len(t, want, 2)
	r := h.do("GET", "/api/v1/me/authorization", nil, "", false)
	require.Equal(t, 200, r.Code)
	body := decode[struct {
		Permissions []struct{ Operation, Scope string }
	}](t, r)
	for _, p := range body.Permissions {
		if p.Operation == "identity.user.read" {
			got = append(got, p.Scope)
		}
	}
	t.Logf("scopes in biz=%d HTTP=%d", len(want), len(got))
	require.ElementsMatch(t, want, got)
}

func TestRegressionScheduledAssignmentPreview(t *testing.T) {
	h := regressionHarness(t)
	user := iamFixtureUser(t, h, "review_schedule")
	role := iamFixtureRole(t, h, "review_schedule_role")
	end := time.Now().UTC().Add(time.Hour)
	_, err := h.svc.IAM.CreateAssignment(t.Context(), nil, &biz.Assignment{UserID: user.ID, RoleID: role.ID, StartsAt: end.Add(-2 * time.Hour), ExpiresAt: &end, Boundary: authorization.Scope{All: true}, Origin: biz.OriginExplicit})
	require.NoError(t, err)
	body := map[string]any{"role_id": fmt.Sprint(role.ID), "user_ids": []string{fmt.Sprint(user.ID)}, "starts_at": end.Add(time.Minute).Format(time.RFC3339)}
	r := h.do("POST", "/api/v1/admin/iam/assignments:batch-preview", body, "", true)
	require.Equal(t, 200, r.Code)
	require.Len(t, decode[map[string]any](t, r)["eligible_user_ids"], 1)
}

func TestRegressionMemberEventVersions(t *testing.T) {
	h := regressionHarness(t)
	id := orgByCode(t, h, "review-rev")
	joinOrg(t, h, id, "review_first", "member")
	joinOrg(t, h, id, "review_second", "member")
	var versions []uint64
	require.NoError(t, h.d.DB().Table("event_outbox").Where("aggregate_type=? AND aggregate_id=? AND event_type=?", "organization", id, "organization.member.added").Order("created_at ASC").Pluck("aggregate_revision", &versions).Error)
	require.Len(t, versions, 2)
	t.Logf("member events on one organization, revisions=%v", versions)
	require.Greater(t, versions[1], versions[0], "if the organization is the version key")
}

func TestRegressionSCIMEvents(t *testing.T) {
	h := regressionHarness(t)
	id := orgByCode(t, h, "review-scim")
	token, _ := scimToken(t, h, id, "review-source")
	u := scimCreateUser(t, h, token, "review_scim", "review_scim@example.invalid", "review-object")
	r := h.do("DELETE", "/scim/v2/Users/"+u["id"].(string), nil, token, false)
	require.Equal(t, 204, r.Code)
	var status string
	require.NoError(t, h.d.DB().Table("organization_members").Select("status").Where("organization_id=? AND user_id=?", id, u["id"]).Row().Scan(&status))
	require.Equal(t, biz.OrgMemberRemoved, status)
	var kinds []string
	require.NoError(t, h.d.DB().Table("event_outbox").Where("aggregate_type=? AND aggregate_id=? AND event_type LIKE ?", "organization", id, "organization.member.%").Pluck("event_type", &kinds).Error)
	t.Logf("membership status=%s, member events=%d", status, len(kinds))
	require.ElementsMatch(t, []string{"organization.member.added", "organization.member.removed"}, kinds)
}

func TestRegressionRolePreview(t *testing.T) {
	h := regressionHarness(t)
	user := iamFixtureUser(t, h, "review_child_user")
	parent := iamFixtureRole(t, h, "review_parent", biz.Grant{Operation: "identity.user.read", Effect: authorization.Allow, Scope: authorization.Scope{All: true}})
	child := iamFixtureRole(t, h, "review_child")
	_, err := h.svc.IAM.PutRoleInheritance(t.Context(), nil, child.ID, []int64{parent.ID}, child.Revision)
	require.NoError(t, err)
	iamFixtureAssign(t, h, user.ID, child.ID, authorization.Scope{All: true})
	grants, _, err := h.svc.EffectivePermissions(t.Context(), user.ID, []int64{child.ID})
	require.NoError(t, err)
	require.Len(t, grants, 1)
	r := h.do("POST", fmt.Sprintf("/api/v1/admin/iam/roles/%d:preview", parent.ID), map[string]any{"grants": []any{}, "inherits": []any{}}, "", true)
	require.Equal(t, 200, r.Code)
	body := decode[map[string]any](t, r)
	require.Contains(t, body["permission_diff_removed"], "identity.user.read")
	t.Logf("inherited users=1 reported=%v", body["affected_user_count"])
	require.Equal(t, "1", fmt.Sprint(body["affected_user_count"]))
}

func TestRegressionLastPage(t *testing.T) {
	h := regressionHarness(t)
	r := h.management("POST", "/api/v1/admin/users:export", map[string]any{"fields": []string{"id"}, "reason": "review"}, "", true)
	require.Equal(t, 200, r.Code)
	r = h.do("GET", "/api/v1/admin/exports?page_size=1", nil, "", false)
	require.Equal(t, 200, r.Code)
	result := decode[map[string]any](t, r)
	require.Len(t, result["items"], 1)
	next := result["meta"].(map[string]any)["next_page_token"]
	t.Logf("one export, page size 1, has next=%v", next != nil && next != "")
	require.True(t, next == nil || next == "")
}

func TestRegressionBatchCapacity(t *testing.T) {
	h := regressionHarness(t)
	first := iamFixtureUser(t, h, "review_cap_a")
	second := iamFixtureUser(t, h, "review_cap_b")
	role := iamFixtureRole(t, h, "review_one_seat")
	capacity := int64(1)
	role.MaxMembers = &capacity
	role, err := h.svc.IAM.UpdateRole(t.Context(), nil, role, role.Revision)
	require.NoError(t, err)
	path := "/api/v1/admin/iam/assignments:"
	params := map[string]any{"user_ids": []string{fmt.Sprint(first.ID), fmt.Sprint(second.ID)}, "role_id": fmt.Sprint(role.ID)}
	r := h.do("POST", path+"batch-preview", params, "", true)
	require.Equal(t, 200, r.Code)
	preview := decode[struct {
		Eligible []string `json:"eligible_user_ids"`
	}](t, r)
	params["reason"] = "review"
	r = h.do("POST", path+"batch-assign", iamBody(h, params), "", true)
	count, err := h.svc.IAM.CountActiveAssignmentsForRole(t.Context(), nil, role.ID)
	require.NoError(t, err)
	t.Logf("eligible=%d capacity=1 submit=%d persisted=%d", len(preview.Eligible), r.Code, count)
	require.Zero(t, count)
	require.Equal(t, http.StatusConflict, r.Code)
	require.Empty(t, preview.Eligible)
}

func TestRegressionFactorRead(t *testing.T) {
	h := regressionHarness(t)
	h.svc.MFA = failingMFA{MFARepo: h.svc.MFA}
	me := h.do("GET", "/api/v1/me", nil, "", false)
	security := h.do("GET", "/api/v1/me/security", nil, "", false)
	t.Logf("MFA repo down: profile HTTP %d, security HTTP %d", me.Code, security.Code)
	require.Equal(t, 503, security.Code)
	require.Equal(t, 503, me.Code)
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
