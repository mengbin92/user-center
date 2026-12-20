package server_test

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"testing"
	"time"

	usercv1 "github.com/mengbin92/user-center/api/usercenter/v1"
	"github.com/mengbin92/user-center/internal/biz"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func boundReviewClient(t *testing.T, h *harness) *biz.OIDCClient {
	t.Helper()
	c := oidcReviewClient(t, h, []string{"openid", "offline_access"})
	c.SessionBound = true
	c, err := h.svc.OIDCClients.UpdateOIDCClient(t.Context(), nil, c, c.Revision)
	require.NoError(t, err)
	require.Equal(t, 200, h.login("root", "ChangeMe-12345").Code)
	return c
}

func boundTokens(t *testing.T, h *harness) (map[string]any, map[string]any) {
	t.Helper()
	code, verifier := oidcReviewAuthorization(t, h, "openid offline_access")
	rec := oidcReviewExchange(h, code, verifier)
	require.Equal(t, 200, rec.Code)
	tokens := decode[map[string]any](t, rec)
	claims, err := h.svc.OIDCSigner.Verify(tokens["access_token"].(string))
	require.NoError(t, err)
	require.NotEmpty(t, claims["sid"])
	require.NotEmpty(t, claims["grant_ref"])
	id, err := h.svc.OIDCSigner.Verify(tokens["id_token"].(string))
	require.NoError(t, err)
	require.Equal(t, claims["sid"], id["sid"])
	require.NotContains(t, id, "grant_ref")
	return tokens, claims
}

func TestOIDCBindingMissingGrantDoesNotDowngrade(t *testing.T) {
	h := newHarness(t)
	c := boundReviewClient(t, h)
	tokens, claims := boundTokens(t, h)
	c.SessionBound = false
	_, err := h.svc.OIDCClients.UpdateOIDCClient(t.Context(), nil, c, c.Revision)
	require.NoError(t, err)
	require.NoError(t, h.d.DB().Exec("DELETE FROM oidc_grants WHERE grant_ref = ?", claims["grant_ref"]).Error)
	require.Equal(t, 401, oidcReviewUserInfo(h, tokens["access_token"].(string)).Code)
	rec := h.doForm("/oidc/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens["refresh_token"].(string)}}, "review_client", "review-secret")
	require.Equal(t, 400, rec.Code)
}

func TestOIDCBindingLogoutAuditRollback(t *testing.T) {
	h := newHarness(t)
	boundReviewClient(t, h)
	tokens, _ := boundTokens(t, h)
	h.svc.Audit = rejectedAudit{h.svc.Audit}
	require.Equal(t, 503, h.do(http.MethodPost, "/api/v1/auth/logout", nil, "", true).Code)
	require.Equal(t, 200, oidcReviewUserInfo(h, tokens["access_token"].(string)).Code)
	var count int64
	require.NoError(t, h.d.DB().Table("event_outbox").Where("schema_version = 2").Count(&count).Error)
	require.Zero(t, count)
}

func TestOIDCBindingExpiryCapsJWT(t *testing.T) {
	h := newHarness(t)
	boundReviewClient(t, h)
	expiry := time.Now().UTC().Add(time.Minute).Truncate(time.Second)
	require.NoError(t, h.d.DB().Exec("UPDATE iam_sessions SET expires_at = ?", expiry).Error)
	tokens, claims := boundTokens(t, h)
	require.LessOrEqual(t, int64(tokens["expires_in"].(float64)), int64(60))
	require.EqualValues(t, expiry.Unix(), claims["exp"])
}

func TestOIDCBindingAdminScopes(t *testing.T) {
	h := newHarness(t)
	boundReviewClient(t, h)
	fixtureStepUp(h)
	body := map[string]any{"code": "observer", "service_owner": "wrong", "allowed_methods": []string{"ValidateOIDCSession"}, "oidc_client_ids": []string{"review_client"}, "reason": "test"}
	path := "/api/v1/admin/integration-clients"
	require.Equal(t, 403, h.management(http.MethodPost, path, body, "", true).Code)
	body["service_owner"] = "review"
	rec := h.management(http.MethodPost, path, body, "", true)
	require.Equal(t, 200, rec.Code)
	client := decode[map[string]any](t, rec)["client"].(map[string]any)
	require.Equal(t, []any{"review_client"}, client["oidc_client_ids"])
}

func TestOIDCBindingRPCAndRevocationScope(t *testing.T) {
	h := newHarness(t)
	boundReviewClient(t, h)
	tokens, claims := boundTokens(t, h)
	other, otherClaims := boundTokens(t, h)
	require.Equal(t, claims["sid"], otherClaims["sid"])
	require.NotEqual(t, claims["grant_ref"], otherClaims["grant_ref"])
	rpc := integrationRPC(t, h)
	req := &usercv1.ValidateOIDCSessionRequest{ClientId: "review_client", Sub: claims["sub"].(string), IdentityVersion: claims["identity_version"].(string), Sid: claims["sid"].(string), GrantRef: claims["grant_ref"].(string)}
	call := func(owner string, ids []string, expiry *time.Time) context.Context {
		name := h.svc.IDs.NewID()
		_, err := h.svc.IntegrationClients.Create(t.Context(), nil, &biz.IntegrationClient{ClientID: name, Code: name, ServiceOwner: owner, CredentialHash: biz.HashToken("fixture"), Status: "active", AllowedMethods: []string{"ValidateOIDCSession"}, OIDCClientIDs: ids, ExpiresAt: expiry})
		require.NoError(t, err)
		return metadata.AppendToOutgoingContext(t.Context(), "authorization", "Bearer "+name+".fixture")
	}
	ids := []string{req.ClientId}
	expired := time.Now().Add(-time.Minute)
	for _, ctx := range []context.Context{call("other", ids, nil), call("review", nil, nil)} {
		_, err := rpc.ValidateOIDCSession(ctx, req)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
	}
	_, err := rpc.ValidateOIDCSession(call("review", ids, &expired), req)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	ctx := call("review", ids, nil)
	active := func(want bool) {
		t.Helper()
		reply, err := rpc.ValidateOIDCSession(ctx, req)
		require.NoError(t, err)
		require.Equal(t, want, reply.Active)
	}
	active(true)
	version := req.IdentityVersion
	req.IdentityVersion = "0"
	active(false)
	req.IdentityVersion = version
	req.Sid += " "
	active(false)
	req.Sid = claims["sid"].(string)
	refresh := func() int {
		return h.doForm("/oidc/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens["refresh_token"].(string)}}, "review_client", "review-secret").Code
	}
	require.Equal(t, 200, refresh())
	active(true)
	require.Equal(t, 400, refresh())
	active(false)
	require.Equal(t, 401, oidcReviewUserInfo(h, tokens["access_token"].(string)).Code)
	require.Equal(t, 200, oidcReviewUserInfo(h, other["access_token"].(string)).Code)
	require.Equal(t, 400, refresh())
	var events []string
	require.NoError(t, h.d.DB().Table("event_outbox").Where("event_type = ?", biz.EventOIDCGrantRevoked).Pluck("payload", &events).Error)
	require.Len(t, events, 1)
	require.Contains(t, events[0], req.GrantRef)
	require.NotContains(t, events[0], otherClaims["grant_ref"])
	req.GrantRef = otherClaims["grant_ref"].(string)
	active(true)
	require.Equal(t, 200, h.do(http.MethodDelete, "/api/v1/me/oidc-consents/review_client", nil, "", true).Code)
	active(false)
	_, newClaims := boundTokens(t, h)
	require.NotEqual(t, req.GrantRef, newClaims["grant_ref"])
	req.GrantRef = newClaims["grant_ref"].(string)
	active(true)
	require.NoError(t, h.d.DB().Exec("DROP TABLE oidc_grants").Error)
	_, err = rpc.ValidateOIDCSession(ctx, req)
	require.Equal(t, codes.Unavailable, status.Code(err))
}

func TestOIDCBindingTwoClientsAndTwoDevices(t *testing.T) {
	h := newHarness(t)
	boundReviewClient(t, h)
	consentClient(t, h, []string{"openid"})
	require.NoError(t, h.d.DB().Exec("UPDATE oidc_clients SET session_bound = 1, service_owner = 'review'").Error)
	first, c1 := boundTokens(t, h)
	code := h.authorize(t, consentQuery("openid", "")).Query().Get("code")
	rec := h.doForm("/oidc/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {"consent_client"}, "redirect_uri": {consentRedirect}, "code_verifier": {consentVerifier}}, "", "")
	require.Equal(t, 200, rec.Code)
	access := decode[map[string]any](t, rec)["access_token"].(string)
	claims, err := h.svc.OIDCSigner.Verify(access)
	require.NoError(t, err)
	require.Equal(t, c1["sid"], claims["sid"])
	firstSession, err := h.svc.Sessions.GetByTokenHash(t.Context(), nil, biz.HashToken(sessionCookie(t, h)))
	require.NoError(t, err)
	require.Equal(t, 200, h.login("root", "ChangeMe-12345").Code)
	second, c2 := boundTokens(t, h)
	require.NotEqual(t, c1["sid"], c2["sid"])
	require.Equal(t, 200, h.do(http.MethodPost, "/api/v1/me/sessions:revoke-others", nil, "", true).Code)
	require.Equal(t, 401, oidcReviewUserInfo(h, first["access_token"].(string)).Code)
	require.Equal(t, 401, oidcReviewUserInfo(h, access).Code)
	require.Equal(t, 200, oidcReviewUserInfo(h, second["access_token"].(string)).Code)
	require.Equal(t, 200, h.do(http.MethodPost, "/api/v1/me/sessions:revoke-others", nil, "", true).Code)
	var events []struct {
		TargetClientID string
		Payload        string
	}
	require.NoError(t, h.d.DB().Table("event_outbox").Where("event_type = ? AND schema_version = 2", biz.EventSessionRevoked).Order("target_client_id").Find(&events).Error)
	require.Len(t, events, 2)
	require.Equal(t, "consent_client", events[0].TargetClientID)
	require.Equal(t, "review_client", events[1].TargetClientID)
	for _, ev := range events {
		require.Contains(t, ev.Payload, c1["sid"])
		require.NotContains(t, ev.Payload, firstSession.ID)
		require.NotContains(t, ev.Payload, c2["sid"])
	}
}

func TestOIDCBindingConsentActorAndPendingInvalidation(t *testing.T) {
	h := newHarness(t)
	boundReviewClient(t, h)
	boundTokens(t, h)
	q := consentQuery("openid", "consent")
	q.Set("client_id", "review_client")
	rec := h.do(http.MethodGet, "/oidc/authorize?"+q.Encode(), nil, "", false)
	loc, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)
	handle := consentFromLocation(t, loc)
	path := "/api/v1/me/oidc-requests/" + handle
	cookies, csrf := h.jar, h.csrf
	h.jar, _ = cookiejar.New(nil)
	h.refreshCSRF()
	require.Equal(t, 200, h.login("root", "ChangeMe-12345").Code)
	require.Equal(t, 404, h.do(http.MethodGet, path, nil, "", false).Code)
	require.Equal(t, 404, h.do(http.MethodPost, path+":decide", map[string]any{"approve": true, "remember": true}, "", true).Code)
	h.jar, h.csrf = cookies, csrf
	require.Equal(t, 200, h.do(http.MethodGet, path, nil, "", false).Code)
	code, verifier := oidcReviewAuthorization(t, h, "openid")
	require.Equal(t, 200, h.do(http.MethodDelete, "/api/v1/me/oidc-consents/review_client", nil, "", true).Code)
	require.Equal(t, 404, h.do(http.MethodGet, path, nil, "", false).Code)
	require.Equal(t, 400, oidcReviewExchange(h, code, verifier).Code)
}

func TestMySQLOIDCBindingSerializesRevocation(t *testing.T) {
	h := newMySQLHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	uc := biz.NewOIDCUsecase(h.svc)
	clientID := "app_" + h.svc.IDs.NewID()
	_, err := h.svc.OIDCClients.CreateOIDCClient(ctx, nil, &biz.OIDCClient{ClientID: clientID, Name: "race", ServiceOwner: "app", SessionBound: true, SecretHash: biz.HashToken("fixture"), RedirectURIs: []string{consentRedirect}, Scopes: []string{"openid", "offline_access"}})
	require.NoError(t, err)
	for _, op := range []string{"exchange", "refresh", "withdraw", "batch"} {
		t.Run(op, func(t *testing.T) {
			u := iamFixtureUser(t, h, "race-"+h.svc.IDs.NewID()[:10])
			require.Equal(t, 200, h.login(u.Username, "FixturePass-123").Code)
			actor, err := biz.NewSessionUsecase(h.svc).ValidateSession(ctx, sessionCookie(t, h))
			require.NoError(t, err)
			q := consentQuery("openid offline_access", "")
			q.Set("client_id", clientID)
			code := h.authorize(t, q).Query().Get("code")
			exchange := biz.OIDCTokenRequest{GrantType: "authorization_code", ClientID: clientID, ClientSecret: "fixture", Code: code, CodeVerifier: consentVerifier, RedirectURI: consentRedirect}
			first, err := uc.Token(ctx, exchange)
			require.NoError(t, err)
			_, err = uc.UserInfo(ctx, first["access_token"].(string))
			require.NoError(t, err)
			refresh := biz.OIDCTokenRequest{GrantType: "refresh_token", ClientID: clientID, ClientSecret: "fixture", RefreshToken: first["refresh_token"].(string)}
			request := refresh
			if op == "exchange" {
				exchange.Code = h.authorize(t, q).Query().Get("code")
				request = exchange
			}
			held, release := make(chan struct{}, 1), make(chan struct{})
			users := h.svc.Users
			h.svc.Users = &lockGate{UserRepo: users, held: held, release: release}
			defer func() { h.svc.Users = users }()
			done := make(chan error, 1)
			go func() {
				_, err := uc.Token(ctx, request)
				done <- err
			}()
			select {
			case <-held:
			case err := <-done:
				close(release)
				t.Fatalf("token skipped user lock: %v", err)
			case <-ctx.Done():
				close(release)
				t.Fatal("token did not reach the user lock")
			}
			// Consent withdrawal needs the client lock. Let the refresh commit
			// first. Logout and bulk revocation only need the user lock.
			if op == "withdraw" {
				withdraw := make(chan error, 1)
				go func() { withdraw <- uc.RevokeConsent(ctx, actor, clientID) }()
				close(release)
				require.NoError(t, <-done)
				require.NoError(t, <-withdraw)
			} else {
				if op == "batch" {
					require.Equal(t, 200, h.login("root", "ChangeMe-12345").Code)
					fixtureStepUp(h)
					rec := h.management(http.MethodPost, "/api/v1/admin/users/"+strconv.FormatInt(u.ID, 10)+"/sessions:revoke", map[string]any{"revoke_all": true, "reason": "concurrent test"}, "", true)
					close(release)
					require.Equal(t, 200, rec.Code)
				} else {
					err := h.auth.Logout(ctx, actor)
					close(release)
					require.NoError(t, err)
				}
				var oe *biz.OIDCError
				require.ErrorAs(t, <-done, &oe)
				require.Equal(t, "invalid_grant", oe.Code)
			}
			_, err = uc.UserInfo(ctx, first["access_token"].(string))
			require.Error(t, err)
			for _, table := range []string{"oidc_grants", "oidc_refresh_tokens"} {
				var n int64
				require.NoError(t, h.d.DB().Table(table).Where("user_id = ? AND revoked_at IS NULL", u.ID).Count(&n).Error)
				require.Zero(t, n, table)
			}
		})
	}
}

type revocationSink struct{ urls []string }

func (s *revocationSink) Configured() bool { return true }
func (s *revocationSink) Send(_ context.Context, url, _ string, _ []byte) error {
	s.urls = append(s.urls, url)
	return biz.ErrDependency
}

func TestOIDCBindingScopedDeliveryAndRetry(t *testing.T) {
	h := newHarness(t)
	boundReviewClient(t, h)
	ctx := t.Context()
	const allowed = "https://example.com/allowed"
	for _, tc := range []struct{ name, owner, scope, sub string }{
		{"allowed", "review", "review_client", "session.revoked@2"},
		{"other", "other", "review_client", "session.revoked@2"},
		{"unrelated", "review", "unrelated", "session.revoked@2"},
		{"bare", "review", "review_client", "session.revoked"},
		{"wildcard", "review", "review_client", "*"},
	} {
		_, err := h.svc.IntegrationClients.Create(ctx, nil, &biz.IntegrationClient{Code: tc.name, ClientID: tc.name, ServiceOwner: tc.owner, Status: "active", OIDCClientIDs: []string{tc.scope}, EventSubscriptions: []string{tc.sub}, CallbackURL: "https://example.com/" + tc.name})
		require.NoError(t, err)
	}
	boundTokens(t, h)
	require.Equal(t, 200, h.do("POST", "/api/v1/auth/logout", nil, "", true).Code)
	sink := new(revocationSink)
	worker := biz.NewIntegrationAdminUsecase(h.svc, sink)
	require.NoError(t, worker.Dispatch(ctx))
	require.Equal(t, []string{allowed}, sink.urls)
	var id string
	require.NoError(t, h.d.DB().Table("event_outbox").Where("schema_version = 2").Pluck("event_id", &id).Error)
	require.NotEmpty(t, id)
	require.Equal(t, 200, h.login("root", "ChangeMe-12345").Code)
	fixtureStepUp(h)
	retry := func() int {
		return h.do("POST", "/api/v1/admin/event-deliveries/"+id+"/subscribers/allowed:retry", map[string]any{"reason": "test", "expected_revision": "1"}, "", true).Code
	}
	require.NoError(t, h.d.DB().Exec("UPDATE oidc_clients SET service_owner = 'other'").Error)
	require.Equal(t, 403, retry())
	require.NoError(t, h.d.DB().Exec("UPDATE oidc_clients SET service_owner = 'review'").Error)
	require.Equal(t, 200, retry())
	require.NoError(t, h.d.DB().Exec("UPDATE integration_clients SET oidc_client_ids = '[]'").Error)
	require.NoError(t, worker.Dispatch(ctx))
	require.Len(t, sink.urls, 1)
}

type rejectedRevocationEvents struct{ biz.OutboxRepo }

func (r rejectedRevocationEvents) Append(ctx context.Context, tx biz.Tx, event *biz.Event) error {
	if event.TargetClientID != "" {
		return biz.ErrDependency
	}
	return r.OutboxRepo.Append(ctx, tx, event)
}

func TestOIDCBindingOutboxRollbackAndStepUp(t *testing.T) {
	h := newHarness(t)
	boundReviewClient(t, h)
	tokens, _ := boundTokens(t, h)
	fixtureStepUp(h)
	actor, err := biz.NewSessionUsecase(h.svc).ValidateSession(t.Context(), sessionCookie(t, h))
	require.NoError(t, err)
	outbox := h.svc.Outbox
	h.svc.Outbox = rejectedRevocationEvents{outbox}
	require.Error(t, h.auth.Logout(t.Context(), actor))
	require.NoError(t, h.svc.RequireStepUp(t.Context(), actor))
	require.Equal(t, 200, oidcReviewUserInfo(h, tokens["access_token"].(string)).Code)
	h.svc.Outbox = outbox
	require.NoError(t, h.auth.Logout(t.Context(), actor))
	require.ErrorIs(t, h.svc.RequireStepUp(t.Context(), actor), biz.ErrStepUpRequired)
	require.Equal(t, 401, oidcReviewUserInfo(h, tokens["access_token"].(string)).Code)
}

func TestOIDCBindingRetention(t *testing.T) {
	h := newHarness(t)
	boundReviewClient(t, h)
	_, claims := boundTokens(t, h)
	userID, err := biz.ParseID(claims["sub"].(string), "sub")
	require.NoError(t, err)
	old := time.Now().UTC().Add(-400 * 24 * time.Hour)
	require.NoError(t, h.d.DB().Exec("UPDATE oidc_authorization_codes SET expires_at=?", old).Error)
	uc := retentionUsecase(h)
	opts := biz.RetentionOptions{DryRun: true, RetentionDays: 365, Limit: 100}
	r, err := uc.CleanOIDC(t.Context(), opts)
	require.NoError(t, err)
	require.EqualValues(t, 1, r.Records)
	opts.DryRun = false
	require.NoError(t, uc.Hold(t.Context(), userID, "test"))
	r, err = uc.CleanOIDC(t.Context(), opts)
	require.NoError(t, err)
	require.Zero(t, r.Records)
	require.NoError(t, uc.Release(t.Context(), userID, "test"))
	r, err = uc.CleanOIDC(t.Context(), opts)
	require.NoError(t, err)
	require.EqualValues(t, 1, r.Records)
	archiveAt(t, h, userID, old)
	report, err := uc.Run(t.Context(), opts)
	require.NoError(t, err)
	require.Equal(t, 1, report.Cleaned)
	for _, table := range []string{"oidc_consents", "oidc_consent_requests", "oidc_grants", "oidc_refresh_tokens", "oidc_authorization_codes", "iam_sessions"} {
		var n int64
		require.NoError(t, h.d.DB().Table(table).Where("user_id = ?", userID).Count(&n).Error)
		require.Zero(t, n, table)
	}
	var n int64
	require.NoError(t, h.d.DB().Table("event_outbox").Where("target_client_id = 'review_client'").Count(&n).Error)
	require.EqualValues(t, 1, n)
}

func TestOIDCBindingDoesNotSlideBrowserIdleTimeout(t *testing.T) {
	h := newHarness(t)
	boundReviewClient(t, h)
	until := time.Now().UTC().Add(time.Minute).Truncate(time.Second)
	require.NoError(t, h.d.DB().Exec("UPDATE iam_sessions SET idle_expires_at = ?", until).Error)
	tokens, _ := boundTokens(t, h)
	require.Equal(t, 200, oidcReviewUserInfo(h, tokens["access_token"].(string)).Code)
	sess, err := h.svc.Sessions.GetByTokenHash(t.Context(), nil, biz.HashToken(sessionCookie(t, h)))
	require.NoError(t, err)
	require.Equal(t, until, sess.IdleExpiresAt)
	require.NoError(t, h.d.DB().Exec("UPDATE iam_sessions SET idle_expires_at = ?", time.Now().UTC().Add(-time.Second)).Error)
	require.Equal(t, 401, oidcReviewUserInfo(h, tokens["access_token"].(string)).Code)
	require.Equal(t, 400, h.doForm("/oidc/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens["refresh_token"].(string)}}, "review_client", "review-secret").Code)
}

func TestOIDCBindingRevocationEntrypoints(t *testing.T) {
	for _, method := range []string{"oidc", "own", "admin", "grpc", "eviction", "password"} {
		t.Run(method, func(t *testing.T) {
			h := newHarness(t)
			boundReviewClient(t, h)
			tokens, claims := boundTokens(t, h)
			raw := sessionCookie(t, h)
			sess, err := h.svc.Sessions.GetByTokenHash(t.Context(), nil, biz.HashToken(raw))
			require.NoError(t, err)
			event := biz.EventSessionRevoked
			switch method {
			case "oidc":
				require.Equal(t, 200, h.do("GET", "/oidc/logout", nil, "", false).Code)
			case "own":
				require.Equal(t, 200, h.do("DELETE", "/api/v1/me/sessions/"+sess.ID, nil, "", true).Code)
			case "admin":
				fixtureStepUp(h)
				path := "/api/v1/admin/users/" + claims["sub"].(string) + "/sessions:revoke"
				require.Equal(t, 200, h.management("POST", path, map[string]any{"session_ids": []string{sess.ID, sess.ID}, "reason": "test"}, "", true).Code)
			case "grpc":
				token := machineCredential(t, h, "review", "RevokeSession")
				ctx := metadata.AppendToOutgoingContext(t.Context(), "authorization", "Bearer "+token)
				_, err := integrationRPC(t, h).RevokeSession(ctx, &usercv1.IntegrationRevokeSessionRequest{SessionToken: raw, SessionId: sess.ID, Reason: "test"})
				require.NoError(t, err)
			case "eviction":
				h.setAuthSettings(func(a *biz.AuthSettings) { a.MaxSessionsPerUser = 1 })
				require.Equal(t, 200, h.login("root", "ChangeMe-12345").Code)
			case "password":
				require.Equal(t, 200, h.changePassword("ChangeMe-12345", "Plausible-999").Code)
				event = biz.EventOIDCGrantRevoked
				require.Equal(t, 200, h.do("GET", "/api/v1/me", nil, "", false).Code)
			}
			require.Equal(t, 401, oidcReviewUserInfo(h, tokens["access_token"].(string)).Code)
			var n int64
			require.NoError(t, h.d.DB().Table("event_outbox").Where("event_type=? AND target_client_id = ?", event, "review_client").Count(&n).Error)
			require.EqualValues(t, 1, n)
			require.NoError(t, h.d.DB().Table("oidc_refresh_tokens").Where("family_id=? AND revoked_at IS NULL", claims["grant_ref"]).Count(&n).Error)
			require.Zero(t, n)
		})
	}
}

func TestOIDCBindingEnableRejectsLegacyCredentials(t *testing.T) {
	h := newHarness(t)
	c := oidcReviewClient(t, h, []string{"openid", "offline_access"})
	require.Equal(t, 200, h.login("root", "ChangeMe-12345").Code)
	code, v := oidcReviewAuthorization(t, h, "openid offline_access")
	tokens := decode[map[string]any](t, oidcReviewExchange(h, code, v))
	code, v = oidcReviewAuthorization(t, h, "openid")
	c.SessionBound = true
	_, err := h.svc.OIDCClients.UpdateOIDCClient(t.Context(), nil, c, c.Revision)
	require.NoError(t, err)
	require.Equal(t, 400, oidcReviewExchange(h, code, v).Code)
	require.Equal(t, 401, oidcReviewUserInfo(h, tokens["access_token"].(string)).Code)
	require.Equal(t, 400, h.doForm("/oidc/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens["refresh_token"].(string)}}, "review_client", "review-secret").Code)
	boundTokens(t, h)
}
