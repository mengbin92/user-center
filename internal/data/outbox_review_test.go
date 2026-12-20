package data

import (
	"context"
	"testing"
	"time"

	"github.com/mengbin92/user-center/internal/biz"
	"github.com/stretchr/testify/require"
)

func TestOutboxLeaseRecoveryAndSubscriptionRemoval(t *testing.T) {
	d := testData(t)
	ctx := context.Background()
	repo, clients := NewOutboxRepo(d), NewIntegrationClientRepo(d)
	client, err := clients.Create(ctx, nil, &biz.IntegrationClient{ClientID: "lease-client", Code: "lease-client", ServiceOwner: "billing", Status: "active", AllowedMethods: []string{"GetUser"}, EventSubscriptions: []string{"review.event"}, CallbackURL: "https://example.com/events"})
	require.NoError(t, err)
	now := time.Now().UTC()
	for _, id := range []string{"lease-event", "removed-subscription"} {
		require.NoError(t, repo.Append(ctx, nil, &biz.Event{EventID: id, EventType: "review.event", AggregateType: "user", AggregateID: 1, Payload: "{}", OccurredAt: now}))
	}
	require.NoError(t, repo.EnsureDelivery(ctx, nil, "lease-event", client.ClientID, now))
	claimed, err := repo.DueDeliveries(ctx, nil, now, 10)
	require.NoError(t, err)
	require.Len(t, claimed, 1)
	busy, err := repo.DueDeliveries(ctx, nil, now, 10)
	require.NoError(t, err)
	require.Empty(t, busy, "a live lease must not be claimed by another worker")
	recovered, err := repo.DueDeliveries(ctx, nil, now.Add(2*time.Minute), 10)
	require.NoError(t, err)
	require.Len(t, recovered, 1)
	require.Equal(t, 2, recovered[0].Attempts)
	require.NoError(t, repo.MarkDelivered(ctx, claimed[0], now))
	require.NoError(t, repo.MarkRetry(ctx, claimed[0], now, "stale worker"))
	active, _, err := repo.ListDeliveries(ctx, nil, "delivering", 0, 5)
	require.NoError(t, err)
	require.Len(t, active, 1)
	require.Equal(t, recovered[0].Attempts, active[0].Attempts)
	require.NoError(t, repo.MarkDelivered(ctx, recovered[0], now))
	_, delivered, err := repo.ListDeliveries(ctx, nil, "delivered", 0, 10)
	require.NoError(t, err)
	require.EqualValues(t, 1, delivered, "late failure must not overwrite successful delivery")
	require.NoError(t, repo.EnsureDelivery(ctx, nil, "removed-subscription", client.ClientID, now))
	client.EventSubscriptions = []string{}
	_, err = clients.Update(ctx, nil, client, client.Revision)
	require.NoError(t, err)
	removed, err := repo.DueDeliveries(ctx, nil, now, 10)
	require.NoError(t, err)
	require.Empty(t, removed, "queued events must respect current subscriptions")
	_, cancelled, err := repo.ListDeliveries(ctx, nil, "cancelled", 0, 10)
	require.NoError(t, err)
	require.EqualValues(t, 1, cancelled)
}

func TestOIDCBindingOutboxSkipsUnrelatedBacklog(t *testing.T) {
	d := testData(t)
	ctx := t.Context()
	repo := NewOutboxRepo(d)
	client, err := NewIntegrationClientRepo(d).Create(ctx, nil, &biz.IntegrationClient{
		ClientID: "observer", Code: "observer", ServiceOwner: "app", Status: "active",
		EventSubscriptions: []string{"session.revoked@2"}, OIDCClientIDs: []string{"target"}, CallbackURL: "https://example.com/callback",
	})
	require.NoError(t, err)
	_, err = NewOIDCClientRepo(d).CreateOIDCClient(ctx, nil, &biz.OIDCClient{ClientID: "target", ServiceOwner: "app"})
	require.NoError(t, err)
	now := time.Now().UTC()
	for _, id := range []string{"a", "b", "c"} {
		ev := &biz.Event{EventID: id, EventType: "session.revoked", SchemaVersion: 2, TargetClientID: "other", TargetServiceOwner: "app", Payload: "{}", OccurredAt: now}
		if id == "c" {
			ev.TargetClientID = "target"
		}
		require.NoError(t, repo.Append(ctx, nil, ev))
	}
	rows, err := repo.PendingEventsForClient(ctx, nil, client, 1)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, "c", rows[0].EventID)
	require.NoError(t, repo.EnsureDelivery(ctx, nil, "c", client.ClientID, now))
	// A cancelled claim at the head of the queue must not stop the worker.
	require.NoError(t, repo.EnsureDelivery(ctx, nil, "a", client.ClientID, now.Add(-time.Second)))
	valid, err := repo.DueDeliveries(ctx, nil, now, 1)
	require.NoError(t, err)
	require.Len(t, valid, 1)
	require.Equal(t, "c", valid[0].EventID)
	require.NoError(t, repo.MarkRetry(ctx, valid[0], now, "test"))
	require.NoError(t, d.DB().Exec("UPDATE oidc_clients SET service_owner='new' WHERE client_id='target'").Error)
	due, err := repo.DueDeliveries(ctx, nil, now, 1)
	require.NoError(t, err)
	require.Empty(t, due)
}
