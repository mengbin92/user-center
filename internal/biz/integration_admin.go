package biz

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mengbin92/user-center/pkg/jsonx"
)

type ClientCredential struct {
	Client     *IntegrationClient
	Credential string
}

func (uc *IntegrationAdminUsecase) Clients(ctx context.Context, actor ActorContext) ([]*IntegrationClient, error) {
	if _, err := uc.Authorize(ctx, actor, "integration.client.read", 0, true); err != nil {
		return nil, err
	}
	return uc.IntegrationClients.List(ctx, nil)
}

func validateClient(c *IntegrationClient) error {
	c.Code = strings.TrimSpace(c.Code)
	c.ServiceOwner = strings.TrimSpace(c.ServiceOwner)
	if c.Code == "" || c.ServiceOwner == "" {
		return Validation("code 和 service_owner 不能为空")
	}
	if len(c.AllowedMethods) == 0 {
		return Validation("至少需要允许一个 gRPC 方法")
	}
	for _, m := range c.AllowedMethods {
		short := strings.TrimPrefix(m, "/api.usercenter.v1.IntegrationService/")
		if !isIntegrationMethod(short) {
			return Validation("不允许的方法: " + m)
		}
		if c.Code == ApplicationCode && (short == "Authenticate" || short == "CompleteMFA") {
			return Validation("gRPC 登录必须使用独立的应用代码")
		}
	}
	if c.CallbackURL != "" {
		u, err := url.Parse(c.CallbackURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.Fragment != "" {
			return Validation("callback_url 不合法")
		}
		host := u.Hostname()
		ip := net.ParseIP(host)
		loopback := host == "localhost" || ip != nil && ip.IsLoopback()
		// Plaintext callbacks are only acceptable for local development; real
		// receivers must use TLS.
		if u.Scheme == "http" && !loopback {
			return Validation("callback_url 必须使用 https")
		}
		if ip != nil && (ip.IsLinkLocalUnicast() || ip.IsUnspecified()) {
			return Validation("callback_url 不允许指向链路本地或未指定地址")
		}
	}
	return nil
}

func isIntegrationMethod(m string) bool {
	switch m {
	case "ValidateSession", "ValidateOIDCSession", "ValidateSubject", "GetUser", "BatchGetUsers", "GetSessionAuthorization", "GetResourceAuthorization", "RevokeSession", "Authenticate", "CompleteMFA":
		return true
	default:
		return false
	}
}

func normalizeMethods(methods []string) []string {
	out := make([]string, 0, len(methods))
	for _, m := range methods {
		if strings.HasPrefix(m, "/") {
			out = append(out, m)
		} else {
			out = append(out, "/api.usercenter.v1.IntegrationService/"+m)
		}
	}
	return out
}

func (uc *IntegrationAdminUsecase) validateOIDCScope(ctx context.Context, tx Tx, c *IntegrationClient) error {
	c.OIDCClientIDs = dedupeStrings(c.OIDCClientIDs)
	slices.Sort(c.OIDCClientIDs)
	for _, id := range c.OIDCClientIDs {
		client, err := uc.OIDCClients.LockOIDCClient(ctx, tx, id)
		if err != nil && !errors.Is(err, ErrOIDCClientNotFound) {
			return ErrDependency
		}
		if err != nil || client.ServiceOwner != c.ServiceOwner {
			return ErrPermissionDenied
		}
	}
	return nil
}

func (uc *IntegrationAdminUsecase) CreateClient(ctx context.Context, actor ActorContext, c *IntegrationClient, reason string) (*ClientCredential, error) {
	if _, err := uc.Authorize(ctx, actor, "integration.client.update", 0, true); err != nil {
		return nil, err
	}
	if err := uc.RequireStepUp(ctx, actor); err != nil {
		return nil, err
	}
	c.AllowedMethods = normalizeMethods(c.AllowedMethods)
	if err := validateClient(c); err != nil {
		return nil, err
	}
	public, err := newToken(12)
	if err != nil {
		return nil, ErrDependency
	}
	secret, err := newToken(32)
	if err != nil {
		return nil, ErrDependency
	}
	c.ClientID = "uc_" + public
	c.CredentialHash = HashToken(secret)
	c.Status = "active"
	var created *IntegrationClient
	err = uc.Tx.InTx(ctx, func(ctx context.Context, tx Tx) error {
		if err := uc.validateOIDCScope(ctx, tx, c); err != nil {
			return err
		}
		row, err := uc.IntegrationClients.Create(ctx, tx, c)
		if err != nil {
			return err
		}
		created = row
		return uc.audit(ctx, tx, actor, "integration.client.create", row.Code, "{}", string(mustJSON(map[string][]string{"oidc_client_ids": row.OIDCClientIDs})), "{}", reason, "success")
	})
	if err != nil {
		return nil, err
	}
	return &ClientCredential{Client: created, Credential: created.ClientID + "." + secret}, nil
}

func (uc *IntegrationAdminUsecase) UpdateClient(ctx context.Context, actor ActorContext, c *IntegrationClient, expected uint64, reason string) (*IntegrationClient, error) {
	if _, err := uc.Authorize(ctx, actor, "integration.client.update", 0, true); err != nil {
		return nil, err
	}
	if err := uc.RequireStepUp(ctx, actor); err != nil {
		return nil, err
	}
	existing, err := uc.IntegrationClients.Get(ctx, nil, c.ID)
	if err != nil {
		return nil, ErrResourceNotFound
	}
	existing.AllowedMethods = c.AllowedMethods
	existing.EventSubscriptions = c.EventSubscriptions
	existing.OIDCClientIDs = c.OIDCClientIDs
	existing.CallbackURL = c.CallbackURL
	existing.AllowedMethods = normalizeMethods(existing.AllowedMethods)
	if err := validateClient(existing); err != nil {
		return nil, err
	}
	var updated *IntegrationClient
	err = uc.Tx.InTx(ctx, func(ctx context.Context, tx Tx) error {
		if err := uc.validateOIDCScope(ctx, tx, existing); err != nil {
			return err
		}
		row, err := uc.IntegrationClients.Update(ctx, tx, existing, expected)
		if err != nil {
			return err
		}
		updated = row
		return uc.audit(ctx, tx, actor, "integration.client.update", row.Code, "{}", string(mustJSON(map[string][]string{"oidc_client_ids": row.OIDCClientIDs})), "{}", reason, "success")
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

func (uc *IntegrationAdminUsecase) Rotate(ctx context.Context, actor ActorContext, id int64, reason string) (*ClientCredential, error) {
	if _, err := uc.Authorize(ctx, actor, "integration.client.update", 0, true); err != nil {
		return nil, err
	}
	if err := uc.RequireStepUp(ctx, actor); err != nil {
		return nil, err
	}
	if actor.ExpectedTargetRevision == 0 {
		return nil, Validation("expected_revision 不能为空")
	}
	secret, err := newToken(32)
	if err != nil {
		return nil, ErrDependency
	}
	var updated *IntegrationClient
	err = uc.Tx.InTx(ctx, func(ctx context.Context, tx Tx) error {
		row, err := uc.IntegrationClients.RotateCredential(ctx, tx, id, HashToken(secret), actor.ExpectedTargetRevision)
		if err != nil {
			return err
		}
		updated = row
		return uc.audit(ctx, tx, actor, "integration.client.rotate", row.Code, "{}", "{}", "{}", reason, "success")
	})
	if err != nil {
		return nil, err
	}
	return &ClientCredential{Client: updated, Credential: updated.ClientID + "." + secret}, nil
}

func (uc *IntegrationAdminUsecase) Disable(ctx context.Context, actor ActorContext, id int64, reason string) (*IntegrationClient, error) {
	if _, err := uc.Authorize(ctx, actor, "integration.client.update", 0, true); err != nil {
		return nil, err
	}
	if err := uc.RequireStepUp(ctx, actor); err != nil {
		return nil, err
	}
	if actor.ExpectedTargetRevision == 0 {
		return nil, Validation("expected_revision 不能为空")
	}
	var out *IntegrationClient
	err := uc.Tx.InTx(ctx, func(ctx context.Context, tx Tx) error {
		row, err := uc.IntegrationClients.Disable(ctx, tx, id, actor.ExpectedTargetRevision)
		if err != nil {
			return err
		}
		out = row
		return uc.audit(ctx, tx, actor, "integration.client.disable", row.Code, "{}", "{}", "{}", reason, "success")
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (c *IntegrationClient) ActiveAt(now time.Time) bool {
	return c != nil && c.Status == "active" && (c.ExpiresAt == nil || now.Before(*c.ExpiresAt))
}

// AuthenticateClient resolves a machine credential presented to the internal
// gRPC server. The plaintext secret is never stored or logged.
func (uc *IntegrationUsecase) AuthenticateClient(ctx context.Context, token string) (*IntegrationClient, error) {
	parts := strings.SplitN(token, ".", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, ErrUnauthenticated
	}
	client, err := uc.IntegrationClients.GetByClientID(ctx, nil, parts[0])
	if err != nil && !errors.Is(err, ErrResourceNotFound) {
		return nil, ErrDependency
	}
	if err != nil || client.ClientID != parts[0] || !client.ActiveAt(uc.Clock.Now()) {
		return nil, ErrUnauthenticated
	}
	if subtle.ConstantTimeCompare([]byte(client.CredentialHash), []byte(HashToken(parts[1]))) != 1 {
		return nil, ErrUnauthenticated
	}
	return client, nil
}

func (uc *IntegrationUsecase) AllowedMethod(client *IntegrationClient, fullMethod string) bool {
	for _, m := range client.AllowedMethods {
		if m == fullMethod || (!strings.HasPrefix(m, "/") && strings.HasSuffix(fullMethod, "/"+m)) {
			return true
		}
	}
	return false
}

func (uc *IntegrationAdminUsecase) Deliveries(ctx context.Context, actor ActorContext, status string, offset, limit int) ([]*Delivery, int64, error) {
	if _, err := uc.Authorize(ctx, actor, "integration.delivery.read", 0, true); err != nil {
		return nil, 0, err
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	return uc.Outbox.ListDeliveries(ctx, nil, status, offset, limit)
}

func (uc *IntegrationAdminUsecase) RetryDelivery(ctx context.Context, actor ActorContext, eventID, subscriberID, reason string) error {
	if _, err := uc.Authorize(ctx, actor, "integration.delivery.update", 0, true); err != nil {
		return err
	}
	if err := uc.RequireStepUp(ctx, actor); err != nil {
		return err
	}
	if eventID == "" || subscriberID == "" {
		return Validation("event_id 和 subscriber_id 不能为空")
	}
	return uc.Tx.InTx(ctx, func(ctx context.Context, tx Tx) error {
		ev, err := uc.Outbox.GetEvent(ctx, tx, eventID)
		if err != nil {
			return err
		}
		current, err := uc.IntegrationClients.GetByClientID(ctx, tx, subscriberID)
		if err != nil {
			return err
		}
		if err := uc.authorizeDelivery(ctx, tx, current, ev.EventType, ev.SchemaVersion, ev.TargetClientID, ev.TargetServiceOwner); err != nil {
			return err
		}
		if err := uc.Outbox.RetryDelivery(ctx, tx, eventID, subscriberID, actor.ExpectedTargetRevision); err != nil {
			return err
		}
		return uc.audit(ctx, tx, actor, "integration.delivery.retry", eventID+"/"+subscriberID, "{}", "{}", "{}", reason, "success")
	})
}

// Dispatch fans events out to subscribed clients and delivers due webhooks with
// at-least-once semantics. Consumers deduplicate by event_id.
func (uc *IntegrationAdminUsecase) Dispatch(ctx context.Context) error {
	clients, err := uc.IntegrationClients.List(ctx, nil)
	if err != nil {
		return err
	}
	var subscribers []*IntegrationClient
	for _, c := range clients {
		if c.ActiveAt(uc.Clock.Now()) && c.CallbackURL != "" && len(c.EventSubscriptions) > 0 {
			subscribers = append(subscribers, c)
		}
	}
	if len(subscribers) == 0 {
		return nil
	}
	if !uc.sender.Configured() {
		return Validation("OUTBOX_SIGNING_SECRET 必须至少为 32 字节")
	}
	now := uc.Clock.Now().UTC()
	for _, c := range subscribers {
		events, err := uc.Outbox.PendingEventsForClient(ctx, nil, c, 200)
		if err != nil {
			return err
		}
		for _, e := range events {
			if err := uc.Outbox.EnsureDelivery(ctx, nil, e.EventID, c.ClientID, now); err != nil {
				return err
			}
		}
	}
	for range 50 {
		// Claim immediately before I/O so the lease never expires in a local queue.
		due, err := uc.Outbox.DueDeliveries(ctx, nil, uc.Clock.Now().UTC(), 1)
		if err != nil {
			return err
		}
		if len(due) == 0 {
			break
		}
		d := due[0]
		if err := uc.deliver(ctx, d); err != nil {
			attempts := d.Attempts
			delay := time.Duration(1<<minInt(attempts, 7)) * 30 * time.Second
			if attempts >= 8 {
				delay = 6 * time.Hour
			}
			if markErr := uc.Outbox.MarkRetry(ctx, d, uc.Clock.Now().UTC().Add(delay), err.Error()); markErr != nil {
				return markErr
			}
			continue
		}
		if err := uc.Outbox.MarkDelivered(ctx, d, uc.Clock.Now().UTC()); err != nil {
			return err
		}
	}
	return nil
}

func (uc *IntegrationAdminUsecase) authorizeDelivery(ctx context.Context, tx Tx, current *IntegrationClient, eventType string, version int, targetID, owner string) error {
	if !current.ActiveAt(uc.Clock.Now()) || !current.Subscribes(eventType, version, targetID, owner) {
		return ErrPermissionDenied
	}
	if targetID == "" {
		return nil
	}
	client, err := uc.OIDCClients.GetOIDCClientByClientID(ctx, tx, targetID)
	if err != nil && !errors.Is(err, ErrOIDCClientNotFound) {
		return ErrDependency
	}
	if err != nil || client.ServiceOwner != owner || current.CallbackURL == "" {
		return ErrPermissionDenied
	}
	return nil
}

func (uc *IntegrationAdminUsecase) deliver(ctx context.Context, d *Delivery) error {
	current, err := uc.IntegrationClients.GetByClientID(ctx, nil, d.SubscriberID)
	if err != nil {
		return ErrDependency
	}
	if err := uc.authorizeDelivery(ctx, nil, current, d.EventType, d.SchemaVersion, d.TargetClientID, d.TargetServiceOwner); err != nil {
		return err
	}
	if current.CallbackURL == "" {
		return ErrPermissionDenied
	}
	payload := jsonx.RawMessage(d.Payload)
	body, err := jsonx.Marshal(map[string]any{
		"event_id": d.EventID, "event_type": d.EventType,
		"aggregate_type": d.AggregateType, "aggregate_id": itoa(d.AggregateID), "aggregate_revision": uitoa(d.AggregateRevision),
		"schema_version": d.SchemaVersion, "occurred_at": d.OccurredAt.Format(time.RFC3339),
		"payload": payload,
	})
	if err != nil {
		return errors.New("invalid webhook event payload")
	}
	return uc.sender.Send(ctx, current.CallbackURL, d.EventType, body)
}

func workerRound(name string, fn func()) {
	defer func() {
		if recover() != nil {
			slog.Error("worker recovered from panic", "worker", name)
		}
	}()
	fn()
}
func (uc *IntegrationAdminUsecase) StartWorker(ctx context.Context) {
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			workerRound("outbox", func() {
				if err := uc.Dispatch(ctx); err != nil {
					slog.Error("outbox dispatch failed", "error", err)
				}
			})
			timer.Reset(15 * time.Second)
		}
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
