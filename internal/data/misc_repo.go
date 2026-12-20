package data

import (
	"context"
	"errors"
	"math"
	"slices"
	"strconv"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/mengbin92/user-center/internal/biz"
	"github.com/mengbin92/user-center/pkg/jsonx"
	"github.com/mengbin92/user-center/platform/tenant"
)

type auditRepo struct{ d *Data }

func NewAuditRepo(d *Data) biz.AuditRepo { return &auditRepo{d: d} }

func (r *auditRepo) Append(ctx context.Context, tx biz.Tx, e *biz.AuditEvent) error {
	p := &auditEventPO{
		EventID: e.EventID, ActorUserID: e.ActorUserID, ActorServiceID: e.ActorServiceID,
		ActorSessionID: e.ActorSessionID, Action: e.Action, Target: e.Target,
		BeforeData: e.Before, AfterData: e.After, Diff: e.Diff, Result: e.Result,
		Reason: e.Reason, RequestID: e.RequestID, Versions: e.Versions,
		OccurredAt: e.OccurredAt, OrganizationID: e.OrganizationID,
	}
	if p.OccurredAt.IsZero() {
		p.OccurredAt = time.Now().UTC()
	}
	// The event owns its audit scope, including platform events emitted by tenant workers.
	ctx = tenant.With(ctx, p.OrganizationID)
	return r.d.tenantOr(ctx, tx).WithContext(ctx).Create(p).Error
}

func (r *auditRepo) List(ctx context.Context, tx biz.Tx, f biz.AuditFilter) ([]*biz.AuditEvent, int64, error) {
	if r.d.IsolationEnabled() && f.OrganizationID == 0 {
		return r.listAcrossTenants(ctx, tx, f)
	}
	if f.OrganizationID > 0 {
		ctx = tenant.With(ctx, f.OrganizationID)
	}
	return r.listOne(ctx, tx, f)
}

// listAcrossTenants merges the platform audit log with every tenant schema.
// Pagination happens after the merge because each schema has its own ordering;
// doing it per schema would return the wrong slice.
func (r *auditRepo) listAcrossTenants(ctx context.Context, tx biz.Tx, f biz.AuditFilter) ([]*biz.AuditEvent, int64, error) {
	ids, err := r.d.tenantOrganizationIDs(ctx, tx)
	if err != nil {
		return nil, 0, err
	}
	// Rows below the requested page in one schema cannot enter the global page.
	perSchema := f
	perSchema.Offset = 0
	if f.Limit > 0 {
		perSchema.Limit = min(f.Offset, math.MaxInt-f.Limit) + f.Limit
	}
	all, total, err := r.listOne(tenant.With(ctx, 0), tx, perSchema)
	if err != nil {
		return nil, 0, err
	}
	for _, orgID := range ids {
		items, n, err := r.listOne(tenant.With(ctx, orgID), tx, perSchema)
		if err != nil {
			return nil, 0, err
		}
		total += n
		if len(items) == 0 {
			continue
		}
		all = mergeAuditPage(all, items, perSchema.Limit)
	}
	return all[min(f.Offset, len(all)):], total, nil
}

// Both inputs already follow the SQL order (occurred_at DESC, event_id DESC).
func mergeAuditPage(a, b []*biz.AuditEvent, limit int) []*biz.AuditEvent {
	size := len(a) + len(b)
	if limit > 0 {
		size = min(size, limit)
	}
	page := make([]*biz.AuditEvent, 0, size)
	for len(a) > 0 && len(b) > 0 && len(page) < size {
		order := a[0].OccurredAt.Compare(b[0].OccurredAt)
		if order > 0 || order == 0 && a[0].EventID > b[0].EventID {
			page, a = append(page, a[0]), a[1:]
		} else {
			page, b = append(page, b[0]), b[1:]
		}
	}
	page = append(page, a[:min(len(a), size-len(page))]...)
	return append(page, b[:min(len(b), size-len(page))]...)
}

func (r *auditRepo) events(ctx context.Context, tx biz.Tx) *gorm.DB {
	db := r.d.tenantOr(ctx, tx).WithContext(ctx).Model(&auditEventPO{})
	if r.d.IsolationEnabled() && tenant.From(ctx) == 0 {
		// Cutover can retain platform copies. Only a registered tenant's own
		// schema is authoritative; unmigrated archives still live here.
		db = db.Where("organization_id NOT IN (SELECT organization_id FROM tenant_schemas WHERE status = ?)", "ready")
	}
	return db
}

func (r *auditRepo) listOne(ctx context.Context, tx biz.Tx, f biz.AuditFilter) ([]*biz.AuditEvent, int64, error) {
	db := r.events(ctx, tx)
	if f.Action != "" {
		db = db.Where("action = ?", f.Action)
	}
	if f.ActorUserID > 0 {
		db = db.Where("actor_user_id = ?", f.ActorUserID)
	}
	if f.Target != "" {
		db = db.Where("target = ?", f.Target)
	}
	if f.OrganizationID > 0 {
		db = db.Where("organization_id = ?", f.OrganizationID)
	}
	if f.From != nil {
		db = db.Where("occurred_at >= ?", *f.From)
	}
	if f.To != nil {
		db = db.Where("occurred_at < ?", *f.To)
	}
	var total int64
	if err := db.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var rows []auditEventPO
	q := db.Order("occurred_at DESC, event_id DESC")
	if f.Offset > 0 {
		q = q.Offset(f.Offset)
	}
	if f.Limit > 0 {
		q = q.Limit(f.Limit)
	}
	if err := q.Find(&rows).Error; err != nil {
		return nil, 0, err
	}
	out := make([]*biz.AuditEvent, 0, len(rows))
	for i := range rows {
		out = append(out, auditToBiz(&rows[i]))
	}
	return out, total, nil
}

func (r *auditRepo) Get(ctx context.Context, tx biz.Tx, id string) (*biz.AuditEvent, error) {
	event, err := r.getOne(ctx, tx, id)
	if !errors.Is(err, biz.ErrResourceNotFound) || !r.d.IsolationEnabled() || tenant.From(ctx) > 0 {
		return event, err
	}
	ids, err := r.d.tenantOrganizationIDs(ctx, tx)
	if err != nil {
		return nil, err
	}
	for _, orgID := range ids {
		event, err := r.getOne(tenant.With(ctx, orgID), tx, id)
		if !errors.Is(err, biz.ErrResourceNotFound) {
			return event, err
		}
	}
	return nil, biz.ErrResourceNotFound
}

func (r *auditRepo) getOne(ctx context.Context, tx biz.Tx, id string) (*biz.AuditEvent, error) {
	var p auditEventPO
	err := r.events(ctx, tx).Where("event_id = ?", id).First(&p).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, biz.ErrResourceNotFound
	}
	if err != nil {
		return nil, err
	}
	return auditToBiz(&p), nil
}

func auditToBiz(p *auditEventPO) *biz.AuditEvent {
	return &biz.AuditEvent{
		EventID: p.EventID, ActorUserID: p.ActorUserID, ActorServiceID: p.ActorServiceID,
		ActorSessionID: p.ActorSessionID, Action: p.Action, Target: p.Target,
		Before: p.BeforeData, After: p.AfterData, Diff: p.Diff, Result: p.Result,
		Reason: p.Reason, RequestID: p.RequestID, Versions: p.Versions,
		OccurredAt: p.OccurredAt.UTC(), OrganizationID: p.OrganizationID,
	}
}

type outboxRepo struct{ d *Data }

func NewOutboxRepo(d *Data) biz.OutboxRepo { return &outboxRepo{d: d} }

func (r *outboxRepo) Append(ctx context.Context, tx biz.Tx, e *biz.Event) error {
	// Child objects have independent revisions. Serialize the envelope sequence
	// on the organization row without invalidating the UI's edit revision.
	db := r.d.dbOr(tx).WithContext(ctx)
	if e.AggregateType == "organization" {
		if tx == nil {
			return r.d.InTx(ctx, func(ctx context.Context, tx biz.Tx) error { return r.Append(ctx, tx, e) })
		}
		res := db.Model(&organizationPO{}).Where("id = ?", e.AggregateID).UpdateColumn("event_revision", gorm.Expr("event_revision + 1"))
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return biz.ErrResourceNotFound
		}
		if err := db.Model(&organizationPO{}).Select("event_revision").Where("id = ?", e.AggregateID).Row().Scan(&e.AggregateRevision); err != nil {
			return err
		}
	}
	p := &outboxEventPO{
		EventID: e.EventID, AggregateType: e.AggregateType, AggregateID: e.AggregateID,
		AggregateRevision: e.AggregateRevision, EventType: e.EventType,
		SchemaVersion: e.SchemaVersion, Payload: e.Payload,
		TargetClientID: e.TargetClientID, TargetServiceOwner: e.TargetServiceOwner,
		CreatedAt: e.OccurredAt,
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now().UTC()
	}
	return db.Create(p).Error
}

func eventToBiz(p *outboxEventPO) *biz.Event {
	return &biz.Event{
		EventID: p.EventID, AggregateType: p.AggregateType, AggregateID: p.AggregateID,
		AggregateRevision: p.AggregateRevision, EventType: p.EventType,
		SchemaVersion: p.SchemaVersion, Payload: p.Payload,
		TargetClientID: p.TargetClientID, TargetServiceOwner: p.TargetServiceOwner,
		OccurredAt: p.CreatedAt.UTC(),
	}
}

func (r *outboxRepo) GetEvent(ctx context.Context, tx biz.Tx, eventID string) (*biz.Event, error) {
	var p outboxEventPO
	err := r.d.dbOr(tx).WithContext(ctx).Where("event_id = ?", eventID).First(&p).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, biz.ErrResourceNotFound
	}
	if err != nil {
		return nil, err
	}
	return eventToBiz(&p), nil
}

func (r *outboxRepo) PendingEventsForClient(ctx context.Context, tx biz.Tx, client *biz.IntegrationClient, limit int) ([]*biz.Event, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	client, err := NewIntegrationClientRepo(r.d).GetByClientID(ctx, tx, client.ClientID)
	if err != nil {
		return nil, err
	}
	if !client.ActiveAt(time.Now()) || len(client.EventSubscriptions) == 0 {
		return nil, nil
	}

	db := r.d.dbOr(tx).WithContext(ctx)
	ordinary := db.Where("e.target_client_id = '' AND e.target_service_owner = '' AND e.event_type <> ? AND (e.event_type <> ? OR e.schema_version = 1)", biz.EventOIDCGrantRevoked, biz.EventSessionRevoked)
	if !slices.Contains(client.EventSubscriptions, "*") {
		ordinary = ordinary.Where("e.event_type IN ?", client.EventSubscriptions)
	}
	allowed := db.Where(ordinary)
	if len(client.OIDCClientIDs) > 0 && client.ServiceOwner != "" {
		scoped := db.Where("e.target_client_id IN ? AND e.target_service_owner = ? AND o.service_owner = e.target_service_owner", client.OIDCClientIDs, client.ServiceOwner)
		if slices.Contains(client.EventSubscriptions, "session.revoked@2") {
			allowed = allowed.Or(db.Where(scoped).Where("e.event_type = ? AND e.schema_version = 2", biz.EventSessionRevoked))
		}
		if slices.Contains(client.EventSubscriptions, biz.EventOIDCGrantRevoked) || slices.Contains(client.EventSubscriptions, "oidc.grant.revoked@1") {
			allowed = allowed.Or(db.Where(scoped).Where("e.event_type = ? AND e.schema_version = 1", biz.EventOIDCGrantRevoked))
		}
	}
	query := db.Table("event_outbox AS e").Select("e.*, o.service_owner AS current_owner, o.client_id AS current_id").
		Joins("LEFT JOIN oidc_clients AS o ON o.client_id = e.target_client_id").
		Where("e.created_at >= ?", client.CreatedAt).Where(allowed).
		Where("NOT EXISTS (SELECT 1 FROM event_deliveries d WHERE d.event_id = e.event_id AND d.subscriber_id = ?)", client.ClientID).
		Order("e.created_at, e.event_id").Limit(limit).Session(&gorm.Session{})
	type eventRow struct {
		Event        outboxEventPO `gorm:"embedded"`
		CurrentOwner string
		CurrentID    string
	}
	out := make([]*biz.Event, 0, limit)
	// Keep paging if the MySQL collation matched a case variant.
	page := query
	for {
		var rows []eventRow
		if err := page.Find(&rows).Error; err != nil {
			return nil, err
		}
		for _, row := range rows {
			p := row.Event
			if p.TargetClientID != row.CurrentID || p.TargetServiceOwner != row.CurrentOwner ||
				!client.Subscribes(p.EventType, p.SchemaVersion, p.TargetClientID, p.TargetServiceOwner) {
				continue
			}
			out = append(out, eventToBiz(&p))
			if len(out) == limit {
				return out, nil
			}
		}
		if len(rows) < limit {
			return out, nil
		}
		last := rows[len(rows)-1].Event
		page = query.Where("(e.created_at, e.event_id) > (?, ?)", last.CreatedAt, last.EventID)
	}
}

func (r *outboxRepo) EnsureDelivery(ctx context.Context, tx biz.Tx, eventID, subscriberID string, next time.Time) error {
	return r.d.dbOr(tx).WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).Create(&deliveryPO{
		EventID: eventID, SubscriberID: subscriberID, Status: "pending", NextRetryAt: next,
	}).Error
}

func (r *outboxRepo) DueDeliveries(ctx context.Context, tx biz.Tx, now time.Time, limit int) ([]*biz.Delivery, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	type row struct {
		EventID            string
		SubscriberID       string
		Status             string
		Attempts           int
		NextRetryAt        time.Time
		LastError          string
		EventType          string
		AggregateType      string
		AggregateID        int64
		AggregateRevision  uint64
		SchemaVersion      int
		Payload            string
		TargetClientID     string
		TargetServiceOwner string
		OccurredAt         time.Time
		CallbackURL        string
		EventSubscriptions string
		CurrentOwner       string
		CurrentID          string
		OIDCClientIDs      string `gorm:"column:oidc_client_ids"`
		ServiceOwner       string
	}
	query := r.d.dbOr(tx).WithContext(ctx).Table("event_deliveries AS d").
		Select("d.event_id, d.subscriber_id, d.status, d.attempts, d.next_retry_at, d.last_error, e.event_type, e.aggregate_type, e.aggregate_id, e.aggregate_revision, e.schema_version, e.payload, e.target_client_id, e.target_service_owner, e.created_at AS occurred_at, c.callback_url, c.event_subscriptions, c.oidc_client_ids, c.service_owner, o.service_owner AS current_owner, o.client_id AS current_id").
		Joins("JOIN event_outbox AS e ON e.event_id = d.event_id").
		Joins("LEFT JOIN oidc_clients AS o ON o.client_id = e.target_client_id").
		Joins("JOIN integration_clients AS c ON c.client_id = d.subscriber_id AND c.status = 'active' AND (c.expires_at IS NULL OR c.expires_at > ?)", now).
		Where("d.status IN ? AND d.next_retry_at <= ?", []string{"pending", "retrying", "delivering"}, now).
		Order("d.next_retry_at, d.event_id, d.subscriber_id").Session(&gorm.Session{})
	out := make([]*biz.Delivery, 0, limit)
	// A cancelled subscription or a lost claim is not an empty queue.
	for len(out) < limit {
		var rows []row
		if err := query.Limit(limit - len(out)).Scan(&rows).Error; err != nil {
			return nil, err
		}
		if len(rows) == 0 {
			break
		}
		for _, x := range rows {
			client := biz.IntegrationClient{ServiceOwner: x.ServiceOwner, EventSubscriptions: integrationList(x.EventSubscriptions), OIDCClientIDs: integrationList(x.OIDCClientIDs)}
			if x.TargetClientID != x.CurrentID || x.TargetServiceOwner != x.CurrentOwner ||
				!client.Subscribes(x.EventType, x.SchemaVersion, x.TargetClientID, x.TargetServiceOwner) {
				if err := r.d.dbOr(tx).WithContext(ctx).Model(&deliveryPO{}).
					Where("event_id = ? AND subscriber_id = ? AND status IN ? AND next_retry_at <= ?", x.EventID, x.SubscriberID, []string{"pending", "retrying", "delivering"}, now).
					Update("status", "cancelled").Error; err != nil {
					return nil, err
				}
				continue
			}
			claim := r.d.dbOr(tx).WithContext(ctx).Model(&deliveryPO{}).
				Where("event_id = ? AND subscriber_id = ? AND status IN ? AND next_retry_at <= ?", x.EventID, x.SubscriberID, []string{"pending", "retrying", "delivering"}, now).
				Updates(map[string]any{"status": "delivering", "next_retry_at": now.Add(time.Minute), "attempts": gorm.Expr("attempts + 1")})
			if claim.Error != nil {
				return nil, claim.Error
			}
			if claim.RowsAffected == 0 {
				continue
			}
			x.Attempts++
			out = append(out, &biz.Delivery{
				EventID: x.EventID, EventType: x.EventType, SubscriberID: x.SubscriberID,
				Status: x.Status, Attempts: x.Attempts, NextRetryAt: x.NextRetryAt.UTC(),
				LastError: x.LastError, Payload: x.Payload, AggregateType: x.AggregateType,
				AggregateID: x.AggregateID, AggregateRevision: x.AggregateRevision, SchemaVersion: x.SchemaVersion,
				TargetClientID: x.TargetClientID, TargetServiceOwner: x.TargetServiceOwner,
				OccurredAt: x.OccurredAt.UTC(), CallbackURL: x.CallbackURL,
			})
		}
	}
	return out, nil
}

func (r *outboxRepo) ListDeliveries(ctx context.Context, tx biz.Tx, status string, offset, limit int) ([]*biz.Delivery, int64, error) {
	db := r.d.dbOr(tx).WithContext(ctx).Model(&deliveryPO{})
	if status != "" {
		db = db.Where("status = ?", status)
	}
	var total int64
	if err := db.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var rows []deliveryPO
	if err := db.Order("next_retry_at DESC").Offset(offset).Limit(limit).Find(&rows).Error; err != nil {
		return nil, 0, err
	}
	eventIDs := make([]string, 0, len(rows))
	for _, p := range rows {
		eventIDs = append(eventIDs, p.EventID)
	}
	types := map[string]string{}
	if len(eventIDs) > 0 {
		var events []outboxEventPO
		if err := r.d.dbOr(tx).WithContext(ctx).Select("event_id, event_type").Where("event_id IN ?", eventIDs).Find(&events).Error; err != nil {
			return nil, 0, err
		}
		for _, e := range events {
			types[e.EventID] = e.EventType
		}
	}
	out := make([]*biz.Delivery, 0, len(rows))
	for _, p := range rows {
		out = append(out, &biz.Delivery{
			EventID: p.EventID, EventType: types[p.EventID], SubscriberID: p.SubscriberID,
			Status: p.Status, Attempts: p.Attempts, NextRetryAt: p.NextRetryAt.UTC(), LastError: p.LastError,
		})
	}
	return out, total, nil
}

func (r *outboxRepo) MarkDelivered(ctx context.Context, delivery *biz.Delivery, at time.Time) error {
	return r.d.dbOr(nil).WithContext(ctx).Model(&deliveryPO{}).
		Where("event_id = ? AND subscriber_id = ? AND status = ? AND attempts = ?",
			delivery.EventID, delivery.SubscriberID, "delivering", delivery.Attempts).
		Updates(map[string]any{"status": "delivered", "next_retry_at": at, "last_error": ""}).Error
}

func (r *outboxRepo) MarkRetry(ctx context.Context, delivery *biz.Delivery, at time.Time, lastError string) error {
	return r.d.dbOr(nil).WithContext(ctx).Model(&deliveryPO{}).
		Where("event_id = ? AND subscriber_id = ? AND status = ? AND attempts = ?",
			delivery.EventID, delivery.SubscriberID, "delivering", delivery.Attempts).
		Updates(map[string]any{"status": "retrying", "next_retry_at": at, "last_error": lastError}).Error
}

func (r *outboxRepo) RetryDelivery(ctx context.Context, tx biz.Tx, eventID, subscriberID string, expected uint64) error {
	res := r.d.dbOr(tx).WithContext(ctx).Model(&deliveryPO{}).
		Where("event_id = ? AND subscriber_id = ? AND status = ? AND attempts = ?", eventID, subscriberID, "retrying", expected).
		Updates(map[string]any{"status": "pending", "next_retry_at": time.Now().UTC(), "last_error": ""})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return biz.ConflictCode("DELIVERY_NOT_RETRYABLE", "投递状态已变化，请刷新后重试")
	}
	return nil
}

type settingsRepo struct{ d *Data }

func NewSettingsRepo(d *Data) biz.SettingsRepo { return &settingsRepo{d: d} }

func defaultAuthSettings() *biz.AuthSettings {
	return &biz.AuthSettings{
		RegistrationEnabled: true, EmailVerificationRequired: true,
		PasswordMinLength: 10, SessionTTLMinutes: 720, IdleTimeoutMinutes: 60,
		MFARequiredForAdmins: true, Providers: []string{}, Revision: 1,
		// Composition and reuse apply only when a password is set, so accounts
		// created before this policy keep working unchanged. Expiry stays off:
		// forcing rotation on a schedule is not required here and would lock out
		// accounts on the day it is switched on.
		PasswordMinClasses:   3,
		PasswordHistoryCount: 5,
		PasswordExpiryDays:   0,
		MaxSessionsPerUser:   10,
	}
}

func (r *settingsRepo) GetAuth(ctx context.Context, tx biz.Tx) (*biz.AuthSettings, error) {
	var p authSettingsPO
	err := r.d.dbOr(tx).WithContext(ctx).Where("name = ?", "auth").First(&p).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return defaultAuthSettings(), nil
	}
	if err != nil {
		return nil, err
	}
	out := defaultAuthSettings()
	if err := jsonx.Unmarshal([]byte(p.Value), out); err != nil {
		return nil, err
	}
	out.Revision = p.Revision
	out.UpdatedAt = p.UpdatedAt.UTC()
	return out, nil
}

func (r *settingsRepo) SaveAuth(ctx context.Context, tx biz.Tx, s *biz.AuthSettings, expected uint64) (*biz.AuthSettings, error) {
	db := r.d.dbOr(tx).WithContext(ctx)
	payload, err := jsonx.Marshal(s)
	if err != nil {
		return nil, err
	}
	var p authSettingsPO
	err = db.Where("name = ?", "auth").First(&p).Error
	now := time.Now().UTC()
	if errors.Is(err, gorm.ErrRecordNotFound) {
		if expected != 1 {
			return nil, biz.ConflictRevision(1)
		}
		p = authSettingsPO{Key: "auth", Value: string(payload), Revision: expected + 1, UpdatedAt: now}
		if err := db.Create(&p).Error; err != nil {
			return nil, err
		}
		s.Revision = expected + 1
		s.UpdatedAt = now
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if expected == 0 {
		expected = p.Revision
	}
	if p.Revision != expected {
		return nil, biz.ConflictRevision(p.Revision)
	}
	res := db.Model(&authSettingsPO{}).Where("name = ? AND revision = ?", "auth", expected).Updates(map[string]any{
		"value": string(payload), "revision": expected + 1, "updated_at": now,
	})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected == 0 {
		return nil, biz.ConflictRevision(expected)
	}
	s.Revision = expected + 1
	s.UpdatedAt = now
	return s, nil
}

func (r *settingsRepo) GetEmail(ctx context.Context, tx biz.Tx) (*biz.EmailSettings, string, error) {
	var p emailSettingsPO
	err := r.d.dbOr(tx).WithContext(ctx).Where("name = ?", "email").First(&p).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return &biz.EmailSettings{Driver: "console", From: "no-reply@localhost", SMTPPort: 587, Revision: 1}, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	out := &biz.EmailSettings{Revision: p.Revision, PasswordSet: p.Secret != ""}
	if err := jsonx.Unmarshal([]byte(p.Value), out); err != nil {
		return nil, "", err
	}
	out.PasswordSet = p.Secret != ""
	out.Revision = p.Revision
	return out, p.Secret, nil
}

func (r *settingsRepo) SaveEmail(ctx context.Context, tx biz.Tx, s *biz.EmailSettings, secret string, expected uint64) (*biz.EmailSettings, error) {
	db := r.d.dbOr(tx).WithContext(ctx)
	payload, err := jsonx.Marshal(s)
	if err != nil {
		return nil, err
	}
	var p emailSettingsPO
	err = db.Where("name = ?", "email").First(&p).Error
	now := time.Now().UTC()
	if errors.Is(err, gorm.ErrRecordNotFound) {
		if expected == 0 {
			expected = 1
		}
		if expected != 1 {
			return nil, biz.ConflictRevision(1)
		}
		p = emailSettingsPO{Key: "email", Value: string(payload), Secret: secret, Revision: expected + 1, UpdatedAt: now}
		if err := db.Create(&p).Error; err != nil {
			return nil, err
		}
		s.Revision = expected + 1
		s.PasswordSet = secret != ""
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if expected == 0 {
		expected = p.Revision
	}
	if p.Revision != expected {
		return nil, biz.ConflictRevision(p.Revision)
	}
	updates := map[string]any{"value": string(payload), "revision": expected + 1, "updated_at": now}
	if secret != "" {
		updates["secret"] = secret
		p.Secret = secret
	}
	res := db.Model(&emailSettingsPO{}).Where("name = ? AND revision = ?", "email", expected).Updates(updates)
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected == 0 {
		return nil, biz.ConflictRevision(expected)
	}
	s.Revision = expected + 1
	s.PasswordSet = p.Secret != ""
	return s, nil
}

type exportRepo struct{ d *Data }

func NewExportRepo(d *Data) biz.ExportRepo { return &exportRepo{d: d} }

func exportToBiz(p exportJobPO) *biz.ExportJob {
	var fields []string
	_ = jsonx.Unmarshal([]byte(p.RequestedFields), &fields)
	return &biz.ExportJob{
		ID: p.ID, Kind: p.Kind, ActorUserID: p.ActorUserID, ActorSessionID: p.ActorSessionID,
		ScopeSnapshot: p.ScopeSnapshot, RequestedFields: fields, Status: p.Status,
		ArtifactName: p.ArtifactName, Error: p.Error, CreatedAt: p.CreatedAt.UTC(),
		ExpiresAt: p.ExpiresAt.UTC(), OrganizationID: p.OrganizationID,
	}
}

func (r *exportRepo) Create(ctx context.Context, tx biz.Tx, job *biz.ExportJob) (*biz.ExportJob, error) {
	fields, _ := jsonx.Marshal(job.RequestedFields)
	p := &exportJobPO{
		Kind: job.Kind, ActorUserID: job.ActorUserID, ActorSessionID: job.ActorSessionID,
		ScopeSnapshot: job.ScopeSnapshot, RequestedFields: string(fields), Status: job.Status,
		ArtifactName: job.ArtifactName, Error: job.Error, CreatedAt: job.CreatedAt, ExpiresAt: job.ExpiresAt,
		OrganizationID: job.OrganizationID,
	}
	if err := r.d.dbOr(tx).WithContext(ctx).Create(p).Error; err != nil {
		return nil, err
	}
	return exportToBiz(*p), nil
}

func (r *exportRepo) Get(ctx context.Context, id int64) (*biz.ExportJob, error) {
	var p exportJobPO
	err := r.d.db.WithContext(ctx).Where("id = ?", id).First(&p).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, biz.ErrResourceNotFound
	}
	if err != nil {
		return nil, err
	}
	return exportToBiz(p), nil
}

func (r *exportRepo) ListByActor(ctx context.Context, actorID int64, limit int, offsetRaw string) ([]*biz.ExportJob, string, error) {
	offset, _ := strconv.Atoi(offsetRaw)
	var rows []exportJobPO
	if err := r.d.db.WithContext(ctx).Where("actor_user_id = ?", actorID).Order("id DESC").Offset(offset).Limit(limit + 1).Find(&rows).Error; err != nil {
		return nil, "", err
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		next = strconv.Itoa(offset + limit)
	}
	out := make([]*biz.ExportJob, 0, len(rows))
	for _, p := range rows {
		out = append(out, exportToBiz(p))
	}
	return out, next, nil
}

func defaultOrganizationSettings() *biz.OrganizationSettings {
	return &biz.OrganizationSettings{
		QuotaEnabled: false, MaxOwnedPerUser: 5, CountArchived: false,
		Revision: 1, UpdatedAt: time.Now().UTC(),
	}
}

func (r *settingsRepo) GetOrganization(ctx context.Context, tx biz.Tx) (*biz.OrganizationSettings, error) {
	var p authSettingsPO
	err := r.d.dbOr(tx).WithContext(ctx).Where("name = ?", "organization").First(&p).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return defaultOrganizationSettings(), nil
	}
	if err != nil {
		return nil, err
	}
	out := defaultOrganizationSettings()
	if err := jsonx.Unmarshal([]byte(p.Value), out); err != nil {
		return nil, err
	}
	out.Revision = p.Revision
	out.UpdatedAt = p.UpdatedAt.UTC()
	return out, nil
}

func (r *settingsRepo) SaveOrganization(ctx context.Context, tx biz.Tx, s *biz.OrganizationSettings, expected uint64) (*biz.OrganizationSettings, error) {
	db := r.d.dbOr(tx).WithContext(ctx)
	payload, err := jsonx.Marshal(s)
	if err != nil {
		return nil, err
	}
	var p authSettingsPO
	err = db.Where("name = ?", "organization").First(&p).Error
	now := time.Now().UTC()
	if errors.Is(err, gorm.ErrRecordNotFound) {
		if expected != 1 {
			return nil, biz.ConflictRevision(1)
		}
		p = authSettingsPO{Key: "organization", Value: string(payload), Revision: expected + 1, UpdatedAt: now}
		if err := db.Create(&p).Error; err != nil {
			return nil, err
		}
		s.Revision, s.UpdatedAt = expected+1, now
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if expected == 0 {
		expected = p.Revision
	}
	if p.Revision != expected {
		return nil, biz.ConflictRevision(p.Revision)
	}
	res := db.Model(&authSettingsPO{}).Where("name = ? AND revision = ?", "organization", expected).Updates(map[string]any{
		"value": string(payload), "revision": expected + 1, "updated_at": now,
	})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected == 0 {
		return nil, biz.ConflictRevision(expected)
	}
	s.Revision, s.UpdatedAt = expected+1, now
	return s, nil
}
