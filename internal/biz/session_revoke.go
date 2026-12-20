package biz

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/mengbin92/user-center/pkg/jsonx"
)

const (
	EventSessionRevoked   = "session.revoked"
	EventOIDCGrantRevoked = "oidc.grant.revoked"
)

// Precise revocations require an explicit version and the same target owner
// both at issuance and at delivery. Wildcards cover ordinary events only.
func (c *IntegrationClient) Subscribes(eventType string, version int, clientID, owner string) bool {
	subs := c.EventSubscriptions
	switch {
	case eventType == EventSessionRevoked && version == 2:
		if !slices.Contains(subs, "session.revoked@2") {
			return false
		}
	case eventType == EventOIDCGrantRevoked:
		if version != 1 || !(slices.Contains(subs, EventOIDCGrantRevoked) || slices.Contains(subs, "oidc.grant.revoked@1")) {
			return false
		}
	default:
		return clientID == "" && owner == "" && (eventType != EventSessionRevoked || version == 1) &&
			(slices.Contains(subs, eventType) || slices.Contains(subs, "*"))
	}
	return owner != "" && c.ServiceOwner == owner && clientID != "" && slices.Contains(c.OIDCClientIDs, clientID)
}

func (s *Services) emitScopedEvent(ctx context.Context, tx Tx, aggregateType string, aggregateID int64, revision uint64, eventType string, schemaVersion int, targetClientID, targetServiceOwner, payload string) error {
	var err error
	payload, err = eventWirePayload(payload)
	if err != nil {
		return ErrDependency
	}
	return s.Outbox.Append(ctx, tx, &Event{
		EventID:            s.IDs.NewID(),
		AggregateType:      aggregateType,
		AggregateID:        aggregateID,
		AggregateRevision:  revision,
		EventType:          eventType,
		SchemaVersion:      schemaVersion,
		Payload:            payload,
		TargetClientID:     targetClientID,
		TargetServiceOwner: targetServiceOwner,
		OccurredAt:         s.Clock.Now().UTC(),
	})
}

func (s *Services) emitRevocation(ctx context.Context, tx Tx, userID int64, clientID, owner, eventType string, refs []string, cause string) error {
	if clientID == "" || owner == "" {
		return ErrDependency
	}
	key, version := "grant_refs", 1
	if eventType == EventSessionRevoked {
		key, version = "session_refs", 2
	}
	for batch := range slices.Chunk(refs, 100) {
		payload, err := jsonx.Marshal(map[string]any{
			"user_id": itoa(userID), "client_id": clientID, key: batch, "cause": cause,
		})
		if err != nil {
			return ErrDependency
		}
		if err := s.emitScopedEvent(ctx, tx, "user", userID, 0, eventType, version, clientID, owner, string(payload)); err != nil {
			return err
		}
	}
	return nil
}

// Revocations queue Redis cleanup until the database has committed.
type sessionTxManager struct {
	TxManager
	stepUp StepUpStore
}
type stepUpCleanupKey struct{}

func (m sessionTxManager) InTx(ctx context.Context, fn func(context.Context, Tx) error) error {
	var keys []string
	if err := m.TxManager.InTx(context.WithValue(ctx, stepUpCleanupKey{}, &keys), fn); err != nil {
		return err
	}
	for _, key := range keys {
		_ = m.stepUp.Delete(ctx, key)
	}
	return nil
}

func forgetStepUpAfterCommit(ctx context.Context, sess *Session) {
	if keys, ok := ctx.Value(stepUpCleanupKey{}).(*[]string); ok {
		*keys = append(*keys, StepUpKey(sess))
	}
}

// The caller holds the user and session locks. Use the owner captured at
// issuance so revocation never locks a client in reverse order.
func (s *Services) revokeSessionsInTx(ctx context.Context, tx Tx, userID int64, targets []*Session, cause string, now time.Time) (int, error) {
	ids := make([]string, 0, len(targets))
	byID := make(map[string]*Session, len(targets))
	var bound []string
	for _, sess := range targets {
		if sess.UserID != userID {
			return 0, ErrResourceNotFound
		}
		if sess.RevokedAt != nil || byID[sess.ID] != nil {
			continue
		}
		ids = append(ids, sess.ID)
		byID[sess.ID] = sess
		if sess.OIDCSID != "" {
			bound = append(bound, sess.ID)
		}
	}
	if len(ids) == 0 {
		return 0, nil
	}
	if err := s.Sessions.Revoke(ctx, tx, userID, ids, now); err != nil {
		return 0, ErrDependency
	}
	for _, id := range ids {
		forgetStepUpAfterCommit(ctx, byID[id])
	}
	return len(ids), s.revokeSessionGrants(ctx, tx, userID, bound, byID, EventSessionRevoked, cause, now)
}

func (s *Services) revokeSessionGrants(ctx context.Context, tx Tx, userID int64, ids []string, sessions map[string]*Session, eventType, cause string, now time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	grants, err := s.OIDCCodes.RevokeOIDCGrantsBySessionIDs(ctx, tx, ids, now)
	if err != nil {
		return ErrDependency
	}
	return s.emitGrantEvents(ctx, tx, userID, grants, sessions, eventType, cause)
}

func (s *Services) emitGrantEvents(ctx context.Context, tx Tx, userID int64, grants []*OIDCGrant, sessions map[string]*Session, eventType, cause string) error {
	type target struct{ clientID, owner string }
	grouped := make(map[target][]string)
	for _, grant := range grants {
		if grant.UserID != userID {
			return ErrDependency
		}
		ref := grant.GrantRef
		if eventType == EventSessionRevoked {
			sess := sessions[grant.SessionID]
			if sess == nil || sess.OIDCSID == "" {
				return ErrDependency
			}
			ref = sess.OIDCSID
		}
		key := target{grant.ClientID, grant.ServiceOwner}
		grouped[key] = append(grouped[key], ref)
	}
	for dest, refs := range grouped {
		slices.Sort(refs)
		if err := s.emitRevocation(ctx, tx, userID, dest.clientID, dest.owner, eventType, slices.Compact(refs), cause); err != nil {
			return err
		}
	}
	return nil
}

func (s *Services) revokeAllUserSessionsInTx(ctx context.Context, tx Tx, userID int64, exceptSessionID, cause string, now time.Time) (int, error) {
	rows, err := s.Sessions.ListByUser(ctx, tx, userID)
	if err != nil {
		return 0, ErrDependency
	}
	rows = slices.DeleteFunc(rows, func(session *Session) bool { return session.ID == exceptSessionID })
	return s.revokeSessionsInTx(ctx, tx, userID, rows, cause, now)
}

// Recheck the caller after waiting for a concurrent logout or password change.
func (s *Services) lockRevocationActor(ctx context.Context, tx Tx, actor ActorContext) error {
	if err := s.lockUserGeneration(ctx, tx, actor.User.ID, actor.Session.IdentityVersion); err != nil {
		return err
	}
	current, err := s.Sessions.Get(ctx, tx, actor.Session.ID)
	if err != nil && !errors.Is(err, ErrResourceNotFound) {
		return ErrDependency
	}
	if err != nil || !current.Valid(s.Clock.Now()) || current.UserID != actor.User.ID || current.IdentityVersion != actor.Session.IdentityVersion {
		return ErrSessionRevoked
	}
	return nil
}

func (s *Services) logout(ctx context.Context, actor ActorContext, cause string) error {
	if actor.Session == nil {
		return nil
	}
	return s.Tx.InTx(ctx, func(ctx context.Context, tx Tx) error {
		userID := actor.Session.UserID
		if actor.User != nil && actor.User.ID != userID {
			return ErrUnauthenticated
		}
		if err := s.Users.LockUser(ctx, tx, userID); err != nil {
			return ErrDependency
		}
		sess, err := s.Sessions.GetByIDForUpdate(ctx, tx, actor.Session.ID)
		if errors.Is(err, ErrResourceNotFound) {
			return nil
		}
		if err != nil {
			return ErrDependency
		}
		n, err := s.revokeSessionsInTx(ctx, tx, userID, []*Session{sess}, cause, s.Clock.Now().UTC())
		if err != nil || n == 0 {
			return err
		}
		return s.audit(ctx, tx, actor, "auth.logout", sess.ID, "{}", "{}", "{}", cause, "success")
	})
}
