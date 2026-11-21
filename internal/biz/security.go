package biz

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/mengbin92/user-center/pkg/jsonx"
	"github.com/mengbin92/user-center/pkg/totp"
)

type SecurityStatus struct {
	MFAEnabled             bool
	TOTPEnabled            bool
	PasswordAvailable      bool
	RecoveryCodesRemaining int
	StepUpUntil            time.Time
}

func (uc *SecurityUsecase) Status(ctx context.Context, actor ActorContext) (*SecurityStatus, error) {
	state, err := uc.MFA.Get(ctx, nil, actor.User.ID)
	if err != nil && !errors.Is(err, ErrResourceNotFound) {
		return nil, ErrDependency
	}
	cred, cerr := uc.Credentials.Get(ctx, nil, actor.User.ID)
	if cerr != nil && !errors.Is(cerr, ErrResourceNotFound) {
		return nil, ErrDependency
	}
	status := &SecurityStatus{
		PasswordAvailable: cred != nil && cred.PasswordHash != "",
		StepUpUntil:       uc.stepUpUntil(ctx, actor),
	}
	if state != nil {
		status.TOTPEnabled = state.Enabled()
		status.RecoveryCodesRemaining = len(state.RecoveryHashes)
	}
	status.MFAEnabled = status.TOTPEnabled
	if !status.MFAEnabled {
		status.MFAEnabled, err = uc.hasPasskey(ctx, actor.User.ID)
		if err != nil {
			return nil, err
		}
	}
	return status, nil
}

func (uc *SecurityUsecase) Setup(ctx context.Context, actor ActorContext, currentPassword string) (string, string, time.Time, error) {
	if err := uc.Services.confirmPrimaryAuthentication(ctx, actor, currentPassword); err != nil {
		return "", "", time.Time{}, err
	}
	existing, err := uc.MFA.Get(ctx, nil, actor.User.ID)
	if err != nil && !errors.Is(err, ErrResourceNotFound) {
		return "", "", time.Time{}, ErrDependency
	}
	if existing != nil && existing.Enabled() {
		return "", "", time.Time{}, Validation("多因素认证已启用")
	}
	secret, err := totp.NewSecret()
	if err != nil {
		return "", "", time.Time{}, ErrDependency
	}
	enc, err := uc.Secrets.Encrypt(secret)
	if err != nil {
		return "", "", time.Time{}, ErrDependency
	}
	expires := uc.Clock.Now().Add(10 * time.Minute)
	state := &MFAState{
		UserID:         actor.User.ID,
		PendingSecret:  enc,
		PendingSession: actor.Session.ID,
		PendingUntil:   expires,
		Revision:       1,
	}
	if existing != nil {
		state.Revision = existing.Revision + 1
		state.Secret = existing.Secret
		state.RecoveryHashes = existing.RecoveryHashes
		state.LastStep = existing.LastStep
	}
	if err := uc.MFA.Save(ctx, nil, state); err != nil {
		return "", "", time.Time{}, ErrDependency
	}
	issuer := "User Center"
	uri := fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30",
		url.PathEscape(issuer), url.PathEscape(actor.User.Username), secret, url.QueryEscape(issuer))
	return secret, uri, expires, nil
}

func (uc *SecurityUsecase) Confirm(ctx context.Context, actor ActorContext, code string) ([]string, error) {
	state, err := uc.MFA.Get(ctx, nil, actor.User.ID)
	if err != nil {
		if !errors.Is(err, ErrResourceNotFound) {
			return nil, ErrDependency
		}
		return nil, ErrMFAInvalid
	}
	if state.PendingSecret == "" {
		return nil, ErrMFAInvalid
	}
	if uc.Clock.Now().After(state.PendingUntil) || state.PendingSession != actor.Session.ID {
		return nil, ErrMFAInvalid
	}
	secret, err := uc.Secrets.Decrypt(state.PendingSecret)
	if err != nil {
		return nil, ErrDependency
	}
	step, ok := totp.Match(secret, code, uc.Clock.Now(), -1)
	if !ok {
		return nil, ErrMFAInvalid
	}
	codes, hashes, err := generateRecoveryCodes()
	if err != nil {
		return nil, ErrDependency
	}
	now := uc.Clock.Now().UTC()
	state.Secret = state.PendingSecret
	state.LastStep = step
	state.RecoveryHashes = hashes
	state.PendingSecret = ""
	state.PendingSession = ""
	state.PendingUntil = time.Time{}
	state.Revision++
	state.Failures = 0
	state.LockedUntil = time.Time{}
	if err := uc.clearStepUp(ctx, actor.Session); err != nil {
		return nil, err
	}

	err = uc.Tx.InTx(ctx, func(ctx context.Context, tx Tx) error {
		if err := uc.lockUserGeneration(ctx, tx, actor.User.ID, actor.Session.IdentityVersion); err != nil {
			return err
		}
		if err := uc.MFA.Save(ctx, tx, state); err != nil {
			return err
		}
		version, err := uc.refreshCredentialSessions(ctx, tx, actor)
		if err != nil {
			return err
		}
		if err := uc.audit(ctx, tx, actor, "credential.mfa.enable", itoa(actor.User.ID), "{}", "{}", "{}", "self-service MFA enrollment", "success"); err != nil {
			return err
		}
		payload, _ := jsonx.Marshal(map[string]any{"user_id": actor.User.ID, "mfa_enabled": true, "at": now})
		return uc.emit(ctx, tx, "user", actor.User.ID, version, "credential.changed", string(payload))
	})
	if err != nil {
		return nil, err
	}
	uc.recordSecurity(ctx, actor.User.ID, actor.Session.ID, "mfa_enable", "success", actor.IP, actor.UserAgent, actor.RequestID)
	return codes, nil
}

func (uc *SecurityUsecase) changeMFA(ctx context.Context, actor ActorContext, password, code string, change func(context.Context, Tx) error) error {
	if err := uc.Services.confirmPrimaryAuthentication(ctx, actor, password); err != nil {
		return err
	}
	var factorErr error
	err := uc.Tx.InTx(ctx, func(ctx context.Context, tx Tx) error {
		if err := uc.lockUserGeneration(ctx, tx, actor.User.ID, actor.Session.IdentityVersion); err != nil {
			return err
		}
		factorErr = uc.verifyMFA(ctx, tx, actor.User.ID, code)
		if errors.Is(factorErr, ErrMFAInvalid) || errors.Is(factorErr, ErrMFALocked) {
			return nil // commit failed-attempt counters
		}
		if factorErr != nil {
			return factorErr
		}
		if err := change(ctx, tx); err != nil {
			return err
		}
		return uc.clearStepUp(ctx, actor.Session)
	})
	if err != nil {
		return err
	}
	return factorErr
}

func (uc *SecurityUsecase) Disable(ctx context.Context, actor ActorContext, password, code string) error {
	err := uc.changeMFA(ctx, actor, password, code, func(ctx context.Context, tx Tx) error {
		settings, err := uc.Settings.GetAuth(ctx, tx)
		if err != nil {
			return ErrDependency
		}
		if settings.MFARequiredForAdmins {
			roles, err := uc.Users.RolesForUser(ctx, tx, actor.User.ID)
			if err != nil {
				return ErrDependency
			}
			for _, role := range roles {
				if role.Code != "root" && role.Code != "admin" {
					continue
				}
				enrolled, err := uc.hasPasskeyInTx(ctx, tx, actor.User.ID)
				if err != nil {
					return ErrDependency
				}
				if !enrolled {
					return ConflictCode("LAST_SECOND_FACTOR", "请先绑定替代第二因素再停用 TOTP")
				}
				break
			}
		}
		if err := uc.MFA.Delete(ctx, tx, actor.User.ID); err != nil {
			return err
		}
		version, err := uc.refreshCredentialSessions(ctx, tx, actor)
		if err != nil {
			return err
		}
		if err := uc.audit(ctx, tx, actor, "credential.mfa.disable", itoa(actor.User.ID), "{}", "{}", "{}", "self-service MFA disable", "success"); err != nil {
			return err
		}
		payload, _ := jsonx.Marshal(map[string]any{"user_id": actor.User.ID, "mfa_enabled": false})
		return uc.emit(ctx, tx, "user", actor.User.ID, version, "credential.changed", string(payload))
	})
	if err != nil {
		return err
	}
	uc.recordSecurity(ctx, actor.User.ID, actor.Session.ID, "mfa_disable", "success", actor.IP, actor.UserAgent, actor.RequestID)
	return nil
}

func (uc *SecurityUsecase) RotateRecoveryCodes(ctx context.Context, actor ActorContext, password, code string) ([]string, error) {
	var codes []string
	err := uc.changeMFA(ctx, actor, password, code, func(ctx context.Context, tx Tx) error {
		state, err := uc.MFA.Get(ctx, tx, actor.User.ID)
		if err != nil {
			return ErrDependency
		}
		codes, state.RecoveryHashes, err = generateRecoveryCodes()
		if err != nil {
			return ErrDependency
		}
		state.Revision++
		if err := uc.MFA.Save(ctx, tx, state); err != nil {
			return err
		}
		version, err := uc.refreshCredentialSessions(ctx, tx, actor)
		if err != nil {
			return err
		}
		if err := uc.audit(ctx, tx, actor, "credential.mfa.recovery.rotate", itoa(actor.User.ID), "{}", "{}", "{}", "self-service recovery code rotation", "success"); err != nil {
			return err
		}
		payload, _ := jsonx.Marshal(map[string]any{"user_id": actor.User.ID, "identity_version": version})
		return uc.emit(ctx, tx, "user", actor.User.ID, version, "credential.changed", string(payload))
	})
	if err != nil {
		return nil, err
	}
	uc.recordSecurity(ctx, actor.User.ID, actor.Session.ID, "mfa_recovery_rotate", "success", actor.IP, actor.UserAgent, actor.RequestID)
	return codes, nil
}

func (uc *SecurityUsecase) Verify(ctx context.Context, actor ActorContext, password, code string) (time.Time, error) {
	if err := uc.Services.confirmPrimaryAuthentication(ctx, actor, password); err != nil {
		return time.Time{}, err
	}
	// Step-up is re-authentication: a second factor is required whenever one is
	// enrolled, but an account without MFA must still be able to confirm a
	// sensitive operation with its primary credential instead of being locked
	// out of every step-up-protected flow.
	state, err := uc.MFA.Get(ctx, nil, actor.User.ID)
	if err != nil && !errors.Is(err, ErrResourceNotFound) {
		return time.Time{}, ErrDependency
	}
	if state != nil && state.Enabled() {
		if err := uc.verifyMFA(ctx, nil, actor.User.ID, code); err != nil {
			return time.Time{}, err
		}
	} else {
		enrolled, err := uc.hasPasskey(ctx, actor.User.ID)
		if err != nil {
			return time.Time{}, err
		}
		if enrolled {
			return time.Time{}, Validation("请使用 WebAuthn 完成安全验证")
		}
	}
	until := uc.Clock.Now().Add(uc.StepUpTTL)
	if err := uc.StepUp.Put(ctx, StepUpKey(actor.Session), until); err != nil {
		return time.Time{}, ErrDependency
	}
	uc.recordSecurity(ctx, actor.User.ID, actor.Session.ID, "step_up", "success", actor.IP, actor.UserAgent, actor.RequestID)
	return until, nil
}

// StepUpKey binds a short-lived proof to the credential generation that was
// verified. A concurrent verification against an old generation can never
// restore a proof invalidated by a password, email or MFA change.
func StepUpKey(session *Session) string {
	return session.ID + ":" + uitoa(session.IdentityVersion)
}

func (s *Services) clearStepUp(ctx context.Context, session *Session) error {
	if err := s.StepUp.Delete(ctx, StepUpKey(session)); err != nil {
		return ErrDependency
	}
	return nil
}

const resetMFAAfter = `{"totp_enabled":false,"passkey_count":0,"recovery_codes_remaining":0}`

func (s *Services) resetSecondFactors(ctx context.Context, tx Tx, userID int64) error {
	if err := s.MFA.Delete(ctx, tx, userID); err != nil {
		return ErrDependency
	}
	if err := s.WebAuthn.DeleteAllForUser(ctx, tx, userID); err != nil {
		return ErrDependency
	}
	return nil
}

func (s *Services) refreshCredentialSessions(ctx context.Context, tx Tx, actor ActorContext) (uint64, error) {
	version, err := s.Users.BumpIdentityVersion(ctx, tx, actor.User.ID)
	if err != nil {
		return 0, err
	}
	sessions, err := s.Sessions.ListByUser(ctx, tx, actor.User.ID)
	if err != nil {
		return 0, err
	}
	now := s.Clock.Now().UTC()
	for _, session := range sessions {
		if session.ID == actor.Session.ID {
			continue
		}
		if err := s.Sessions.Revoke(ctx, tx, session.ID, &now); err != nil {
			return 0, err
		}
	}
	if err := s.Sessions.SetIdentityVersion(ctx, tx, actor.Session.ID, version); err != nil {
		return 0, err
	}
	return version, nil
}

// verifyMFA accepts a TOTP code or a single recovery code. It enforces the
// per-user failure lockout and persists the consumed TOTP step.
func (s *Services) verifyMFA(ctx context.Context, tx Tx, userID int64, code string) error {
	state, err := s.MFA.Get(ctx, tx, userID)
	if err != nil {
		if !errors.Is(err, ErrResourceNotFound) {
			return ErrDependency
		}
		return ErrMFADisabled
	}
	if !state.Enabled() {
		return ErrMFADisabled
	}
	now := s.Clock.Now()
	if !state.LockedUntil.IsZero() && now.Before(state.LockedUntil) {
		return ErrMFALocked
	}
	state.LockedUntil = time.Time{}
	secret, err := s.Secrets.Decrypt(state.Secret)
	if err != nil {
		return ErrDependency
	}
	if step, ok := totp.Match(secret, code, now, state.LastStep); ok {
		state.LastStep = step
		state.Failures = 0
		state.LockedUntil = time.Time{}
		state.Revision++
		if err := s.MFA.Save(ctx, tx, state); err != nil {
			if errors.Is(err, ErrRevisionConflict) {
				return ErrMFAInvalid
			}
			return ErrDependency
		}
		return nil
	}
	normalized := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(code), "-", ""))
	sum := sha256.Sum256([]byte(normalized))
	hash := hex.EncodeToString(sum[:])
	for i, h := range state.RecoveryHashes {
		if h == hash {
			state.RecoveryHashes = append(append([]string{}, state.RecoveryHashes[:i]...), state.RecoveryHashes[i+1:]...)
			state.Failures = 0
			state.Revision++
			if err := s.MFA.Save(ctx, tx, state); err != nil {
				if errors.Is(err, ErrRevisionConflict) {
					return ErrMFAInvalid
				}
				return ErrDependency
			}
			return nil
		}
	}
	state.Failures++
	if state.Failures >= 5 {
		state.LockedUntil = now.Add(5 * time.Minute)
		state.Failures = 0
	}
	state.Revision++
	if err := s.MFA.Save(ctx, tx, state); err != nil {
		return ErrDependency
	}
	if !state.LockedUntil.IsZero() {
		return ErrMFALocked
	}
	return ErrMFAInvalid
}

func generateRecoveryCodes() ([]string, []string, error) {
	codes := make([]string, 0, 8)
	hashes := make([]string, 0, 8)
	for i := 0; i < 8; i++ {
		raw := make([]byte, 5)
		if _, err := rand.Read(raw); err != nil {
			return nil, nil, err
		}
		// Base32 never contains the hyphen stripped by code normalization.
		// URL-base64 could generate embedded '-' characters and produce
		// recovery codes which could never be redeemed.
		normalized := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
		code := normalized[:4] + "-" + normalized[4:]
		sum := sha256.Sum256([]byte(normalized))
		codes = append(codes, code)
		hashes = append(hashes, hex.EncodeToString(sum[:]))
	}
	return codes, hashes, nil
}

// AuthConfig exposes the effective authentication policy to security views.
func (uc *SecurityUsecase) AuthConfig(ctx context.Context) (*AuthSettings, error) {
	s, err := uc.Settings.GetAuth(ctx, nil)
	if err != nil {
		return nil, ErrDependency
	}
	return s, nil
}
