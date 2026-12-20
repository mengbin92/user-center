package data

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/mengbin92/user-center/internal/biz"
)

type retentionRepo struct{ d *Data }

func NewRetentionRepo(d *Data) biz.RetentionRepo { return &retentionRepo{d: d} }

func (r *retentionRepo) ListRetentionCandidates(ctx context.Context, tx biz.Tx, cutoff time.Time, limit int) ([]*biz.User, error) {
	var rows []userPO
	err := r.d.dbOr(tx).WithContext(ctx).
		Where("status = ? AND archived_at IS NOT NULL AND archived_at < ? AND anonymized_at IS NULL",
			biz.UserStatusArchived, cutoff).
		Order("CASE WHEN EXISTS (SELECT 1 FROM user_legal_holds WHERE user_id = users.id AND released_at IS NULL) THEN 1 ELSE 0 END").
		Order("archived_at ASC, id ASC").Limit(limit).Find(&rows).Error
	if err != nil {
		return nil, err
	}
	out := make([]*biz.User, 0, len(rows))
	for i := range rows {
		out = append(out, rows[i].toBiz())
	}
	return out, nil
}

func (r *retentionRepo) HasLegalHold(ctx context.Context, tx biz.Tx, userID int64) (bool, error) {
	var count int64
	err := r.d.dbOr(tx).WithContext(ctx).Model(&legalHoldPO{}).
		Where("user_id = ? AND released_at IS NULL", userID).Count(&count).Error
	return count > 0, err
}

func (r *retentionRepo) AddLegalHold(ctx context.Context, tx biz.Tx, h *biz.LegalHold) error {
	p := &legalHoldPO{UserID: h.UserID, Reason: h.Reason, CreatedAt: time.Now().UTC()}
	return r.d.dbOr(tx).WithContext(ctx).Save(p).Error
}

func (r *retentionRepo) ReleaseLegalHold(ctx context.Context, tx biz.Tx, userID int64) error {
	return r.d.dbOr(tx).WithContext(ctx).Model(&legalHoldPO{}).
		Where("user_id = ? AND released_at IS NULL", userID).
		Update("released_at", time.Now().UTC()).Error
}

func (r *retentionRepo) AnonymizeUser(ctx context.Context, tx biz.Tx, userID int64, at time.Time) error {
	// The marker must be outside the namespace of user-selected handles.
	anonymous := "anon~" + itoa(userID)
	return r.d.dbOr(tx).WithContext(ctx).Model(&userPO{}).Where("id = ? AND anonymized_at IS NULL", userID).
		Updates(map[string]any{
			"username": anonymous, "username_normalized": anonymous,
			"display_name": "已清理", "email": nil, "email_normalized": nil,
			"email_verified_at": nil, "anonymized_at": at,
		}).Error
}

func (r *retentionRepo) PurgeExternalIdentities(ctx context.Context, tx biz.Tx, userID int64) error {
	return r.d.dbOr(tx).WithContext(ctx).Where("user_id = ?", userID).Delete(&externalIdentityPO{}).Error
}

func (r *retentionRepo) PurgeSessions(ctx context.Context, tx biz.Tx, userID int64) error {
	db := r.d.dbOr(tx).WithContext(ctx)
	for _, record := range []any{&oidcConsentRequestPO{}, &oidcCodePO{}, &oidcRefreshPO{}, &oidcGrantPO{}, &oidcConsentPO{}} {
		if err := db.Where("user_id = ?", userID).Delete(record).Error; err != nil {
			return err
		}
	}
	if err := db.Where("session_id IN (?)", db.Model(&sessionPO{}).Select("id").Where("user_id=?", userID)).Delete(&sessionRolePO{}).Error; err != nil {
		return err
	}
	return db.Where("user_id = ?", userID).Delete(&sessionPO{}).Error
}

func (r *retentionRepo) ExpireOIDC(ctx context.Context, tx biz.Tx, cutoff time.Time, limit int, dry bool) (int64, error) {
	db := r.d.dbOr(tx).WithContext(ctx)
	var total int64
	for _, spec := range []struct{ table, key string }{
		{"oidc_consent_requests", "handle_hash"}, {"oidc_authorization_codes", "code_hash"},
		{"oidc_refresh_tokens", "token_hash"}, {"oidc_grants", "grant_ref"},
	} {
		if total >= int64(limit) {
			break
		}
		where := "expires_at < ? AND NOT EXISTS (SELECT 1 FROM user_legal_holds h WHERE h.user_id = " + spec.table + ".user_id AND h.released_at IS NULL)"
		var ids []string
		if err := db.Table(spec.table).Where(where, cutoff).Order("expires_at, "+spec.key).
			Limit(limit-int(total)).Pluck(spec.key, &ids).Error; err != nil {
			return 0, err
		}
		if dry || len(ids) == 0 {
			total += int64(len(ids))
			continue
		}
		res := db.Exec("DELETE FROM "+spec.table+" WHERE "+spec.key+" IN ? AND "+where, ids, cutoff)
		if res.Error != nil {
			return 0, res.Error
		}
		total += res.RowsAffected
	}
	return total, nil
}

func (r *retentionRepo) PurgeMFA(ctx context.Context, tx biz.Tx, userID int64) error {
	return r.d.dbOr(tx).WithContext(ctx).Where("user_id = ?", userID).Delete(&mfaPO{}).Error
}

func (r *retentionRepo) PurgeCredentials(ctx context.Context, tx biz.Tx, userID int64) error {
	db := r.d.dbOr(tx).WithContext(ctx)
	if err := db.Where("user_id = ?", userID).Delete(&passwordHistoryPO{}).Error; err != nil {
		return err
	}
	return db.Where("user_id = ?", userID).Delete(&credentialPO{}).Error
}

func (r *retentionRepo) PurgeWebAuthn(ctx context.Context, tx biz.Tx, userID int64) error {
	return r.d.dbOr(tx).WithContext(ctx).Where("user_id = ?", userID).Delete(&webauthnCredentialPO{}).Error
}

func itoa(v int64) string {
	// Deliberately local: retention payloads only ever contain decimal ids.
	return strconv.FormatInt(v, 10)
}

func (r *retentionRepo) ExpiredExports(ctx context.Context, now time.Time, limit int) ([]*biz.ExportJob, error) {
	var rows []exportJobPO
	err := r.d.db.WithContext(ctx).Where("status=? AND expires_at <= ?", biz.ExportReady, now).Order("expires_at,id").Limit(limit).Find(&rows).Error
	if err != nil {
		return nil, err
	}
	out := make([]*biz.ExportJob, 0, len(rows))
	for _, row := range rows {
		out = append(out, exportToBiz(row))
	}
	return out, nil
}

// A missing file is a successful retry after a crash between unlink and commit.
func (r *retentionRepo) ExpireExport(ctx context.Context, tx biz.Tx, job *biz.ExportJob, now time.Time, dir string) (bool, error) {
	name := job.ArtifactName
	id, err := uuid.Parse(strings.TrimSuffix(name, ".csv"))
	if tx == nil || err != nil || name != id.String()+".csv" {
		return false, biz.ErrDependency
	}
	db := r.d.dbOr(tx).WithContext(ctx)
	res := db.Model(&exportJobPO{}).Where("id=? AND status=? AND expires_at<=? AND artifact_name=?", job.ID, biz.ExportReady, now, name).Update("status", "expired")
	if res.Error != nil || res.RowsAffected == 0 {
		return false, res.Error
	}
	var n int64
	if err := db.Model(&exportJobPO{}).Where("artifact_name=? AND id<>?", name, job.ID).Count(&n).Error; err != nil || n > 0 {
		return false, biz.ErrDependency
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false, err
	}
	defer root.Close()
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return false, biz.ErrDependency
	}
	if err := root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return true, nil
}
