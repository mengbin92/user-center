package data

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/mengbin92/user-center/internal/biz"
	"github.com/mengbin92/user-center/pkg/jsonx"
)

type directoryRepo struct{ d *Data }

func NewDirectoryRepo(d *Data) biz.DirectoryRepo { return &directoryRepo{d: d} }

func directorySourceToBiz(p directorySourcePO) (*biz.DirectorySource, error) {
	var cfg biz.DirectoryConfig
	if err := jsonx.Unmarshal([]byte(p.ConfigJSON), &cfg); err != nil {
		return nil, err
	}
	cfg.Normalize()
	return &biz.DirectorySource{
		ID: p.ID, OrganizationID: p.OrganizationID, Kind: p.Kind, Name: p.Name,
		Config: cfg, SecretEnc: p.SecretEnc, Status: p.Status, Cursor: p.CursorValue,
		Revision: p.Revision, CreatedBy: p.CreatedBy,
		CreatedAt: p.CreatedAt.UTC(), UpdatedAt: p.UpdatedAt.UTC(), LastRunAt: p.LastRunAt,
	}, nil
}

func (r *directoryRepo) CreateSource(ctx context.Context, tx biz.Tx, s *biz.DirectorySource) (*biz.DirectorySource, error) {
	cfg, err := jsonx.Marshal(s.Config)
	if err != nil {
		return nil, err
	}
	p := &directorySourcePO{
		OrganizationID: s.OrganizationID, Kind: s.Kind, Name: s.Name,
		ConfigJSON: string(cfg), SecretEnc: s.SecretEnc, Status: s.Status,
		CursorValue: s.Cursor, Revision: 1, CreatedBy: s.CreatedBy,
		CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt,
	}
	if err := r.d.dbOr(tx).WithContext(ctx).Create(p).Error; err != nil {
		return nil, err
	}
	return directorySourceToBiz(*p)
}

func (r *directoryRepo) GetSource(ctx context.Context, tx biz.Tx, id int64) (*biz.DirectorySource, error) {
	var p directorySourcePO
	err := r.d.dbOr(tx).WithContext(ctx).Where("id = ?", id).First(&p).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, biz.ErrResourceNotFound
	}
	if err != nil {
		return nil, err
	}
	return directorySourceToBiz(p)
}

func (r *directoryRepo) ListSources(ctx context.Context, tx biz.Tx, orgID int64) ([]*biz.DirectorySource, error) {
	var rows []directorySourcePO
	if err := r.d.dbOr(tx).WithContext(ctx).
		Where("organization_id = ?", orgID).Order("id DESC").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]*biz.DirectorySource, 0, len(rows))
	for _, p := range rows {
		s, err := directorySourceToBiz(p)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// DueSources returns active sources whose interval has elapsed, or that never
// ran. A NULL last_run_at sorts first in MySQL and SQLite, so a newly created
// source is picked up on the next tick.
func (r *directoryRepo) DueSources(ctx context.Context, tx biz.Tx, now time.Time, limit int) ([]*biz.DirectorySource, error) {
	db := r.d.dbOr(tx).WithContext(ctx)
	rows, err := db.Table("directory_sources AS s").Select("s.*").
		Joins("JOIN organizations o ON o.id = s.organization_id AND o.status = ?", biz.OrgStatusActive).
		Where("s.status = ? AND (s.last_run_at IS NULL OR s.last_run_at <= ?) AND (s.lease_until IS NULL OR s.lease_until <= ?)", biz.DirectoryStatusActive, now.Add(-30*time.Second), now).
		Order("s.last_run_at ASC, s.id ASC").Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*biz.DirectorySource
	for len(out) < limit && rows.Next() {
		var p directorySourcePO
		if err := db.ScanRows(rows, &p); err != nil {
			return nil, err
		}
		s, err := directorySourceToBiz(p)
		if err != nil {
			continue
		}
		interval := time.Duration(s.Config.Interval) * time.Second
		if interval <= 0 {
			interval = 5 * time.Minute
		}
		if s.LastRunAt != nil && now.Sub(s.LastRunAt.UTC()) < interval {
			continue
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (r *directoryRepo) UpdateSource(ctx context.Context, tx biz.Tx, s *biz.DirectorySource, expected uint64, resetCursor bool) (*biz.DirectorySource, error) {
	cfg, err := jsonx.Marshal(s.Config)
	if err != nil {
		return nil, err
	}
	values := map[string]any{
		"config_json": string(cfg), "secret_enc": s.SecretEnc, "status": s.Status,
		"updated_at": s.UpdatedAt, "revision": expected + 1,
	}
	if resetCursor {
		values["cursor_value"] = ""
	}
	res := r.d.dbOr(tx).WithContext(ctx).Model(&directorySourcePO{}).
		Where("id = ? AND revision = ? AND (lease_until IS NULL OR lease_until <= ?)", s.ID, expected, time.Now().UTC()).Updates(values)
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected == 0 {
		current, err := r.GetSource(ctx, tx, s.ID)
		if err != nil {
			return nil, err
		}
		if current.Revision == expected {
			return nil, biz.ErrDirectoryBusy
		}
		return nil, biz.ConflictRevision(current.Revision)
	}
	return r.GetSource(ctx, tx, s.ID)
}

const directoryLeaseTTL = 2 * time.Minute

func (r *directoryRepo) Claim(ctx context.Context, s *biz.DirectorySource, lease string, now time.Time) error {
	db := r.d.db.WithContext(ctx).Model(&directorySourcePO{}).
		Where("id = ? AND revision = ? AND (lease_until IS NULL OR lease_until <= ?)", s.ID, s.Revision, now)
	if s.LastRunAt == nil {
		db = db.Where("last_run_at IS NULL")
	} else {
		db = db.Where("last_run_at = ?", *s.LastRunAt)
	}
	res := db.UpdateColumns(map[string]any{"lease_id": lease, "lease_until": now.Add(directoryLeaseTTL)})
	if res.Error != nil {
		return biz.ErrDependency
	}
	if res.RowsAffected != 1 {
		return biz.ErrDirectoryBusy
	}
	return nil
}

// Lock the lease together with each write, renewing while processing long snapshots.
func (r *directoryRepo) CheckLease(ctx context.Context, tx biz.Tx, id int64, lease string) error {
	now := time.Now().UTC()
	db := r.d.dbOr(tx).WithContext(ctx)
	var row directorySourcePO
	err := db.Select("lease_until").Clauses(clause.Locking{Strength: "UPDATE"}).
		Where("id=? AND lease_id=? AND lease_until>?", id, lease, now).First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return biz.ErrDirectoryBusy
	}
	if err != nil {
		return biz.ErrDependency
	}
	if row.LeaseUntil.Sub(now) < directoryLeaseTTL/2 {
		return db.Model(&directorySourcePO{}).Where("id = ? AND lease_id = ?", id, lease).UpdateColumn("lease_until", now.Add(directoryLeaseTTL)).Error
	}
	return nil
}
func (r *directoryRepo) Release(ctx context.Context, id int64, lease string) error {
	return r.d.db.WithContext(ctx).Model(&directorySourcePO{}).Where("id=? AND lease_id=?", id, lease).
		UpdateColumns(map[string]any{"lease_id": "", "lease_until": nil}).Error
}

func directoryRunToBiz(p directoryRunPO) (*biz.DirectoryRun, error) {
	out := &biz.DirectoryRun{
		ID: p.ID, SourceID: p.SourceID, OrganizationID: p.OrganizationID,
		Mode: p.Mode, Status: p.Status, StartedAt: p.StartedAt.UTC(), FinishedAt: p.FinishedAt,
		Fetched: p.Fetched, Created: p.CreatedCount, Updated: p.UpdatedCount,
		Disabled: p.DisabledCount, Unchanged: p.UnchangedCount, Failed: p.FailedCount,
		CursorBefore: p.CursorBefore, CursorAfter: p.CursorAfter, ErrorText: p.ErrorText,
	}
	if p.ReportJSON != "" {
		if err := jsonx.Unmarshal([]byte(p.ReportJSON), &out.Report); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (r *directoryRepo) CreateRun(ctx context.Context, tx biz.Tx, run *biz.DirectoryRun) (*biz.DirectoryRun, error) {
	// The caller holds the source lease. Repair a run interrupted before its final commit.
	db := r.d.tenantOr(ctx, tx).WithContext(ctx)
	if err := db.Model(&directoryRunPO{}).Where("source_id=? AND organization_id=? AND status=?", run.SourceID, run.OrganizationID, "running").
		Updates(map[string]any{"status": "failed", "finished_at": run.StartedAt, "cursor_after": gorm.Expr("cursor_before"), "error_text": "previous synchronization interrupted"}).Error; err != nil {
		return nil, err
	}
	p := &directoryRunPO{
		SourceID: run.SourceID, OrganizationID: run.OrganizationID,
		Mode: run.Mode, Status: run.Status, StartedAt: run.StartedAt,
		CursorBefore: run.CursorBefore,
	}
	if err := r.d.tenantOr(ctx, tx).WithContext(ctx).Create(p).Error; err != nil {
		return nil, err
	}
	return directoryRunToBiz(*p)
}

func (r *directoryRepo) FinishAttempt(ctx context.Context, source *biz.DirectorySource, lease string, run *biz.DirectoryRun) error {
	finish := func(db *gorm.DB, table string) error {
		return db.Transaction(func(tx *gorm.DB) error {
			if err := r.CheckLease(ctx, tx, source.ID, lease); err != nil {
				return err
			}
			if run.Mode != biz.DirectoryModeDryRun {
				res := tx.Model(&directorySourcePO{}).Where("id=? AND revision=? AND lease_id=?", source.ID, source.Revision, lease).
					UpdateColumns(map[string]any{"cursor_value": run.CursorAfter, "last_run_at": run.StartedAt})
				if res.Error != nil {
					return res.Error
				}
				if res.RowsAffected != 1 {
					return biz.ConflictRevision(source.Revision)
				}
			}
			return finishRun(tx.Table(table), run)
		})
	}
	return r.d.withTenantTables(ctx, source.OrganizationID, func(db *gorm.DB, prefix string) error {
		return finish(db, prefix+"directory_sync_runs")
	})
}

func finishRun(db *gorm.DB, run *biz.DirectoryRun) error {
	report, err := jsonx.Marshal(run.Report)
	if err != nil {
		return err
	}
	res := db.Where("status = ? AND id = ? AND source_id = ? AND organization_id = ?", "running", run.ID, run.SourceID, run.OrganizationID).Updates(map[string]any{
		"status": run.Status, "finished_at": run.FinishedAt,
		"fetched": run.Fetched, "created_count": run.Created, "updated_count": run.Updated,
		"disabled_count": run.Disabled, "unchanged_count": run.Unchanged, "failed_count": run.Failed,
		"cursor_before": run.CursorBefore, "cursor_after": run.CursorAfter,
		"report_json": string(report), "error_text": run.ErrorText,
	})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return biz.ErrResourceNotFound
	}
	return nil
}

func (r *directoryRepo) ListRuns(ctx context.Context, tx biz.Tx, sourceID int64, limit int) ([]*biz.DirectoryRun, error) {
	var rows []directoryRunPO
	if err := r.d.tenantOr(ctx, tx).WithContext(ctx).
		Where("source_id = ?", sourceID).Order("id DESC").Limit(limit).Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]*biz.DirectoryRun, 0, len(rows))
	for _, p := range rows {
		run, err := directoryRunToBiz(p)
		if err != nil {
			return nil, err
		}
		out = append(out, run)
	}
	return out, nil
}

func (r *directoryRepo) GetObject(ctx context.Context, tx biz.Tx, sourceID int64, externalID string) (*biz.DirectoryObject, error) {
	var p directoryObjectPO
	err := r.d.tenantOr(ctx, tx).WithContext(ctx).
		Where("source_id = ? AND external_id = ?", sourceID, externalID).First(&p).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, biz.ErrResourceNotFound
	}
	if err != nil {
		return nil, err
	}
	return &biz.DirectoryObject{
		ID: p.ID, SourceID: p.SourceID, OrganizationID: p.OrganizationID,
		ExternalID: p.ExternalID, LocalID: p.LocalID,
		LastSeenAt: p.LastSeenAt.UTC(), Revision: p.Revision,
	}, nil
}

func (r *directoryRepo) UpsertObject(ctx context.Context, tx biz.Tx, o *biz.DirectoryObject) error {
	return r.d.tenantOr(ctx, tx).WithContext(ctx).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "source_id"}, {Name: "external_id"}},
		DoUpdates: clause.Assignments(map[string]any{
			"local_id": o.LocalID, "last_seen_at": o.LastSeenAt, "revision": gorm.Expr("revision + 1"),
		}),
	}).Create(&directoryObjectPO{
		SourceID: o.SourceID, OrganizationID: o.OrganizationID,
		ExternalID: o.ExternalID, LocalID: o.LocalID, LastSeenAt: o.LastSeenAt, Revision: 1,
	}).Error
}

func (r *directoryRepo) ListObjects(ctx context.Context, tx biz.Tx, sourceID int64) ([]*biz.DirectoryObject, error) {
	var rows []directoryObjectPO
	if err := r.d.tenantOr(ctx, tx).WithContext(ctx).
		Where("source_id = ?", sourceID).Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]*biz.DirectoryObject, 0, len(rows))
	for _, p := range rows {
		out = append(out, &biz.DirectoryObject{
			ID: p.ID, SourceID: p.SourceID, OrganizationID: p.OrganizationID,
			ExternalID: p.ExternalID, LocalID: p.LocalID,
			LastSeenAt: p.LastSeenAt.UTC(), Revision: p.Revision,
		})
	}
	return out, nil
}

func (r *directoryRepo) DeleteObject(ctx context.Context, tx biz.Tx, sourceID int64, externalID string) error {
	return r.d.tenantOr(ctx, tx).WithContext(ctx).
		Where("source_id = ? AND external_id = ?", sourceID, externalID).
		Delete(&directoryObjectPO{}).Error
}
