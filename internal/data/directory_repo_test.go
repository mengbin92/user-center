package data

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/mengbin92/user-center/internal/biz"
	"github.com/mengbin92/user-center/internal/conf"
)

func TestDirectoryDueSourcesLimitsAfterIntervalFiltering(t *testing.T) {
	d := testData(t)
	organizations := NewOrganizationRepo(d)
	directory := NewDirectoryRepo(d)
	ctx := t.Context()
	now := time.Now().UTC()
	org, err := organizations.CreateOrganization(ctx, nil, &biz.Organization{Code: "directory-test", Name: "Directory"})
	require.NoError(t, err)

	create := func(name string, interval int, lastRun time.Time) int64 {
		t.Helper()
		source, err := directory.CreateSource(ctx, nil, &biz.DirectorySource{
			OrganizationID: org.ID, Name: name, Kind: biz.DirectoryKindJSONFeed,
			Config: biz.DirectoryConfig{Interval: interval}, Status: biz.DirectoryStatusActive,
		})
		require.NoError(t, err)
		require.NoError(t, d.DB().Model(&directorySourcePO{}).Where("id=?", source.ID).Update("last_run_at", lastRun).Error)
		return source.ID
	}
	create("first-but-not-due", 600, now.Add(-5*time.Minute))
	wantID := create("second-and-due", 30, now.Add(-time.Minute))

	due, err := directory.DueSources(ctx, nil, now, 1)
	require.NoError(t, err)
	require.Len(t, due, 1)
	require.Equal(t, wantID, due[0].ID)
}

func TestDirectoryLease(t *testing.T) { exerciseDirectoryLease(t, testData(t)) }

func TestMySQLDirectoryLease(t *testing.T) {
	dsn := os.Getenv("USER_CENTER_MYSQL_TEST_DSN")
	if dsn == "" {
		t.Skip("requires isolated MySQL")
	}
	key := IDs{}.NewID()
	d, cleanup, err := NewData(&conf.Data{Database: &conf.Database{Driver: "mysql", Source: dsn}}, &conf.Security{SessionSecret: key, CsrfSecret: key, MfaEncryptionKey: key}, zap.NewNop())
	require.NoError(t, err)
	t.Cleanup(cleanup)
	exerciseDirectoryLease(t, d)
}

func exerciseDirectoryLease(t *testing.T, d *Data) {
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Millisecond)
	a, b := NewDirectoryRepo(d), NewDirectoryRepo(d)
	src, err := a.CreateSource(ctx, nil, &biz.DirectorySource{OrganizationID: 11, Name: IDs{}.NewID(), Kind: biz.DirectoryKindJSONFeed, Status: biz.DirectoryStatusActive, Revision: 1, CreatedAt: now, UpdatedAt: now})
	require.NoError(t, err)
	require.NoError(t, a.Claim(ctx, src, "a", now))
	require.ErrorIs(t, b.Claim(ctx, src, "b", now), biz.ErrDirectoryBusy)
	_, err = b.UpdateSource(ctx, nil, src, src.Revision, false)
	require.ErrorIs(t, err, biz.ErrDirectoryBusy)
	require.NoError(t, b.Claim(ctx, src, "b", now.Add(3*time.Minute)))
	require.NoError(t, a.Release(ctx, src.ID, "a"))
	check := func(owner string) error {
		return d.InTx(ctx, func(ctx context.Context, tx biz.Tx) error { return a.CheckLease(ctx, tx, src.ID, owner) })
	}
	require.ErrorIs(t, check("a"), biz.ErrDirectoryBusy)
	require.NoError(t, check("b"))
	run, err := b.CreateRun(ctx, nil, &biz.DirectoryRun{SourceID: src.ID, OrganizationID: 11, Mode: biz.DirectoryModeDelta, StartedAt: now, Status: "running"})
	require.NoError(t, err)
	run.CursorAfter = "next"
	run.Status = "succeeded"
	run.FinishedAt = &now
	require.ErrorIs(t, a.FinishAttempt(ctx, src, "a", run), biz.ErrDirectoryBusy)
	require.NoError(t, b.FinishAttempt(ctx, src, "b", run))
	require.NoError(t, b.Release(ctx, src.ID, "b"))
	require.ErrorIs(t, a.Claim(ctx, src, "late", now), biz.ErrDirectoryBusy)
	current, err := a.GetSource(ctx, nil, src.ID)
	require.NoError(t, err)
	require.Equal(t, "next", current.Cursor)
	require.NoError(t, a.Claim(ctx, current, "again", now))
}
