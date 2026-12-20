// Command retention runs the personal-data cleanup job. It is dry-run by
// default and requires two explicit confirmations before writing anything,
// because anonymization is irreversible.
package main

import (
	"context"
	"flag"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/mengbin92/user-center/internal/biz"
	"github.com/mengbin92/user-center/internal/config"
	"github.com/mengbin92/user-center/internal/data"
	"github.com/mengbin92/user-center/internal/wiring"
	"github.com/mengbin92/user-center/pkg/jsonx"
)

const acknowledgePhrase = "I_HAVE_BACKED_UP"

func validateOptions(days, limit int) error {
	if days <= 0 || days > int(time.Duration(math.MaxInt64)/(24*time.Hour)) {
		return fmt.Errorf("invalid retention period")
	}
	if limit < 1 || limit > 1000 {
		return fmt.Errorf("limit must be between 1 and 1000")
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	defaultDays := biz.DefaultRetentionDays
	if value, set := os.LookupEnv("RETENTION_DAYS"); set {
		n, err := strconv.Atoi(value)
		if err != nil || validateOptions(n, 1) != nil {
			return fmt.Errorf("invalid RETENTION_DAYS")
		}
		defaultDays = n
	}
	oidc := flag.Bool("expired-oidc", false, "only remove OIDC records past the post-expiry retention period")
	exports := flag.Bool("expired-exports", false, "only remove expired export files, keeping their job records")
	confPath := flag.String("config", "configs/config.yaml", "bootstrap config path")
	apply := flag.Bool("apply", false, "actually anonymize (default is dry-run)")
	ack := flag.String("acknowledge", "", "type "+acknowledgePhrase+" to confirm a backup exists")
	days := flag.Int("retention-days", defaultDays, "retention period after archival")
	limit := flag.Int("limit", 100, "max accounts per run")
	holdUser := flag.String("hold-user", "", "add a legal hold for this user id")
	holdReason := flag.String("hold-reason", "", "reason for the legal hold")
	releaseUser := flag.String("release-user", "", "release the legal hold for this user id")
	releaseReason := flag.String("release-reason", "", "reason for releasing the hold")
	flag.Parse()
	if err := validateOptions(*days, *limit); err != nil {
		return err
	}
	if flag.NArg() != 0 || *oidc && *exports || *holdUser != "" && *releaseUser != "" || (*holdUser != "" || *releaseUser != "") && (*exports || *oidc || *apply) {
		return fmt.Errorf("conflicting retention operations or extra arguments")
	}

	log, _ := zap.NewProduction()
	defer func() { _ = log.Sync() }()

	if *apply && *ack != acknowledgePhrase {
		return fmt.Errorf("backup acknowledgement required before applying retention")
	}
	bootstrap, err := config.Load(*confPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	dataConf := wiring.ProvideData(bootstrap)
	dataConf.Redis = nil
	sec := wiring.ProvideSecurity(bootstrap)
	d, cleanup, err := data.NewData(dataConf, sec, log)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer cleanup()
	ctx := biz.WithRequestID(context.Background(), uuid.NewString())
	uc := biz.NewRetentionUsecase(wiring.BuildServices(d, bootstrap), data.NewRetentionRepo(d))

	if *oidc {
		report, err := uc.CleanOIDC(ctx, biz.RetentionOptions{DryRun: !*apply, RetentionDays: *days, Limit: *limit})
		if err != nil {
			return err
		}
		return printReport(report, 0)
	}
	if *exports {
		report, err := uc.CleanExports(ctx, *limit, !*apply)
		if err != nil {
			return err
		}
		return printReport(report, report.Failed)
	}
	if *holdUser != "" {
		id, err := biz.ParseID(*holdUser, "hold-user")
		if err != nil {
			return fmt.Errorf("invalid hold user: %w", err)
		}
		if err := uc.Hold(ctx, id, strings.TrimSpace(*holdReason)); err != nil {
			return fmt.Errorf("add legal hold: %w", err)
		}
		fmt.Printf("legal hold added for user %d\n", id)
		return nil
	}
	if *releaseUser != "" {
		id, err := biz.ParseID(*releaseUser, "release-user")
		if err != nil {
			return fmt.Errorf("invalid release user: %w", err)
		}
		if err := uc.Release(ctx, id, strings.TrimSpace(*releaseReason)); err != nil {
			return fmt.Errorf("release legal hold: %w", err)
		}
		fmt.Printf("legal hold released for user %d\n", id)
		return nil
	}

	report, err := uc.Run(ctx, biz.RetentionOptions{
		DryRun: !*apply, RetentionDays: *days, Limit: *limit,
	})
	if err != nil {
		return fmt.Errorf("retention run: %w", err)
	}
	return printReport(report, report.Failed)
}

func printReport(report any, failed int) error {
	if err := jsonx.NewEncoder(os.Stdout).Encode(report); err != nil {
		return err
	}
	if failed > 0 {
		return fmt.Errorf("retention failures: %d", failed)
	}
	return nil
}
