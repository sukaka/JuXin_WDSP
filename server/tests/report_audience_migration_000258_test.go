package tests

import (
	"context"
	"os"
	"testing"
)

func TestReportAudienceMigration000258Replay(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()

	countCols := func() int {
		return s8Count(t, env, `SELECT count(*) FROM information_schema.columns
			WHERE (table_name = 'report_jobs' OR table_name = 'report_schedules')
			  AND column_name IN ('audience', 'industry_profile')`)
	}
	if got := countCols(); got != 4 {
		t.Fatalf("report audience/industry columns=%d want 4", got)
	}

	upRaw, err := os.ReadFile("../migrations/000258_report_audience_industry.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := env.db.Exec(ctx, string(upRaw)); err != nil {
			t.Fatalf("replay up #%d: %v", i+1, err)
		}
	}

	downRaw, err := os.ReadFile("../migrations/000258_report_audience_industry.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.db.Exec(ctx, string(downRaw)); err != nil {
		t.Fatalf("down: %v", err)
	}
	if got := countCols(); got != 0 {
		t.Fatalf("after down columns=%d want 0", got)
	}

	if _, err := env.db.Exec(ctx, string(upRaw)); err != nil {
		t.Fatalf("re-up: %v", err)
	}
	if got := countCols(); got != 4 {
		t.Fatalf("after re-up columns=%d want 4", got)
	}
}
