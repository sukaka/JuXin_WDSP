package tests

import (
	"context"
	"os"
	"testing"
)

func TestEvalSetLocalizeMigration000259Replay(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()

	nameOf := func(code string) string {
		t.Helper()
		var name string
		if err := env.db.QueryRow(ctx, `SELECT name FROM ai_evaluation_sets WHERE code=$1`, code).Scan(&name); err != nil {
			t.Fatalf("query %s: %v", code, err)
		}
		return name
	}

	if got := nameOf("eval_prompt_injection"); got != "提示词注入防护集" {
		t.Fatalf("after migrate up eval_prompt_injection=%q want 提示词注入防护集", got)
	}
	if got := nameOf("eval_what_if"); got != "策略变更模拟集" {
		t.Fatalf("after migrate up eval_what_if=%q want 策略变更模拟集", got)
	}

	var leftover int
	if err := env.db.QueryRow(ctx,
		`SELECT count(*) FROM ai_evaluation_sets WHERE name ILIKE '%Prompt Injection%' OR name ILIKE '%What-If%'`).Scan(&leftover); err != nil {
		t.Fatalf("query leftover unlocalized names: %v", err)
	}
	if leftover != 0 {
		t.Fatalf("expected 0 rows containing Prompt Injection or What-If after 000259 up, got %d", leftover)
	}

	upRaw, err := os.ReadFile("../migrations/000259_localize_eval_set_names.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := env.db.Exec(ctx, string(upRaw)); err != nil {
			t.Fatalf("replay up #%d: %v", i+1, err)
		}
	}

	// 验证管理员手工修改过的评估集名称在重放 000259 up 时不会被覆盖
	if _, err := env.db.Exec(ctx, `UPDATE ai_evaluation_sets SET name='自定义策略变更集' WHERE code='eval_what_if'`); err != nil {
		t.Fatalf("set custom name: %v", err)
	}
	if _, err := env.db.Exec(ctx, string(upRaw)); err != nil {
		t.Fatalf("replay up with custom name: %v", err)
	}
	if got := nameOf("eval_what_if"); got != "自定义策略变更集" {
		t.Fatalf("custom admin name overwritten on replay: got %q want 自定义策略变更集", got)
	}
	if _, err := env.db.Exec(ctx, `UPDATE ai_evaluation_sets SET name='策略变更模拟集' WHERE code='eval_what_if'`); err != nil {
		t.Fatalf("restore localized name: %v", err)
	}

	downRaw, err := os.ReadFile("../migrations/000259_localize_eval_set_names.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.db.Exec(ctx, string(downRaw)); err != nil {
		t.Fatalf("down: %v", err)
	}
	if got := nameOf("eval_prompt_injection"); got != "Prompt Injection防护集" {
		t.Fatalf("after down eval_prompt_injection=%q want Prompt Injection防护集", got)
	}
	if got := nameOf("eval_what_if"); got != "What-If模拟集" {
		t.Fatalf("after down eval_what_if=%q want What-If模拟集", got)
	}

	if _, err := env.db.Exec(ctx, string(upRaw)); err != nil {
		t.Fatalf("re-up: %v", err)
	}
	if got := nameOf("eval_prompt_injection"); got != "提示词注入防护集" {
		t.Fatalf("after re-up eval_prompt_injection=%q want 提示词注入防护集", got)
	}
	if got := nameOf("eval_what_if"); got != "策略变更模拟集" {
		t.Fatalf("after re-up eval_what_if=%q want 策略变更模拟集", got)
	}
}
