package apidataflow

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/jiuzhang-waf/server/internal/apm"
)

type schemaFakeExecutor struct {
	execStmts []string
	execErr   error
	results   []*dataflowFakeRows
	queryErr  error
	queries   []string
}

func (f *schemaFakeExecutor) Exec(_ context.Context, query string, _ ...any) error {
	f.execStmts = append(f.execStmts, query)
	return f.execErr
}

func (f *schemaFakeExecutor) Query(_ context.Context, query string, _ ...any) (apm.CHRows, error) {
	f.queries = append(f.queries, query)
	if f.queryErr != nil {
		return nil, f.queryErr
	}
	if len(f.results) == 0 {
		return &dataflowFakeRows{}, nil
	}
	rows := f.results[0]
	f.results = f.results[1:]
	return rows, nil
}

func TestEnsureWDSPSchemaIdempotentStatements(t *testing.T) {
	if err := EnsureWDSPSchema(context.Background(), nil); err != nil {
		t.Fatalf("nil executor should be no-op, got %v", err)
	}
	exec := &schemaFakeExecutor{}
	if err := EnsureWDSPSchema(context.Background(), exec); err != nil {
		t.Fatalf("EnsureWDSPSchema failed: %v", err)
	}
	if len(exec.execStmts) != len(wdspSchemaStatements) {
		t.Fatalf("executed %d statements, want %d", len(exec.execStmts), len(wdspSchemaStatements))
	}
	joined := strings.Join(exec.execStmts, "\n")
	for _, want := range []string{
		"CREATE DATABASE IF NOT EXISTS wdsp",
		"CREATE TABLE IF NOT EXISTS wdsp.api_observations",
		"CREATE TABLE IF NOT EXISTS wdsp.api_field_observations",
		"CREATE TABLE IF NOT EXISTS wdsp.api_observation_dlq",
		"CREATE TABLE IF NOT EXISTS wdsp.data_flow_contributions",
		"ALTER TABLE wdsp.api_observations ADD COLUMN IF NOT EXISTS client_address",
		"ALTER TABLE wdsp.data_flow_contributions ADD COLUMN IF NOT EXISTS boundary_evidence",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing expected DDL fragment %q", want)
		}
	}
}

func TestEnsureWDSPSchemaAccessDeniedAndErrorClassification(t *testing.T) {
	exec := &schemaFakeExecutor{
		execErr: &clickhouse.Exception{Code: 497, Name: "ACCESS_DENIED", Message: "Not enough privileges"},
	}
	err := EnsureWDSPSchema(context.Background(), exec)
	if err == nil {
		t.Fatal("expected ACCESS_DENIED error")
	}
	if !isCHAccessDeniedError(err) {
		t.Fatalf("expected isCHAccessDeniedError(true), got false for %v", err)
	}
	if isCHSchemaMissingError(err) {
		t.Fatalf("ACCESS_DENIED must not be misclassified as schema missing")
	}

	for _, missingErr := range []error{
		&clickhouse.Exception{Code: 60, Name: "UNKNOWN_TABLE", Message: "Table wdsp.data_flow_contributions does not exist"},
		&clickhouse.Exception{Code: 81, Name: "UNKNOWN_DATABASE", Message: "Database wdsp does not exist"},
		&clickhouse.Exception{Code: 16, Name: "NO_SUCH_COLUMN_IN_TABLE", Message: "Missing columns: boundary_type"},
		&clickhouse.Exception{Code: 47, Name: "UNKNOWN_IDENTIFIER", Message: "Missing columns: 'boundary_type'"},
		errors.New("UNKNOWN_TABLE: Table wdsp.api_observations doesn't exist"),
	} {
		if !isCHSchemaMissingError(missingErr) {
			t.Errorf("expected isCHSchemaMissingError(true) for %v", missingErr)
		}
	}
}
