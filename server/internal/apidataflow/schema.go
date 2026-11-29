package apidataflow

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"sync"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/jiuzhang-waf/server/internal/apm"
)

// wdspSchemaStatements 与 deployment/apm/clickhouse/004_api_observations.sql、
// 005_data_flow_contributions.sql 与 006_network_boundary.sql 保持一致，
// 每条语句均为幂等 DDL，供 ClickHouse 存量卷或新建实例按需自愈初始化。
var wdspSchemaStatements = []string{
	`CREATE DATABASE IF NOT EXISTS wdsp`,
	`CREATE TABLE IF NOT EXISTS wdsp.api_observations (
    agent_id UUID CODEC(ZSTD(1)),
    event_id String CODEC(ZSTD(1)),
    application_id Nullable(UUID) CODEC(ZSTD(1)),
    application_binding_id Nullable(UUID) CODEC(ZSTD(1)),
    binding_version Nullable(Int64) CODEC(ZSTD(1)),
    occurred_at DateTime64(6, 'UTC') CODEC(Delta, ZSTD(1)),
    received_at DateTime64(6, 'UTC') CODEC(Delta, ZSTD(1)),
    source_type LowCardinality(String) CODEC(ZSTD(1)),
    language LowCardinality(String) CODEC(ZSTD(1)),
    framework LowCardinality(String) CODEC(ZSTD(1)),
    agent_version String CODEC(ZSTD(1)),
    source_epoch Int64 CODEC(ZSTD(1)),
    service_name String CODEC(ZSTD(1)),
    service_instance_id String CODEC(ZSTD(1)),
    service_version String CODEC(ZSTD(1)),
    environment LowCardinality(String) CODEC(ZSTD(1)),
    namespace String CODEC(ZSTD(1)),
    cluster String CODEC(ZSTD(1)),
    trace_id FixedString(32) CODEC(ZSTD(1)),
    span_id FixedString(16) CODEC(ZSTD(1)),
    parent_span_id FixedString(16) CODEC(ZSTD(1)),
    direction LowCardinality(String) CODEC(ZSTD(1)),
    method LowCardinality(String) CODEC(ZSTD(1)),
    scheme LowCardinality(String) CODEC(ZSTD(1)),
    host String CODEC(ZSTD(1)),
    route String CODEC(ZSTD(1)),
    path_template String CODEC(ZSTD(1)),
    status UInt16 CODEC(ZSTD(1)),
    latency_ms UInt32 CODEC(ZSTD(1)),
    request_content_type String CODEC(ZSTD(1)),
    response_content_type String CODEC(ZSTD(1)),
    peer_service String CODEC(ZSTD(1)),
    peer_address String CODEC(ZSTD(1)),
    client_address String CODEC(ZSTD(1)),
    client_address_source LowCardinality(String) CODEC(ZSTD(1)),
    server_address String CODEC(ZSTD(1)),
    messaging_system LowCardinality(String) CODEC(ZSTD(1)),
    messaging_destination String CODEC(ZSTD(1)),
    quality_json String CODEC(ZSTD(1)),
    ingested_at DateTime64(6, 'UTC') DEFAULT now64(6) CODEC(Delta, ZSTD(1)),
    INDEX idx_trace_id trace_id TYPE bloom_filter(0.001) GRANULARITY 1,
    INDEX idx_occurred_at occurred_at TYPE minmax GRANULARITY 1,
    INDEX idx_application_id application_id TYPE set(100) GRANULARITY 1
) ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toDate(occurred_at)
ORDER BY (agent_id, event_id)
TTL occurred_at + toIntervalDay(14)
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1`,
	`CREATE TABLE IF NOT EXISTS wdsp.api_field_observations (
    agent_id UUID CODEC(ZSTD(1)),
    event_id String CODEC(ZSTD(1)),
    occurred_at DateTime64(6, 'UTC') CODEC(Delta, ZSTD(1)),
    side LowCardinality(String) CODEC(ZSTD(1)),
    location LowCardinality(String) CODEC(ZSTD(1)),
    field_path String CODEC(ZSTD(1)),
    data_type LowCardinality(String) CODEC(ZSTD(1)),
    level LowCardinality(String) CODEC(ZSTD(1)),
    value_hmac String CODEC(ZSTD(1)),
    hmac_key_id String CODEC(ZSTD(1)),
    value_present Bool CODEC(ZSTD(1)),
    truncated Bool CODEC(ZSTD(1)),
    ingested_at DateTime64(6, 'UTC') DEFAULT now64(6) CODEC(Delta, ZSTD(1)),
    INDEX idx_occurred_at occurred_at TYPE minmax GRANULARITY 1
) ENGINE = ReplacingMergeTree(ingested_at)
PARTITION BY toDate(occurred_at)
ORDER BY (agent_id, event_id, side, location, field_path, data_type, hmac_key_id, value_hmac)
TTL occurred_at + toIntervalDay(14)
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1`,
	`CREATE TABLE IF NOT EXISTS wdsp.api_observation_dlq (
    agent_id String CODEC(ZSTD(1)),
    event_id String CODEC(ZSTD(1)),
    topic String CODEC(ZSTD(1)),
    partition_id Int32 CODEC(ZSTD(1)),
    offset_id Int64 CODEC(ZSTD(1)),
    payload String CODEC(ZSTD(1)),
    error_category LowCardinality(String) CODEC(ZSTD(1)),
    error_message String CODEC(ZSTD(1)),
    retry_count UInt32 CODEC(ZSTD(1)),
    created_at DateTime64(6, 'UTC') DEFAULT now64(6) CODEC(Delta, ZSTD(1)),
    INDEX idx_created_at created_at TYPE minmax GRANULARITY 1
) ENGINE = MergeTree
PARTITION BY toDate(created_at)
ORDER BY (event_id, created_at)
TTL created_at + toIntervalDay(7)
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1`,
	`ALTER TABLE wdsp.api_observations ADD COLUMN IF NOT EXISTS peer_address String CODEC(ZSTD(1)) AFTER peer_service`,
	`CREATE TABLE IF NOT EXISTS wdsp.data_flow_contributions (
    agent_id UUID CODEC(ZSTD(1)),
    event_id String CODEC(ZSTD(1)),
    edge_id FixedString(64) CODEC(ZSTD(1)),
    occurred_at DateTime64(6, 'UTC') CODEC(Delta, ZSTD(1)),
    received_at DateTime64(6, 'UTC') DEFAULT now64(6) CODEC(Delta, ZSTD(1)),
    application_id Nullable(UUID) CODEC(ZSTD(1)),
    source_node String CODEC(ZSTD(1)),
    source_type LowCardinality(String) CODEC(ZSTD(1)),
    target_node String CODEC(ZSTD(1)),
    target_type LowCardinality(String) CODEC(ZSTD(1)),
    protocol LowCardinality(String) CODEC(ZSTD(1)),
    method LowCardinality(String) CODEC(ZSTD(1)),
    path_template String CODEC(ZSTD(1)),
    status UInt16 CODEC(ZSTD(1)),
    latency_ms UInt32 CODEC(ZSTD(1)),
    error UInt8 CODEC(ZSTD(1)),
    count_weight UInt64 CODEC(ZSTD(1)),
    data_types_json String CODEC(ZSTD(1)),
    field_evidence_json String CODEC(ZSTD(1)),
    evidence_type LowCardinality(String) CODEC(ZSTD(1)),
    confidence Float32 CODEC(ZSTD(1)),
    trace_id FixedString(32) CODEC(ZSTD(1)),
    span_id FixedString(16) CODEC(ZSTD(1)),
    peer_address String CODEC(ZSTD(1)),
    client_address String CODEC(ZSTD(1)),
    client_address_source LowCardinality(String) CODEC(ZSTD(1)),
    server_address String CODEC(ZSTD(1)),
    source_zone LowCardinality(String) CODEC(ZSTD(1)),
    target_zone LowCardinality(String) CODEC(ZSTD(1)),
    boundary_type LowCardinality(String) CODEC(ZSTD(1)),
    boundary_evidence LowCardinality(String) CODEC(ZSTD(1)),
    INDEX idx_occurred_at occurred_at TYPE minmax GRANULARITY 1,
    INDEX idx_edge_id edge_id TYPE bloom_filter(0.001) GRANULARITY 1,
    INDEX idx_application_id application_id TYPE set(100) GRANULARITY 1,
    INDEX idx_trace_id trace_id TYPE bloom_filter(0.001) GRANULARITY 1
) ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toDate(occurred_at)
ORDER BY (agent_id, event_id, edge_id)
TTL occurred_at + toIntervalDay(30)
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1`,
	`ALTER TABLE wdsp.api_observations ADD COLUMN IF NOT EXISTS client_address String CODEC(ZSTD(1)) AFTER peer_address`,
	`ALTER TABLE wdsp.api_observations ADD COLUMN IF NOT EXISTS client_address_source LowCardinality(String) CODEC(ZSTD(1)) AFTER client_address`,
	`ALTER TABLE wdsp.api_observations ADD COLUMN IF NOT EXISTS server_address String CODEC(ZSTD(1)) AFTER client_address_source`,
	`ALTER TABLE wdsp.data_flow_contributions ADD COLUMN IF NOT EXISTS peer_address String CODEC(ZSTD(1)) AFTER span_id`,
	`ALTER TABLE wdsp.data_flow_contributions ADD COLUMN IF NOT EXISTS client_address String CODEC(ZSTD(1)) AFTER peer_address`,
	`ALTER TABLE wdsp.data_flow_contributions ADD COLUMN IF NOT EXISTS client_address_source LowCardinality(String) CODEC(ZSTD(1)) AFTER client_address`,
	`ALTER TABLE wdsp.data_flow_contributions ADD COLUMN IF NOT EXISTS server_address String CODEC(ZSTD(1)) AFTER client_address_source`,
	`ALTER TABLE wdsp.data_flow_contributions ADD COLUMN IF NOT EXISTS source_zone LowCardinality(String) CODEC(ZSTD(1)) AFTER server_address`,
	`ALTER TABLE wdsp.data_flow_contributions ADD COLUMN IF NOT EXISTS target_zone LowCardinality(String) CODEC(ZSTD(1)) AFTER source_zone`,
	`ALTER TABLE wdsp.data_flow_contributions ADD COLUMN IF NOT EXISTS boundary_type LowCardinality(String) CODEC(ZSTD(1)) AFTER target_zone`,
	`ALTER TABLE wdsp.data_flow_contributions ADD COLUMN IF NOT EXISTS boundary_evidence LowCardinality(String) CODEC(ZSTD(1)) AFTER boundary_type`,
}

// EnsureWDSPSchema 幂等初始化或补齐 ClickHouse wdsp 库表与边界列（004/005/006）。
func EnsureWDSPSchema(ctx context.Context, executor chExecutor) error {
	if executor == nil {
		return nil
	}
	execCtx := withCHQuerySettings(ctx)
	for _, stmt := range wdspSchemaStatements {
		if err := executor.Exec(execCtx, stmt); err != nil {
			return fmt.Errorf("ensure wdsp schema: %w", err)
		}
	}
	return nil
}

type schemaEnsureState struct {
	mu             sync.Mutex
	ensuredQuerier apm.CHQuerier
	ensured        bool
	accessDenied   bool
	lastErr        error
}

func (st *schemaEnsureState) ensureOnce(ctx context.Context, q apm.CHQuerier, forceRetry bool) error {
	if st == nil || q == nil {
		return nil
	}
	exec, ok := q.(chExecutor)
	if !ok {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.ensured && sameQuerierInstance(st.ensuredQuerier, q) {
		if st.accessDenied {
			return st.lastErr
		}
		if !forceRetry {
			return nil
		}
	}
	err := EnsureWDSPSchema(ctx, exec)
	if err != nil {
		if isCHAccessDeniedError(err) {
			st.ensuredQuerier = q
			st.ensured = true
			st.accessDenied = true
			st.lastErr = err
			slog.Warn("ClickHouse wdsp schema 自动初始化缺少 DDL 权限，将尝试查询既有表", "error", err)
		}
		return err
	}
	st.ensuredQuerier = q
	st.ensured = true
	st.accessDenied = false
	st.lastErr = nil
	return nil
}

func sameQuerierInstance(a, b apm.CHQuerier) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	ta, tb := reflect.TypeOf(a), reflect.TypeOf(b)
	if ta != tb || !ta.Comparable() {
		return false
	}
	return a == b
}

func isCHAccessDeniedError(err error) bool {
	if err == nil {
		return false
	}
	var chExc *clickhouse.Exception
	if errors.As(err, &chExc) && chExc.Code == 497 {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "access_denied") ||
		strings.Contains(lower, "not enough privileges") ||
		strings.Contains(lower, "access denied")
}

func isCHSchemaMissingError(err error) bool {
	if err == nil {
		return false
	}
	var chExc *clickhouse.Exception
	if errors.As(err, &chExc) {
		switch chExc.Code {
		case 16, 47, 60, 81:
			return true
		}
	}
	lower := strings.ToLower(err.Error())
	for _, needle := range []string{
		"unknown_table", "unknown_database", "unknown_column",
		"no_such_column_in_table", "missing columns",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	if strings.Contains(lower, "does not exist") || strings.Contains(lower, "doesn't exist") {
		return strings.Contains(lower, "table") ||
			strings.Contains(lower, "database") ||
			strings.Contains(lower, "column") ||
			strings.Contains(lower, "wdsp.")
	}
	return false
}
