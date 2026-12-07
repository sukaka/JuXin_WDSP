package exceptions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	ExceptionPublishNotPublished = "NOT_PUBLISHED"
	ExceptionPublishPublishing   = "PUBLISHING"
	ExceptionPublishPublished    = "PUBLISHED"
	ExceptionPublishPartial      = "PARTIAL"
	ExceptionPublishDrift        = "DRIFT"
	ExceptionPublishUnknown      = "UNKNOWN"
)

// ExceptionPublishState 是当前配置版本、主节点实际运行配置哈希与节点回执共同推导出的例外发布状态。
type ExceptionPublishState struct {
	State             string `json:"state"`
	NodesTotal        *int   `json:"nodes_total,omitempty"`
	NodesAcknowledged *int   `json:"nodes_acknowledged,omitempty"`
}

type exceptionPublishContext struct {
	versions           map[uuid.UUID]int
	publishing         bool
	nodesTotal         int
	nodesAcknowledged  int
	configurationHash  string
	runtimeHash        string
	runtimeHashErr     error
	runtimeHashChecked bool
}

var wafExceptionMappingPattern = regexp.MustCompile(`# jiuzhang-exc-map:\s+\d+\s+([0-9a-fA-F-]{36})\s+(\d+)`)

type publishedAPIException struct {
	ExceptionID string `json:"exception_id"`
	Version     int    `json:"version"`
}

func parsePublishedExceptionVersions(configurationJSON string) (map[uuid.UUID]int, error) {
	versions := map[uuid.UUID]int{}
	record := func(rawID string, version int) error {
		id, err := uuid.Parse(rawID)
		if err != nil {
			return fmt.Errorf("invalid published exception ID %q: %w", rawID, err)
		}
		if version <= 0 {
			return fmt.Errorf("invalid published version %d for exception %s", version, id)
		}
		if previous, ok := versions[id]; ok && previous != version {
			return fmt.Errorf("conflicting published versions %d and %d for exception %s", previous, version, id)
		}
		versions[id] = version
		return nil
	}

	for _, match := range wafExceptionMappingPattern.FindAllStringSubmatch(configurationJSON, -1) {
		version, err := strconv.Atoi(match[2])
		if err != nil {
			return nil, fmt.Errorf("parse published exception version: %w", err)
		}
		if err := record(match[1], version); err != nil {
			return nil, err
		}
	}

	var root interface{}
	if err := json.Unmarshal([]byte(configurationJSON), &root); err != nil {
		return nil, fmt.Errorf("decode current gateway configuration: %w", err)
	}
	var walk func(interface{}) error
	walk = func(value interface{}) error {
		switch typed := value.(type) {
		case map[string]interface{}:
			for key, child := range typed {
				if key == "api_exceptions" {
					raw, err := json.Marshal(child)
					if err != nil {
						return fmt.Errorf("encode api_exceptions section: %w", err)
					}
					var groups map[string][]publishedAPIException
					if err := json.Unmarshal(raw, &groups); err != nil {
						return fmt.Errorf("decode api_exceptions section: %w", err)
					}
					for _, list := range groups {
						for _, item := range list {
							if err := record(item.ExceptionID, item.Version); err != nil {
								return err
							}
						}
					}
				}
				if err := walk(child); err != nil {
					return err
				}
			}
		case []interface{}:
			for _, child := range typed {
				if err := walk(child); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(root); err != nil {
		return nil, err
	}
	return versions, nil
}

func (c *exceptionPublishContext) stateFor(e *Exception) *ExceptionPublishState {
	if c.runtimeHashChecked {
		if c.runtimeHashErr != nil {
			return &ExceptionPublishState{State: ExceptionPublishUnknown}
		}
		if c.runtimeHash != c.configurationHash {
			return &ExceptionPublishState{State: ExceptionPublishDrift}
		}
	}
	version, ok := c.versions[e.ID]
	if !ok || version != e.Version {
		if c.publishing {
			return &ExceptionPublishState{State: ExceptionPublishPublishing}
		}
		return &ExceptionPublishState{State: ExceptionPublishNotPublished}
	}
	state := ExceptionPublishPublished
	if c.nodesAcknowledged < c.nodesTotal {
		state = ExceptionPublishPartial
	}
	total, acknowledged := c.nodesTotal, c.nodesAcknowledged
	return &ExceptionPublishState{
		State:             state,
		NodesTotal:        &total,
		NodesAcknowledged: &acknowledged,
	}
}

func (s *Store) loadExceptionPublishContext(ctx context.Context) (*exceptionPublishContext, error) {
	result := &exceptionPublishContext{versions: map[uuid.UUID]int{}}
	if err := s.db.QueryRow(ctx, `SELECT EXISTS (
SELECT 1 FROM gateway_publish_tasks
WHERE status IN ('PENDING', 'VALIDATING', 'GENERATING', 'PUBLISHING', 'VERIFYING', 'ROLLING_BACK')
)`).Scan(&result.publishing); err != nil {
		return nil, fmt.Errorf("query active gateway publish task: %w", err)
	}

	var (
		versionID         uuid.UUID
		configurationJSON string
		configurationHash string
		publishResult     string
		secondaryTotal    int
		secondaryAcked    int
	)
	err := s.db.QueryRow(ctx, `
SELECT v.id, v.configuration_json, v.configuration_hash, v.publish_result,
  (SELECT count(*)::int FROM api_gateway_nodes n
   WHERE n.sync_enabled = TRUE AND (n.admin_addr <> '' OR n.sync_agent_addr <> '')),
  (SELECT count(*)::int FROM api_gateway_nodes n
   WHERE n.sync_enabled = TRUE AND (n.admin_addr <> '' OR n.sync_agent_addr <> '')
     AND n.last_sync_version_id = v.id AND n.last_sync_result = 'SUCCESS')
FROM gateway_config_versions v
WHERE v.is_current = TRUE
LIMIT 1`).Scan(&versionID, &configurationJSON, &configurationHash, &publishResult, &secondaryTotal, &secondaryAcked)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query current gateway publish state: %w", err)
	}
	if s.runtimeConfigHash != nil && configurationHash != "" {
		result.configurationHash = configurationHash
		result.runtimeHashChecked = true
		result.runtimeHash, result.runtimeHashErr = s.runtimeConfigHash(ctx)
	}
	versions, err := parsePublishedExceptionVersions(configurationJSON)
	if err != nil {
		return nil, err
	}
	result.versions = versions
	result.nodesTotal = 1 + secondaryTotal
	result.nodesAcknowledged = secondaryAcked
	if publishResult == "SUCCESS" {
		result.nodesAcknowledged++
	}
	return result, nil
}

func (s *Store) attachExceptionPublishStates(ctx context.Context, list []*Exception) error {
	needsPublishState := false
	for _, e := range list {
		if e.Status == "ENABLED" {
			needsPublishState = true
			break
		}
	}
	if !needsPublishState {
		return nil
	}
	publishContext, err := s.loadExceptionPublishContext(ctx)
	if err != nil {
		return err
	}
	for _, e := range list {
		if e.Status == "ENABLED" {
			e.Publish = publishContext.stateFor(e)
		}
	}
	return nil
}
