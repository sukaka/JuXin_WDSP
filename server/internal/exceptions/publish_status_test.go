package exceptions

import (
	"errors"
	"fmt"
	"testing"

	"github.com/google/uuid"
)

func TestParsePublishedExceptionVersions(t *testing.T) {
	wafID := uuid.MustParse("11111111-2222-3333-4444-555555555555")
	apiID := uuid.MustParse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
	configuration := fmt.Sprintf(`{
  "apps": {
    "http": {
      "servers": {
        "srv0": {
          "routes": [{
            "handle": [
              {
                "handler": "waf",
                "directives": "# jiuzhang-exc-map: 8000002 %s 7\nSecRule TX:jz_exc_8000001"
              },
              {
                "handler": "jiuzhang_guard",
                "api_exceptions": {
                  "app-shop": [{
                    "schema_version": 1,
                    "exception_id": %q,
                    "version": 3,
                    "methods": ["POST"]
                  }]
                }
              }
            ]
          }]
        }
      }
    }
  }
}`, wafID, apiID)

	versions, err := parsePublishedExceptionVersions(configuration)
	if err != nil {
		t.Fatalf("parse published exceptions: %v", err)
	}
	if got := versions[wafID]; got != 7 {
		t.Fatalf("WAF exception version = %d, want 7", got)
	}
	if got := versions[apiID]; got != 3 {
		t.Fatalf("API exception version = %d, want 3", got)
	}
}

func TestParsePublishedExceptionVersionsRejectsConflicts(t *testing.T) {
	id := uuid.MustParse("11111111-2222-3333-4444-555555555555")
	configuration := fmt.Sprintf(`{
  "first": "# jiuzhang-exc-map: 8000002 %s 7",
  "second": "# jiuzhang-exc-map: 8000004 %s 8"
}`, id, id)
	if _, err := parsePublishedExceptionVersions(configuration); err == nil {
		t.Fatal("expected conflicting versions to be rejected")
	}
}

func TestExceptionPublishStateForCurrentVersion(t *testing.T) {
	id := uuid.MustParse("11111111-2222-3333-4444-555555555555")
	e := &Exception{ID: id, Version: 7, Status: "ENABLED"}
	publishContext := &exceptionPublishContext{
		versions:          map[uuid.UUID]int{id: 7},
		nodesTotal:        1,
		nodesAcknowledged: 1,
	}
	state := publishContext.stateFor(e)
	if state.State != ExceptionPublishPublished {
		t.Fatalf("state = %s, want PUBLISHED", state.State)
	}
	if state.NodesTotal == nil || *state.NodesTotal != 1 ||
		state.NodesAcknowledged == nil || *state.NodesAcknowledged != 1 {
		t.Fatalf("node counts = %+v, want 1/1", state)
	}

	publishContext.nodesTotal = 3
	state = publishContext.stateFor(e)
	if state.State != ExceptionPublishPartial {
		t.Fatalf("state = %s, want PARTIAL", state.State)
	}
}

func TestExceptionPublishStateDetectsRuntimeDrift(t *testing.T) {
	id := uuid.MustParse("11111111-2222-3333-4444-555555555555")
	e := &Exception{ID: id, Version: 7, Status: "ENABLED"}
	publishContext := &exceptionPublishContext{
		versions:           map[uuid.UUID]int{id: 7},
		nodesTotal:         1,
		nodesAcknowledged:  1,
		configurationHash:  "published-hash",
		runtimeHash:        "different-hash",
		runtimeHashChecked: true,
	}
	if state := publishContext.stateFor(e); state.State != ExceptionPublishDrift {
		t.Fatalf("drift state = %s, want DRIFT", state.State)
	}

	publishContext.runtimeHash = "published-hash"
	if state := publishContext.stateFor(e); state.State != ExceptionPublishPublished {
		t.Fatalf("matching runtime state = %s, want PUBLISHED", state.State)
	}

	publishContext.runtimeHashErr = errors.New("admin unavailable")
	if state := publishContext.stateFor(e); state.State != ExceptionPublishUnknown {
		t.Fatalf("unavailable runtime state = %s, want UNKNOWN", state.State)
	}
}

func TestExceptionPublishStateRequiresMatchingVersion(t *testing.T) {
	id := uuid.MustParse("11111111-2222-3333-4444-555555555555")
	e := &Exception{ID: id, Version: 8, Status: "ENABLED"}
	publishContext := &exceptionPublishContext{
		versions:          map[uuid.UUID]int{id: 7},
		nodesTotal:        1,
		nodesAcknowledged: 1,
	}
	if state := publishContext.stateFor(e); state.State != ExceptionPublishNotPublished {
		t.Fatalf("stale version state = %s, want NOT_PUBLISHED", state.State)
	}
	publishContext.publishing = true
	if state := publishContext.stateFor(e); state.State != ExceptionPublishPublishing {
		t.Fatalf("active publish state = %s, want PUBLISHING", state.State)
	}
}
