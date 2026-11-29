// ch_manager_test.go ClickHouse 连接管理器单测（假 dialer + 可关闭假连接）：
// DSN 不变走缓存 / 变化重建并关闭旧连接 / 建连失败降级 nil / 空 DSN 返回 nil /
// 探针与采集滞后适配器的无连接口径。
package apm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
)

// fakeCHConn 可关闭的假 ClickHouse 连接（验证重建时旧连接回收）。
type fakeCHConn struct {
	closed   bool
	queryErr error
}

func (c *fakeCHConn) Query(context.Context, string, ...any) (CHRows, error) {
	if c.queryErr != nil {
		return nil, c.queryErr
	}
	return &fakeCHRows{}, nil
}

func (c *fakeCHConn) Close() error { c.closed = true; return nil }

// fakeDialer 记录 dial 次数并按序返回预置结果。
type fakeDialer struct {
	calls   int
	lastDSN string
	conns   []*fakeCHConn
	err     error
}

func (d *fakeDialer) dial(dsn string) (CHQuerier, error) {
	d.calls++
	d.lastDSN = dsn
	if d.err != nil {
		return nil, d.err
	}
	c := &fakeCHConn{}
	d.conns = append(d.conns, c)
	return c, nil
}

// newTestCHManager 以内存 fake 设置源 + 假 dialer 装配管理器。
func newTestCHManager(settings *fakeRuntimeSettings, envDSN string, d *fakeDialer) *CHManager {
	m := NewCHManager(NewRuntimeConfig(settings, true, envDSN))
	m.dial = d.dial
	return m
}

func TestCHManagerCachesSameDSN(t *testing.T) {
	d := &fakeDialer{}
	m := newTestCHManager(&fakeRuntimeSettings{}, "clickhouse://h:9000/apm", d)
	ctx := context.Background()
	q1, h1 := m.Resolve(ctx)
	if q1 == nil || h1 == nil {
		t.Fatal("首次解析应建连成功")
	}
	q2, h2 := m.Resolve(ctx)
	if d.calls != 1 {
		t.Errorf("DSN 未变化不应重复建连，dial 次数 = %d, want 1", d.calls)
	}
	if q2 != q1 || h2 != h1 {
		t.Error("DSN 未变化应返回缓存连接")
	}
	if d.conns[0].closed {
		t.Error("缓存命中不应关闭连接")
	}
}

func TestCHManagerRebuildsOnDSNChange(t *testing.T) {
	d := &fakeDialer{}
	settings := &fakeRuntimeSettings{}
	m := newTestCHManager(settings, "clickhouse://old:9000/apm", d)
	ctx := context.Background()
	q1, _ := m.Resolve(ctx)
	// 界面改 DSN → 重建：关旧连接、按新 DSN 建连
	settings.strings = map[string]string{"apm:clickhouse_dsn": "clickhouse://new:9000/apm"}
	q2, _ := m.Resolve(ctx)
	if d.calls != 2 || d.lastDSN != "clickhouse://new:9000/apm" {
		t.Errorf("dial 次数/DSN = %d/%q, want 2/新 DSN", d.calls, d.lastDSN)
	}
	if q2 == q1 {
		t.Error("DSN 变化应返回新连接")
	}
	if !d.conns[0].closed {
		t.Error("重建前应关闭旧连接")
	}
	if d.conns[1].closed {
		t.Error("新连接不应被关闭")
	}
}

func TestCHManagerDialFailureDegrades(t *testing.T) {
	d := &fakeDialer{err: errors.New("connection refused")}
	m := newTestCHManager(&fakeRuntimeSettings{}, "clickhouse://h:9000/apm", d)
	q, h := m.Resolve(context.Background())
	if q != nil || h != nil {
		t.Error("建连失败应降级为 nil/nil（遥测故障不影响管理面）")
	}
	if m.Connected(context.Background()) {
		t.Error("降级时 Connected 应为 false")
	}
}

func TestCHManagerEmptyDSN(t *testing.T) {
	d := &fakeDialer{}
	m := newTestCHManager(&fakeRuntimeSettings{}, "", d)
	q, h := m.Resolve(context.Background())
	if q != nil || h != nil {
		t.Error("空 DSN 应返回 nil/nil（纯无 Agent 模式）")
	}
	if d.calls != 0 {
		t.Errorf("空 DSN 不应建连，dial 次数 = %d", d.calls)
	}
}

func TestCHManagerClearDSNClosesOldConn(t *testing.T) {
	d := &fakeDialer{}
	settings := &fakeRuntimeSettings{}
	m := newTestCHManager(settings, "clickhouse://h:9000/apm", d)
	ctx := context.Background()
	if q, _ := m.Resolve(ctx); q == nil {
		t.Fatal("首次解析应建连成功")
	}
	// 界面显式清空（空串行）→ 关旧连接、降级 nil
	settings.strings = map[string]string{"apm:clickhouse_dsn": ""}
	q, h := m.Resolve(ctx)
	if q != nil || h != nil {
		t.Error("DSN 清空后应返回 nil/nil")
	}
	if !d.conns[0].closed {
		t.Error("DSN 清空应关闭旧连接")
	}
}

func TestCHProberAdapterAvailability(t *testing.T) {
	d := &fakeDialer{}
	settings := &fakeRuntimeSettings{}
	m := newTestCHManager(settings, "", d)
	adapter := NewCHProberAdapter(m)
	ctx := context.Background()
	// 无连接：Available=false（组件不采集不判级），Ping/TracesTableExists 报错
	if adapter.Available() {
		t.Error("无连接时 Available 应为 false")
	}
	if err := adapter.Ping(ctx); err == nil {
		t.Error("无连接时 Ping 应返回错误")
	}
	if _, err := adapter.TracesTableExists(ctx); err == nil {
		t.Error("无连接时 TracesTableExists 应返回错误")
	}
	// 配上 DSN 后：Available=true，Ping 走真实探测（假连接查询成功）
	settings.strings = map[string]string{"apm:clickhouse_dsn": "clickhouse://h:9000/apm"}
	if !adapter.Available() {
		t.Error("有连接时 Available 应为 true")
	}
	if err := adapter.Ping(ctx); err != nil {
		t.Errorf("有连接时 Ping 应成功: %v", err)
	}
}

func TestIngestLagSourceNoConn(t *testing.T) {
	d := &fakeDialer{}
	m := newTestCHManager(&fakeRuntimeSettings{}, "", d)
	src := NewIngestLagSource(m)
	ts, ok, err := src.LatestIngestAt(context.Background())
	if err != nil {
		t.Fatalf("无连接不应报错: %v", err)
	}
	if ok || !ts.IsZero() {
		t.Errorf("无连接应返回 ok=false 零值时间，got %v/%v", ts, ok)
	}
}

func TestIngestLagSourceWithConn(t *testing.T) {
	d := &fakeDialer{}
	settings := &fakeRuntimeSettings{strings: map[string]string{"apm:clickhouse_dsn": "clickhouse://h:9000/apm"}}
	m := newTestCHManager(settings, "", d)
	src := NewIngestLagSource(m)
	// 假连接返回空行集 → max(Timestamp) 为 NULL → ok=false（表空无数据，非故障）
	_, ok, err := src.LatestIngestAt(context.Background())
	if err != nil {
		t.Fatalf("有连接读数不应报错: %v", err)
	}
	if ok {
		t.Error("空表应 ok=false")
	}
}

func TestCHManagerRetriesAfterCooldownAndRecovers(t *testing.T) {
	now := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	d := &fakeDialer{err: errors.New("dial tcp: lookup clickhouse: no such host")}
	m := newTestCHManager(&fakeRuntimeSettings{}, "clickhouse://clickhouse:9000/apm", d)
	m.now = func() time.Time { return now }
	m.retryInterval = 15 * time.Second
	ctx := context.Background()

	// 首次建连失败：降级为 nil
	if q, h := m.Resolve(ctx); q != nil || h != nil {
		t.Fatal("首次失败应降级返回 nil/nil")
	}
	if d.calls != 1 {
		t.Fatalf("首次失败 dial 次数 = %d, want 1", d.calls)
	}

	// 冷却期内恢复了底层网络，Resolve 不应立即阻塞重试
	d.err = nil
	now = now.Add(10 * time.Second)
	if q, _ := m.Resolve(ctx); q != nil {
		t.Fatal("冷却期内应返回降级 nil，避免每次请求阻塞")
	}
	if d.calls != 1 {
		t.Fatalf("冷却期内不应重复 dial，got %d", d.calls)
	}

	// 冷却期过后自动重试并恢复
	now = now.Add(5 * time.Second)
	q, h := m.Resolve(ctx)
	if q == nil || h == nil {
		t.Fatal("冷却期后应自动重试建连并恢复")
	}
	if d.calls != 2 {
		t.Fatalf("恢复后 dial 次数 = %d, want 2", d.calls)
	}
	// 恢复后再次调用走缓存，不再重复建连
	if q2, _ := m.Resolve(ctx); q2 != q || d.calls != 2 {
		t.Fatalf("恢复后应命中缓存连接，dial=%d", d.calls)
	}
}

func TestCHManagerReconnectAndRetryDisconnected(t *testing.T) {
	now := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	d := &fakeDialer{err: errors.New("network unreachable")}
	m := newTestCHManager(&fakeRuntimeSettings{}, "clickhouse://clickhouse:9000/apm", d)
	m.now = func() time.Time { return now }
	m.retryInterval = 15 * time.Second
	ctx := context.Background()

	// 首次失败进入冷却期
	if q, _ := m.Resolve(ctx); q != nil || d.calls != 1 {
		t.Fatalf("首次失败状态异常：q=%v calls=%d", q, d.calls)
	}
	// 冷却期内网络恢复：RetryDisconnected 立即绕过冷却建连
	d.err = nil
	q1, _ := m.RetryDisconnected(ctx)
	if q1 == nil || d.calls != 2 {
		t.Fatalf("RetryDisconnected 应绕过冷却恢复连接，q=%v calls=%d", q1, d.calls)
	}
	// 已连接状态下 RetryDisconnected 不打断现有连接
	if q2, _ := m.RetryDisconnected(ctx); q2 != q1 || d.calls != 2 || d.conns[0].closed {
		t.Fatalf("已连接时 RetryDisconnected 不应重建连接，calls=%d closed=%v", d.calls, d.conns[0].closed)
	}
	// Reconnect 显式重建会关闭旧连接并建新连接
	q3, _ := m.Reconnect(ctx)
	if q3 == nil || q3 == q1 || d.calls != 3 || !d.conns[0].closed || d.conns[1].closed {
		t.Fatalf("Reconnect 应回收旧连接并建新连接，calls=%d oldClosed=%v", d.calls, d.conns[0].closed)
	}
}

func TestCHManagerResolveWithStateAndCredentialSanitization(t *testing.T) {
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	settings := &fakeRuntimeSettings{}
	d := &fakeDialer{}
	m := newTestCHManager(settings, "", d)
	m.now = func() time.Time { return now }
	m.retryInterval = 15 * time.Second
	ctx := context.Background()

	// 1. 空 DSN -> CHStateNotConfigured
	q, state, err := m.ResolveWithState(ctx)
	if q != nil || state != CHStateNotConfigured || err != nil {
		t.Fatalf("empty DSN = (%v, %s, %v), want (nil, NOT_CONFIGURED, nil)", q, state, err)
	}

	// 2. 配置含密码的 DSN 且建连失败 -> CHStateUnavailable 且错误脱敏不含密码
	d.err = errors.New("dial clickhouse://admin:s3cr3tPass!@ch-host:9000/wdsp?password=s3cr3tPass!: connection refused")
	settings.strings = map[string]string{"apm:clickhouse_dsn": "clickhouse://admin:s3cr3tPass!@ch-host:9000/wdsp?password=s3cr3tPass!"}
	q, state, err = m.ResolveWithState(ctx)
	if q != nil || state != CHStateUnavailable || err == nil {
		t.Fatalf("dial fail = (%v, %s, %v), want (nil, UNAVAILABLE, err)", q, state, err)
	}
	if strings.Contains(err.Error(), "s3cr3tPass!") {
		t.Fatalf("ResolveWithState leaked DSN password in error: %v", err)
	}
	if !strings.Contains(err.Error(), "***") {
		t.Fatalf("ResolveWithState error should mask password with ***: %v", err)
	}

	// 3. 冷却期内保持 CHStateUnavailable 且不重复 dial
	d.err = nil
	now = now.Add(5 * time.Second)
	q, state, err = m.ResolveWithState(ctx)
	if q != nil || state != CHStateUnavailable || err == nil || d.calls != 1 {
		t.Fatalf("during cooldown = (%v, %s, %v, calls=%d), want (nil, UNAVAILABLE, err, calls=1)", q, state, err, d.calls)
	}

	// 4. 冷却期过后自动恢复 -> CHStateConnected
	now = now.Add(10 * time.Second)
	q, state, err = m.ResolveWithState(ctx)
	if q == nil || state != CHStateConnected || err != nil || d.calls != 2 {
		t.Fatalf("after cooldown = (%v, %s, %v, calls=%d), want (conn, CONNECTED, nil, calls=2)", q, state, err, d.calls)
	}
}

func TestCHManagerInvalidateOnErrorAndRecovery(t *testing.T) {
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	d := &fakeDialer{}
	m := newTestCHManager(&fakeRuntimeSettings{}, "clickhouse://admin:pw123@ch-host:9000/wdsp", d)
	m.now = func() time.Time { return now }
	m.retryInterval = 15 * time.Second
	ctx := context.Background()

	q1, state, err := m.ResolveWithState(ctx)
	if q1 == nil || state != CHStateConnected || err != nil {
		t.Fatalf("initial connect failed: (%v, %s, %v)", q1, state, err)
	}

	// 非连接错误（表不存在 / 客户端取消）不应使健康连接失效
	m.InvalidateOnError(q1, errors.New("code: 60, message: Table wdsp.data_flow_contributions does not exist"))
	m.InvalidateOnError(q1, context.Canceled)
	qStill, state, _ := m.ResolveWithState(ctx)
	if qStill != q1 || state != CHStateConnected || d.conns[0].closed {
		t.Fatalf("non-connection error must not invalidate cached connection")
	}

	// 过期连接引用不应使更新后的连接失效
	m.InvalidateOnError(&fakeCHConn{}, io.EOF)
	if qStill, state, _ := m.ResolveWithState(ctx); qStill != q1 || state != CHStateConnected {
		t.Fatalf("stale querier must not invalidate active connection")
	}

	// 运行期 EOF/broken-pipe/timeout 错误应关闭并清除缓存连接、进入冷却期
	m.InvalidateOnError(q1, errors.New("read tcp 10.0.0.2:9000: broken pipe (pw123)"))
	if !d.conns[0].closed {
		t.Fatal("InvalidateOnError should close failed connection")
	}
	q2, state, err := m.ResolveWithState(ctx)
	if q2 != nil || state != CHStateUnavailable || err == nil || d.calls != 1 {
		t.Fatalf("after invalidate during cooldown = (%v, %s, %v, calls=%d)", q2, state, err, d.calls)
	}
	if strings.Contains(err.Error(), "pw123") {
		t.Fatalf("InvalidateOnError leaked password: %v", err)
	}

	// 冷却期过后自动重连恢复
	now = now.Add(15 * time.Second)
	q3, state, err := m.ResolveWithState(ctx)
	if q3 == nil || q3 == q1 || state != CHStateConnected || err != nil || d.calls != 2 {
		t.Fatalf("after cooldown recovery = (%v, %s, %v, calls=%d)", q3, state, err, d.calls)
	}
}

func TestCHManagerSanitizeCHErrorMalformedAndShortPasswords(t *testing.T) {
	ctx := context.Background()

	// 1. Real OpenClickHouse + ResolveWithState on malformed multi-'@' and '?' DSNs
	realCases := []struct {
		name         string
		dsn          string
		leakedTokens []string
		intactTokens []string
		requireMask  bool
	}{
		{
			name:         "at_and_bracket",
			dsn:          "clickhouse://default:p@ss[1@127.0.0.1:9000/default",
			leakedTokens: []string{"p@ss[1", "ss[1"},
			intactTokens: []string{"default:***@127.0.0.1:9000/default"},
			requireMask:  true,
		},
		{
			name:         "at_and_invalid_percent_escape",
			dsn:          "clickhouse://default:p@ss%ZZ@127.0.0.1:9000/default",
			leakedTokens: []string{"p@ss%ZZ", "ss%ZZ"},
			intactTokens: []string{"default:***@127.0.0.1:9000/default"},
			requireMask:  true,
		},
		{
			name:         "at_and_question_mark_no_word_mangling",
			dsn:          "clickhouse://default:p@ss?x=1@127.0.0.1:9000/default",
			leakedTokens: []string{"p@ss?x=1", "x=1@127.0.0.1", "ss?x=1"},
			intactTokens: []string{"ClickHouse", "default:***@127.0.0.1:9000/default"},
			requireMask:  true,
		},
	}

	for _, tc := range realCases {
		t.Run("real_open/"+tc.name, func(t *testing.T) {
			m := NewCHManager(NewRuntimeConfig(&fakeRuntimeSettings{}, true, tc.dsn))
			q, state, err := m.ResolveWithState(ctx)
			if q != nil || state != CHStateUnavailable || err == nil {
				t.Fatalf("ResolveWithState(%q) = (%v, %s, %v), want (nil, UNAVAILABLE, err)", tc.dsn, q, state, err)
			}
			msg := err.Error()
			for _, secret := range tc.leakedTokens {
				if strings.Contains(msg, secret) {
					t.Fatalf("error leaked secret %q in %q", secret, msg)
				}
			}
			for _, intact := range tc.intactTokens {
				if !strings.Contains(msg, intact) {
					t.Fatalf("expected %q to remain intact in %q", intact, msg)
				}
			}
			if tc.requireMask && !strings.Contains(msg, "***") {
				t.Fatalf("expected *** mask in %q", msg)
			}
		})
	}

	// 2. Embedded DSN & short password cases via ResolveWithState
	embeddedCases := []struct {
		name         string
		dsn          string
		rawErr       string
		wantContains []string
		wantAbsent   []string
	}{
		{
			name:         "at_and_question_mark_embedded_dsn",
			dsn:          "clickhouse://default:p@ss?x=1@127.0.0.1:9000/default",
			rawErr:       `dial "clickhouse://default:p@ss?x=1@127.0.0.1:9000/default": ping ClickHouse: dial tcp: address 127.0.0.1:9000: port closed`,
			wantContains: []string{"clickhouse://default:***@127.0.0.1:9000/default", "ping ClickHouse: dial tcp: address 127.0.0.1:9000: port closed"},
			wantAbsent:   []string{"p@ss?x=1", "ss?x=1", "***ing", "tc***", "***ort"},
		},
		{
			name:         "short_password_a_embedded_dsn",
			dsn:          "clickhouse://default:a@127.0.0.1:9000/default",
			rawErr:       `dial "clickhouse://default:a@127.0.0.1:9000/default": dial tcp 127.0.0.1:9000: address unreachable`,
			wantContains: []string{"clickhouse://default:***@127.0.0.1:9000/default", "dial tcp 127.0.0.1:9000: address unreachable"},
			wantAbsent:   []string{":a@", "di***l", "***ddress"},
		},
		{
			name:         "short_password_a_query_param",
			dsn:          "clickhouse://127.0.0.1:9000/default?username=default&password=a",
			rawErr:       `dial "clickhouse://127.0.0.1:9000/default?username=default&password=a": dial tcp: address error`,
			wantContains: []string{"password=***", "dial tcp: address error"},
			wantAbsent:   []string{"password=a", "di***l", "***ddress"},
		},
	}

	for _, tc := range embeddedCases {
		t.Run("embedded/"+tc.name, func(t *testing.T) {
			d := &fakeDialer{err: errors.New(tc.rawErr)}
			m := newTestCHManager(&fakeRuntimeSettings{}, tc.dsn, d)
			q, state, err := m.ResolveWithState(ctx)
			if q != nil || state != CHStateUnavailable || err == nil {
				t.Fatalf("ResolveWithState = (%v, %s, %v), want (nil, UNAVAILABLE, err)", q, state, err)
			}
			msg := err.Error()
			for _, want := range tc.wantContains {
				if !strings.Contains(msg, want) {
					t.Fatalf("expected %q in %q", want, msg)
				}
			}
			for _, absent := range tc.wantAbsent {
				if strings.Contains(msg, absent) {
					t.Fatalf("unexpected %q in %q", absent, msg)
				}
			}
		})
	}

	// 3. Direct OpenClickHouse on short password DSN (ensure no word mangling on real dial/ping error)
	t.Run("real_open/short_password_a", func(t *testing.T) {
		dsn := "clickhouse://default:a@127.0.0.1:9000/default"
		m := NewCHManager(NewRuntimeConfig(&fakeRuntimeSettings{}, true, dsn))
		q, state, err := m.ResolveWithState(ctx)
		if q != nil || state != CHStateUnavailable || err == nil {
			t.Skipf("127.0.0.1:9000 unexpectedly reachable in test env: (%v, %s, %v)", q, state, err)
		}
		msg := err.Error()
		if !strings.Contains(msg, "dial") {
			t.Fatalf("expected 'dial' not to be mangled in %q", msg)
		}
		if strings.Contains(msg, "di***l") || strings.Contains(msg, "***ddress") {
			t.Fatalf("short password mangled unrelated words in %q", msg)
		}
	})
}

func TestCHDSNSanitizationIteration3Regression(t *testing.T) {
	ctx := context.Background()

	// 1. Structural helpers unit checks
	t.Run("structural_helpers", func(t *testing.T) {
		if n, ok := parseDSNHostListPrefix("127.0.0.1:9000/default", false); !ok || n != len("127.0.0.1:9000") {
			t.Fatalf("parseDSNHostListPrefix IPv4 = (%d, %v)", n, ok)
		}
		if n, ok := parseDSNHostListPrefix("[::1]:9000,127.0.0.2:9000/default", false); !ok || n != len("[::1]:9000,127.0.0.2:9000") {
			t.Fatalf("parseDSNHostListPrefix IPv6+multi = (%d, %v)", n, ok)
		}
		if n, ok := parseDSNHostListPrefix("ch-host/default", false); !ok || n != len("ch-host") {
			t.Fatalf("parseDSNHostListPrefix host-no-port = (%d, %v)", n, ok)
		}
		if _, ok := parseDSNHostListPrefix("bad host:9000/default", false); ok {
			t.Fatal("parseDSNHostListPrefix should reject space in hostname")
		}

		// Empty password keeps pwStart == pwEnd and hasAuthority == true
		s, e, hasAuth := findDSNUserinfoPasswordSpan("clickhouse://default:@127.0.0.1:9000/default")
		if !hasAuth || s != e {
			t.Fatalf("empty pw span = (%d, %d, %v), want hasAuth=true and s==e", s, e, hasAuth)
		}

		// Passwordless DSN with '@' in query param must not be corrupted
		noPwDSN := "clickhouse://127.0.0.1:9000/default?email=a@b.com"
		red, _, changed := redactClickHouseDSN(noPwDSN)
		if changed || red != noPwDSN {
			t.Fatalf("passwordless DSN with @ in query modified: got (%q, %v)", red, changed)
		}

		// Legitimate '@' in query param preserved when userinfo password exists
		emailQueryDSN := "clickhouse://default:pw@127.0.0.1:9000/default?email=a@b.com"
		red, _, changed = redactClickHouseDSN(emailQueryDSN)
		wantEmailQuery := "clickhouse://default:***@127.0.0.1:9000/default?email=a@b.com"
		if !changed || red != wantEmailQuery {
			t.Fatalf("email query DSN = (%q, %v), want %q", red, changed, wantEmailQuery)
		}

		// Passwordless user@host with ':' and '@' in query must not be over-redacted
		userHostQueryDSN := "clickhouse://default@127.0.0.1:9000/default?k=v:1@evil.com"
		red, _, changed = redactClickHouseDSN(userHostQueryDSN)
		if changed || red != userHostQueryDSN {
			t.Fatalf("passwordless user@host with query :/@ modified: got (%q, %v)", red, changed)
		}

		// '://' inside userinfo password must still locate pwStart..pwEnd
		s, e, hasAuth = findDSNUserinfoPasswordSpan("clickhouse://default:secret://123@127.0.0.1:9000/default")
		if !hasAuth || "clickhouse://default:secret://123@127.0.0.1:9000/default"[s:e] != "secret://123" {
			t.Fatalf("scheme-in-pw span = (%d, %d, %v)", s, e, hasAuth)
		}
	})

	// 2. Real OpenClickHouse via both direct OpenClickHouse and CHManager.ResolveWithState
	realOpenCases := []struct {
		name         string
		dsn          string
		wantAbsent   []string
		wantContains []string
	}{
		{
			name:         "slash_in_password",
			dsn:          "clickhouse://default:p/ss@127.0.0.1:9000/default",
			wantAbsent:   []string{"p/ss", ":p"},
			wantContains: []string{"default:***@127.0.0.1:9000/default"},
		},
		{
			name:         "slash_in_password_ipv6",
			dsn:          "clickhouse://default:p/ss@[::1]:9000/default",
			wantAbsent:   []string{"p/ss", ":p"},
			wantContains: []string{"default:***@[::1]:9000/default"},
		},
		{
			name:         "short_slash_in_password_a_b",
			dsn:          "clickhouse://default:a/b@127.0.0.1:9000/default",
			wantAbsent:   []string{"a/b", ":a"},
			wantContains: []string{"default:***@127.0.0.1:9000/default"},
		},
		{
			name:         "quote_in_password",
			dsn:          `clickhouse://default:p"ss@127.0.0.1:9000/default`,
			wantAbsent:   []string{`p"ss`, `p\"ss`},
			wantContains: []string{"default:***@127.0.0.1:9000/default"},
		},
		{
			name:         "quote_and_bracket_in_password",
			dsn:          `clickhouse://default:p"ss[1@127.0.0.1:9000/default`,
			wantAbsent:   []string{`p"ss`, `p\"ss`, "ss[1"},
			wantContains: []string{"default:***@127.0.0.1:9000/default"},
		},
		{
			name:         "short_two_char_quote_password",
			dsn:          `clickhouse://default:a"@127.0.0.1:9000/default`,
			wantAbsent:   []string{`a"`, `a\"`},
			wantContains: []string{"default:***@127.0.0.1:9000/default"},
		},
		{
			name:         "hash_in_password",
			dsn:          "clickhouse://default:p#ss@127.0.0.1:9000/default",
			wantAbsent:   []string{"p#ss", ":p"},
			wantContains: []string{"default:***@127.0.0.1:9000/default"},
		},
		{
			name:         "two_char_space_password",
			dsn:          "clickhouse://default:a @127.0.0.1:9000/default",
			wantAbsent:   []string{"a "},
			wantContains: []string{"default:***@127.0.0.1:9000/default"},
		},
		{
			name:         "literal_backslash_n_in_password",
			dsn:          `clickhouse://default:p\nss@127.0.0.1:9000/default`,
			wantAbsent:   []string{`p\nss`, `p\\nss`},
			wantContains: []string{"default:***@127.0.0.1:9000/default"},
		},
		{
			name:         "actual_newline_in_password",
			dsn:          "clickhouse://default:p\nss@127.0.0.1:9000/default",
			wantAbsent:   []string{"p\nss", `p\nss`},
			wantContains: []string{"default:***@127.0.0.1:9000/default"},
		},
		{
			name:         "literal_backslash_in_password",
			dsn:          `clickhouse://default:p\ss@127.0.0.1:9000/default`,
			wantAbsent:   []string{`p\ss`, `p\\ss`},
			wantContains: []string{"default:***@127.0.0.1:9000/default"},
		},
		{
			name:         "compound_slash_pw_and_badport",
			dsn:          "clickhouse://default:p/ss@127.0.0.1:badport/default",
			wantAbsent:   []string{"p/ss", ":p"},
			wantContains: []string{"default:***@127.0.0.1:badport/default", "badport"},
		},
		{
			name:         "double_malformed_fail_closed",
			dsn:          "clickhouse://default:p/ss@bad host:9000/default",
			wantAbsent:   []string{"p/ss", ":p", "bad host"},
			wantContains: []string{"invalid DSN syntax"},
		},
		{
			name:         "two_char_valid_password_no_word_mangling",
			dsn:          "clickhouse://default:ab@127.0.0.1:9000/default",
			wantAbsent:   []string{":ab@", "di***l", "tc***", "***ort", "***ddress"},
			wantContains: []string{"dial", "tcp"},
		},
		{
			name:         "http_quote_in_password",
			dsn:          `http://default:p"ss@127.0.0.1:18123/default`,
			wantAbsent:   []string{`p"ss`, `p\"ss`},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default"},
		},
		{
			name:         "http_secret_password",
			dsn:          "http://default:secret@127.0.0.1:18123/default",
			wantAbsent:   []string{"secret"},
			wantContains: []string{"dial"},
		},
		{
			name:         "http_proxy_password_masked",
			dsn:          "clickhouse://default:pw@127.0.0.1:9000/default?http_proxy=http://puser:ppass@proxy:badport",
			wantAbsent:   []string{"ppass", ":pw@"},
			wantContains: []string{"http://puser:***@proxy:badport", "badport"},
		},
		{
			name:         "http_proxy_url_encoded_password_masked",
			dsn:          "clickhouse://default:pw@127.0.0.1:9000/default?http_proxy=http%3A%2F%2Fpuser%3Appass%40proxy%3Abadport",
			wantAbsent:   []string{"ppass", ":pw@"},
			wantContains: []string{"http://puser:***@proxy:badport", "badport"},
		},
		{
			name:         "http_two_char_password_no_word_mangling",
			dsn:          "http://default:ab@127.0.0.1:18123/default",
			wantAbsent:   []string{":ab@", "di***l", "tc***"},
			wantContains: []string{"http://default:***@127.0.0.1:18123", "dial", "tcp"},
		},
		{
			name:         "no_credentials_badport_keeps_diagnostic",
			dsn:          "clickhouse://127.0.0.1:badport/default",
			wantAbsent:   []string{"invalid DSN syntax"},
			wantContains: []string{"invalid port", "badport"},
		},
	}

	for _, tc := range realOpenCases {
		t.Run("real_open/"+tc.name, func(t *testing.T) {
			_, openErr := OpenClickHouse(tc.dsn)
			if openErr == nil {
				t.Skipf("DSN %q unexpectedly connected in test environment", tc.dsn)
			}
			m := NewCHManager(NewRuntimeConfig(&fakeRuntimeSettings{}, true, tc.dsn))
			q, state, mgrErr := m.ResolveWithState(ctx)
			if q != nil || state != CHStateUnavailable || mgrErr == nil {
				t.Fatalf("ResolveWithState(%q) = (%v, %s, %v), want (nil, UNAVAILABLE, err)", tc.dsn, q, state, mgrErr)
			}
			for _, labelAndMsg := range []struct {
				label string
				msg   string
			}{
				{"OpenClickHouse", openErr.Error()},
				{"ResolveWithState", mgrErr.Error()},
			} {
				for _, absent := range tc.wantAbsent {
					if strings.Contains(labelAndMsg.msg, absent) {
						t.Fatalf("%s leaked %q in %q", labelAndMsg.label, absent, labelAndMsg.msg)
					}
				}
				for _, want := range tc.wantContains {
					if !strings.Contains(labelAndMsg.msg, want) {
						t.Fatalf("%s expected %q in %q", labelAndMsg.label, want, labelAndMsg.msg)
					}
				}
			}
		})
	}

	// 3. Embedded, %q-quoted, #-truncated, *url.Error, multi-@, and query-param cases
	embeddedAndURLErrorCases := []struct {
		name         string
		dsn          string
		err          error
		wantContains []string
		wantAbsent   []string
	}{
		{
			name:         "quoted_embedded_p_quote_ss",
			dsn:          `clickhouse://default:p"ss@127.0.0.1:9000/default`,
			err:          fmt.Errorf(`dial %q: ping ClickHouse: dial tcp: address 127.0.0.1:9000: port closed`, `clickhouse://default:p"ss@127.0.0.1:9000/default`),
			wantContains: []string{"clickhouse://default:***@127.0.0.1:9000/default", "ping ClickHouse: dial tcp: address 127.0.0.1:9000: port closed"},
			wantAbsent:   []string{`p"ss`, `p\"ss`},
		},
		{
			name:         "quoted_embedded_a_quote",
			dsn:          `clickhouse://default:a"@127.0.0.1:9000/default`,
			err:          fmt.Errorf(`dial %q: dial tcp: address 127.0.0.1:9000: port closed`, `clickhouse://default:a"@127.0.0.1:9000/default`),
			wantContains: []string{"clickhouse://default:***@127.0.0.1:9000/default", "dial tcp: address 127.0.0.1:9000: port closed"},
			wantAbsent:   []string{`a"`, `a\"`},
		},
		{
			name:         "quoted_embedded_a_space",
			dsn:          "clickhouse://default:a @127.0.0.1:9000/default",
			err:          fmt.Errorf(`dial %q: dial tcp: address 127.0.0.1:9000: port closed`, "clickhouse://default:a @127.0.0.1:9000/default"),
			wantContains: []string{"clickhouse://default:***@127.0.0.1:9000/default", "dial tcp: address 127.0.0.1:9000: port closed"},
			wantAbsent:   []string{"a "},
		},
		{
			name:         "unquoted_embedded_a_space",
			dsn:          "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New("dial clickhouse://default:a @127.0.0.1:9000/default: dial tcp: address 127.0.0.1:9000: port closed"),
			wantContains: []string{"clickhouse://default:***@127.0.0.1:9000/default", "dial tcp: address 127.0.0.1:9000: port closed"},
			wantAbsent:   []string{"a "},
		},
		{
			name:         "quoted_embedded_p_slash_ss",
			dsn:          "clickhouse://default:p/ss@127.0.0.1:9000/default",
			err:          fmt.Errorf(`parse %q: invalid port ":p" after host`, "clickhouse://default:p/ss@127.0.0.1:9000/default"),
			wantContains: []string{"clickhouse://default:***@127.0.0.1:9000/default"},
			wantAbsent:   []string{"p/ss", ":p"},
		},
		{
			name:         "raw_url_error_hash_truncated_p_hash_ss",
			dsn:          "clickhouse://default:p#ss@127.0.0.1:9000/default",
			err:          &url.Error{Op: "parse", URL: "clickhouse://default:p", Err: errors.New(`invalid port ":p" after host`)},
			wantContains: []string{"default:***@127.0.0.1:9000/default"},
			wantAbsent:   []string{"p#ss", ":p"},
		},
		{
			name:         "string_hash_truncated_p_hash_ss",
			dsn:          "clickhouse://default:p#ss@127.0.0.1:9000/default",
			err:          errors.New(`parse "clickhouse://default:p": invalid port ":p" after host`),
			wantContains: []string{"clickhouse://default:***", "invalid port"},
			wantAbsent:   []string{"p#ss", ":p"},
		},
		{
			name:         "multi_at_host_without_port",
			dsn:          "clickhouse://default:p@ss?x=1@ch-host/default",
			err:          errors.New(`dial "clickhouse://default:p@ss?x=1@ch-host/default": dial tcp: address ch-host: port unreachable`),
			wantContains: []string{"clickhouse://default:***@ch-host/default", "dial tcp: address ch-host: port unreachable"},
			wantAbsent:   []string{"p@ss?x=1", "x=1@ch-host"},
		},
		{
			name:         "query_email_at_preserved",
			dsn:          "clickhouse://default:pw@127.0.0.1:9000/default?email=a@b.com",
			err:          errors.New(`dial "clickhouse://default:pw@127.0.0.1:9000/default?email=a@b.com": ping ClickHouse: dial tcp: address 127.0.0.1:9000: port closed`),
			wantContains: []string{"clickhouse://default:***@127.0.0.1:9000/default?email=a@b.com", "ping ClickHouse"},
			wantAbsent:   []string{":pw@"},
		},
		{
			name:         "query_password_quote_and_invalid_percent",
			dsn:          `clickhouse://127.0.0.1:9000/default?username=default&password=p"ss%ZZ`,
			err:          fmt.Errorf(`dial %q: dial tcp: address 127.0.0.1:9000: port closed`, `clickhouse://127.0.0.1:9000/default?username=default&password=p"ss%ZZ`),
			wantContains: []string{"username=default&password=***", "dial tcp: address 127.0.0.1:9000: port closed"},
			wantAbsent:   []string{`p"ss`, `p\"ss`, "%ZZ"},
		},
		{
			name:         "query_password_space_and_invalid_percent",
			dsn:          "clickhouse://127.0.0.1:9000/default?username=default&password=p ss%ZZ",
			err:          fmt.Errorf(`dial %q: dial tcp: address 127.0.0.1:9000: port closed`, "clickhouse://127.0.0.1:9000/default?username=default&password=p ss%ZZ"),
			wantContains: []string{"username=default&password=***", "dial tcp: address 127.0.0.1:9000: port closed"},
			wantAbsent:   []string{"p ss", "%ZZ"},
		},
		{
			name:         "two_char_password_no_word_mangling",
			dsn:          "clickhouse://default:ab@127.0.0.1:9000/default",
			err:          errors.New(`dial "clickhouse://default:ab@127.0.0.1:9000/default": ping ClickHouse: dial tcp: address 127.0.0.1:9000: port closed`),
			wantContains: []string{"clickhouse://default:***@127.0.0.1:9000/default", "ClickHouse", "dial", "tcp", "port", "address", "ping"},
			wantAbsent:   []string{":ab@"},
		},
	}

	for _, tc := range embeddedAndURLErrorCases {
		t.Run("embedded/"+tc.name, func(t *testing.T) {
			d := &fakeDialer{err: tc.err}
			m := newTestCHManager(&fakeRuntimeSettings{}, tc.dsn, d)
			q, state, err := m.ResolveWithState(ctx)
			if q != nil || state != CHStateUnavailable || err == nil {
				t.Fatalf("ResolveWithState = (%v, %s, %v), want (nil, UNAVAILABLE, err)", q, state, err)
			}
			msg := err.Error()
			for _, want := range tc.wantContains {
				if !strings.Contains(msg, want) {
					t.Fatalf("expected %q in %q", want, msg)
				}
			}
			for _, absent := range tc.wantAbsent {
				if strings.Contains(msg, absent) {
					t.Fatalf("unexpected %q in %q", absent, msg)
				}
			}
		})
	}

	// 4. InvalidateOnError also sanitizes *url.Error and special passwords
	t.Run("invalidate_on_error_special_password", func(t *testing.T) {
		dsn := `clickhouse://default:p"ss@127.0.0.1:9000/default`
		d := &fakeDialer{}
		m := newTestCHManager(&fakeRuntimeSettings{}, dsn, d)
		q1, state, err := m.ResolveWithState(ctx)
		if q1 == nil || state != CHStateConnected || err != nil {
			t.Fatalf("initial connect = (%v, %s, %v)", q1, state, err)
		}
		m.InvalidateOnError(q1, fmt.Errorf("read tcp: connection reset by %q", dsn))
		_, state, err = m.ResolveWithState(ctx)
		if state != CHStateUnavailable || err == nil {
			t.Fatalf("after invalidate = (%s, %v)", state, err)
		}
		msg := err.Error()
		if strings.Contains(msg, `p"ss`) || strings.Contains(msg, `p\"ss`) {
			t.Fatalf("InvalidateOnError leaked password in %q", msg)
		}
		if !strings.Contains(msg, "default:***@127.0.0.1:9000/default") {
			t.Fatalf("InvalidateOnError expected masked DSN in %q", msg)
		}
	})
}

func TestCHDSNSanitizationIteration4EdgeCases(t *testing.T) {
	ctx := context.Background()

	// 1. Real OpenClickHouse + CHManager.ResolveWithState edge cases
	realOpenCases := []struct {
		name         string
		dsn          string
		wantAbsent   []string
		wantContains []string
	}{
		{
			name:         "clickhouse_scheme_in_password",
			dsn:          "clickhouse://default:secret://123@127.0.0.1:9000/default",
			wantAbsent:   []string{"secret", "123@127.0.0.1", "default:secret"},
			wantContains: []string{"default:***@127.0.0.1:9000/default"},
		},
		{
			name:         "http_scheme_in_password",
			dsn:          "http://default:secret://123@127.0.0.1:8123/default",
			wantAbsent:   []string{"secret", "123@127.0.0.1", "default:secret"},
			wantContains: []string{"http://default:***@127.0.0.1:8123/default"},
		},
		{
			name:         "numeric_prefix_slash_in_password",
			dsn:          "clickhouse://default:1234/ss@127.0.0.1:9000/default",
			wantAbsent:   []string{"1234/ss", "default:1234"},
			wantContains: []string{"default:***@127.0.0.1:9000/default"},
		},
		{
			name:         "numeric_prefix_hash_in_password",
			dsn:          "clickhouse://default:1234#ss@127.0.0.1:9000/default",
			wantAbsent:   []string{"1234#ss", "default:1234"},
			wantContains: []string{"default:***@127.0.0.1:9000/default"},
		},
		{
			name:         "compound_valid_userinfo_and_malformed_http_proxy",
			dsn:          "clickhouse://default:pw@127.0.0.1:9000/default?http_proxy=http://puser:proxySecret@bad proxy:9000",
			wantAbsent:   []string{"proxySecret", ":pw@", "puser:"},
			wantContains: []string{"default:***@127.0.0.1:9000/default", "http_proxy=***"},
		},
		{
			name:         "compound_valid_userinfo_and_encoded_malformed_http_proxy",
			dsn:          "clickhouse://default:pw@127.0.0.1:9000/default?http_proxy=http%3A%2F%2Fpuser%3AproxySecret%40bad%20proxy%3A9000",
			wantAbsent:   []string{"proxySecret", ":pw@", "puser"},
			wantContains: []string{"default:***@127.0.0.1:9000/default", "http_proxy=***"},
		},
		{
			name:         "partially_escaped_pctzz_http_proxy",
			dsn:          "clickhouse://127.0.0.1:9000/default?http_proxy=http%3A%2F%2Fu%3Ap%ZZss%40proxy%3A8080",
			wantAbsent:   []string{"p%ZZss"},
			wantContains: []string{"127.0.0.1:9000"},
		},
		{
			name:         "http_partially_escaped_pctzz_http_proxy",
			dsn:          "http://127.0.0.1:8123/default?http_proxy=http%3A%2F%2Fu%3Ap%ZZss%40proxy%3A8080",
			wantAbsent:   []string{"p%ZZss"},
			wantContains: []string{"127.0.0.1:8123"},
		},
		{
			name:         "http_proxy_scheme_in_password",
			dsn:          "clickhouse://default:pw@127.0.0.1:9000/default?http_proxy=http://puser:secret://123@127.0.0.1:8080",
			wantAbsent:   []string{"secret", ":pw@", "puser:secret"},
			wantContains: []string{"default:***@127.0.0.1:9000/default", "puser:***@127.0.0.1:8080"},
		},
		{
			name:         "passwordless_user_host_with_query_colon_at_preserves_host",
			dsn:          "clickhouse://default@127.0.0.1:9000/default?k=v:1@evil.com",
			wantAbsent:   []string{"***"},
			wantContains: []string{"127.0.0.1:9000", "ClickHouse", "dial", "tcp"},
		},
	}

	for _, tc := range realOpenCases {
		t.Run("real_open/"+tc.name, func(t *testing.T) {
			_, openErr := OpenClickHouse(tc.dsn)
			if openErr == nil {
				t.Skipf("DSN %q unexpectedly connected in test environment", tc.dsn)
			}
			m := NewCHManager(NewRuntimeConfig(&fakeRuntimeSettings{}, true, tc.dsn))
			q, state, mgrErr := m.ResolveWithState(ctx)
			if q != nil || state != CHStateUnavailable || mgrErr == nil {
				t.Fatalf("ResolveWithState(%q) = (%v, %s, %v), want (nil, UNAVAILABLE, err)", tc.dsn, q, state, mgrErr)
			}
			for _, labelAndMsg := range []struct {
				label string
				msg   string
			}{
				{"OpenClickHouse", openErr.Error()},
				{"ResolveWithState", mgrErr.Error()},
			} {
				for _, absent := range tc.wantAbsent {
					if strings.Contains(labelAndMsg.msg, absent) {
						t.Fatalf("%s leaked %q in %q", labelAndMsg.label, absent, labelAndMsg.msg)
					}
				}
				for _, want := range tc.wantContains {
					if !strings.Contains(labelAndMsg.msg, want) {
						t.Fatalf("%s expected %q in %q", labelAndMsg.label, want, labelAndMsg.msg)
					}
				}
			}
		})
	}

	// 2. Embedded / *url.Error / InvalidateOnError cases (matching and mismatching m.dsn)
	sanitizeCases := []struct {
		name         string
		mgrDSN       string
		err          error
		wantContains []string
		wantAbsent   []string
	}{
		{
			name:         "scheme_in_pw_quoted_embedded_other_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New(`dial "clickhouse://default:p://ss@127.0.0.1:9000/default": ping ClickHouse: dial tcp: address 127.0.0.1:9000: port lookup failed`),
			wantContains: []string{"clickhouse://default:***@127.0.0.1:9000/default", "ClickHouse", "dial", "tcp", "port", "address", "ping", "lookup"},
			wantAbsent:   []string{"p://ss", ":p"},
		},
		{
			name:         "scheme_in_pw_unquoted_embedded_other_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New("dial clickhouse://default:p://ss@127.0.0.1:9000/default: dial tcp: connection refused"),
			wantContains: []string{"clickhouse://default:***@127.0.0.1:9000/default", "dial", "tcp"},
			wantAbsent:   []string{"p://ss", ":p"},
		},
		{
			name:         "dbl_malformed_badhost_quoted_same_dsn",
			mgrDSN:       "clickhouse://default:p/ss@bad host:9000/default",
			err:          fmt.Errorf(`dial %q: connection refused`, "clickhouse://default:p/ss@bad host:9000/default"),
			wantContains: []string{"clickhouse://default:***@bad host:9000/default", "dial"},
			wantAbsent:   []string{"p/ss", ":p"},
		},
		{
			name:         "dbl_malformed_badhost_url_error_dial",
			mgrDSN:       "clickhouse://default:p/ss@bad host:9000/default",
			err:          &url.Error{Op: "dial", URL: "clickhouse://default:p/ss@bad host:9000/default", Err: errors.New("connection refused")},
			wantContains: []string{"clickhouse://default:***@bad host:9000/default", "dial"},
			wantAbsent:   []string{"p/ss", ":p"},
		},
		{
			name:         "dbl_malformed_emptyhost_quoted",
			mgrDSN:       "clickhouse://default:p/ss@:9000/default",
			err:          fmt.Errorf(`dial %q: connection refused`, "clickhouse://default:p/ss@:9000/default"),
			wantContains: []string{"clickhouse://default:***@:9000/default"},
			wantAbsent:   []string{"p/ss", ":p"},
		},
		{
			name:         "dbl_malformed_emptyport_quoted",
			mgrDSN:       "clickhouse://default:p/ss@127.0.0.1:/default",
			err:          fmt.Errorf(`dial %q: connection refused`, "clickhouse://default:p/ss@127.0.0.1:/default"),
			wantContains: []string{"clickhouse://default:***@127.0.0.1:/default"},
			wantAbsent:   []string{"p/ss", ":p"},
		},
		{
			name:         "proxy_badhost_embedded_same_dsn",
			mgrDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://u:p/ss@bad host:8080",
			err:          fmt.Errorf(`dial %q: connection refused`, "clickhouse://127.0.0.1:9000/default?http_proxy=http://u:p/ss@bad host:8080"),
			wantContains: []string{"clickhouse://127.0.0.1:9000/default?http_proxy=***"},
			wantAbsent:   []string{"p/ss", ":p"},
		},
		{
			name:         "urlerr_post_proxy_badhost_embedded",
			mgrDSN:       "http://127.0.0.1:8123/",
			err:          &url.Error{Op: "Post", URL: "http://127.0.0.1:8123/", Err: errors.New(`proxyconnect tcp: parse "http://u:p/ss@bad host:8080": invalid character`)},
			wantContains: []string{`http://u:***@bad host:8080`, "tcp"},
			wantAbsent:   []string{"p/ss"},
		},
		{
			name:         "proxy_pctzz_escaped_embedded_other_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New(`dial "clickhouse://127.0.0.1:9000/default?http_proxy=http%3A%2F%2Fu%3Ap%ZZss%40proxy%3A8080": connection refused`),
			wantContains: []string{"127.0.0.1:9000/default?http_proxy="},
			wantAbsent:   []string{"p%ZZss"},
		},
		{
			name:         "schemeless_quoted_embedded_other_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New(`dial "//default:p/ss@127.0.0.1:9000/default": connection refused`),
			wantContains: []string{"//default:***@127.0.0.1:9000/default", "dial"},
			wantAbsent:   []string{"p/ss", ":p"},
		},
		{
			name:         "schemeless_unquoted_embedded_other_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New("dial //default:p/ss@127.0.0.1:9000/default: connection refused"),
			wantContains: []string{"//default:***@127.0.0.1:9000/default", "dial"},
			wantAbsent:   []string{"p/ss", ":p"},
		},
		{
			name:         "unquoted_qparam_dquote_other_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New(`dial clickhouse://127.0.0.1:9000/default?password=p"ss: connection refused`),
			wantContains: []string{"clickhouse://127.0.0.1:9000/default?password=***: connection refused"},
			wantAbsent:   []string{`p"ss`, `"ss`},
		},
		{
			name:         "unquoted_qparam_space_other_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New("dial clickhouse://127.0.0.1:9000/default?password=p ss: connection refused"),
			wantContains: []string{"clickhouse://127.0.0.1:9000/default?password=***: connection refused"},
			wantAbsent:   []string{"p ss", " ss"},
		},
		{
			name:         "unquoted_qparam_space_with_next_param_other_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New("dial clickhouse://127.0.0.1:9000/default?password=p ss&tls=true: connection refused"),
			wantContains: []string{"clickhouse://127.0.0.1:9000/default?password=***&tls=true: connection refused"},
			wantAbsent:   []string{"p ss", " ss"},
		},
		{
			name:         "unquoted_qparam_dquote_eos_other_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New(`dial clickhouse://127.0.0.1:9000/default?password=p"ss`),
			wantContains: []string{"clickhouse://127.0.0.1:9000/default?password=***"},
			wantAbsent:   []string{`p"ss`, `"ss`},
		},
		{
			name:         "unquoted_qparam_space_eos_other_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New("dial clickhouse://127.0.0.1:9000/default?password=p ss"),
			wantContains: []string{"clickhouse://127.0.0.1:9000/default?password=***"},
			wantAbsent:   []string{"p ss", " ss"},
		},
		{
			name:         "proxy_pctzz_with_escaped_colon_same_dsn",
			mgrDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http%3A%2F%2Fu%3Ap%3A1%ZZss%40proxy%3A8080",
			err:          errors.New(`dial "clickhouse://127.0.0.1:9000/default?http_proxy=http%3A%2F%2Fu%3Ap%3A1%ZZss%40proxy%3A8080": failed p%3A1%ZZss`),
			wantContains: []string{"127.0.0.1:9000/default?http_proxy="},
			wantAbsent:   []string{"p%3A1%ZZss", "p:1%ZZss"},
		},
		{
			name:         "word_preservation_with_short_pw",
			mgrDSN:       "clickhouse://default:al@127.0.0.1:9000/default",
			err:          errors.New(`dial "clickhouse://default:al@127.0.0.1:9000/default": ping ClickHouse: dial tcp: lookup address port failed`),
			wantContains: []string{"clickhouse://default:***@127.0.0.1:9000/default", "ClickHouse", "dial", "tcp", "port", "address", "ping", "lookup"},
			wantAbsent:   []string{":al@", "di***", "***l", "tc***", "***ort", "***ddress", "***ing", "***ookup"},
		},
	}

	for _, tc := range sanitizeCases {
		t.Run("sanitize/"+tc.name, func(t *testing.T) {
			// Verify both direct sanitizeCHError and InvalidateOnError -> ResolveWithState
			direct := sanitizeCHError(tc.err, tc.mgrDSN).Error()
			d := &fakeDialer{}
			m := newTestCHManager(&fakeRuntimeSettings{}, tc.mgrDSN, d)
			q, state, err := m.ResolveWithState(ctx)
			if q == nil || state != CHStateConnected || err != nil {
				t.Fatalf("initial connect = (%v, %s, %v)", q, state, err)
			}
			m.InvalidateOnError(q, fmt.Errorf("dial tcp: %w", tc.err))
			_, state, invErr := m.ResolveWithState(ctx)
			if state != CHStateUnavailable || invErr == nil {
				t.Fatalf("after invalidate = (%s, %v)", state, invErr)
			}
			for _, labelAndMsg := range []struct {
				label string
				msg   string
			}{
				{"sanitizeCHError", direct},
				{"InvalidateOnError", invErr.Error()},
			} {
				for _, absent := range tc.wantAbsent {
					if strings.Contains(labelAndMsg.msg, absent) {
						t.Fatalf("%s leaked %q in %q", labelAndMsg.label, absent, labelAndMsg.msg)
					}
				}
				for _, want := range tc.wantContains {
					if !strings.Contains(labelAndMsg.msg, want) {
						t.Fatalf("%s expected %q in %q", labelAndMsg.label, want, labelAndMsg.msg)
					}
				}
			}
		})
	}
}

func TestCHDSNSanitizationIteration5ProxyAndQuestionCases(t *testing.T) {
	ctx := context.Background()

	// 1. Real OpenClickHouse + CHManager.ResolveWithState for numeric-'?' userinfo and '#'/ '&'/'?' in http_proxy
	realOpenCases := []struct {
		name         string
		dsn          string
		wantAbsent   []string
		wantContains []string
	}{
		{
			name:         "clickhouse_proxy_hash_proxySecret_123",
			dsn:          "clickhouse://default:pw@127.0.0.1:9000/default?http_proxy=http://u:proxySecret#123@127.0.0.1:8080",
			wantAbsent:   []string{"proxySecret", "#123", ":pw@"},
			wantContains: []string{"ClickHouse", "default:***@127.0.0.1:9000/default", "http://u:***@127.0.0.1:8080"},
		},
		{
			name:         "http_proxy_hash_proxySecret_123",
			dsn:          "http://default:pw@127.0.0.1:8123/default?http_proxy=http://u:proxySecret#123@127.0.0.1:8080",
			wantAbsent:   []string{"proxySecret", "#123", ":pw@"},
			wantContains: []string{"ClickHouse", "http://default:***@127.0.0.1:8123/default", "http://u:***@127.0.0.1:8080"},
		},
		{
			name:         "clickhouse_no_main_pw_proxy_hash_p_ss",
			dsn:          "clickhouse://127.0.0.1:9000/default?http_proxy=http://u:p#ss@127.0.0.1:8080",
			wantAbsent:   []string{"p#ss", ":p"},
			wantContains: []string{"ClickHouse", "127.0.0.1:9000/default", "http://u:***@127.0.0.1:8080"},
		},
		{
			name:         "clickhouse_numeric_question_secret",
			dsn:          "clickhouse://127.0.0.1:19999?secret@127.0.0.1:9000/default",
			wantAbsent:   []string{"19999", "secret"},
			wantContains: []string{"ClickHouse", "127.0.0.1:***@127.0.0.1:9000/default"},
		},
		{
			name:         "http_numeric_question_secret",
			dsn:          "http://127.0.0.1:19999?secret@127.0.0.1:8123/default",
			wantAbsent:   []string{"19999", "secret"},
			wantContains: []string{"ClickHouse", "http://127.0.0.1:***@127.0.0.1:8123/default"},
		},
		{
			name:         "clickhouse_numeric_question_short_ab",
			dsn:          "clickhouse://127.0.0.1:19999?ab@127.0.0.1:9000/default",
			wantAbsent:   []string{"19999", ":ab@"},
			wantContains: []string{"ClickHouse", "127.0.0.1:***@127.0.0.1:9000/default"},
		},
		{
			name:         "http_proxy_numeric_question_proxySecret",
			dsn:          "http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:19999?proxySecret@127.0.0.1:8080",
			wantAbsent:   []string{"19999", "proxySecret", ":pw@"},
			wantContains: []string{"ClickHouse", "http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@127.0.0.1:8080"},
		},
		{
			name:         "http_proxy_amp_proxySecret_x_1",
			dsn:          "http://default:pw@127.0.0.1:8123/default?http_proxy=http://u:proxySecret&x=1@127.0.0.1:8080",
			wantAbsent:   []string{"proxySecret", ":pw@"},
			wantContains: []string{"ClickHouse", "http://default:***@127.0.0.1:8123/default", "http://u:***@127.0.0.1:8080"},
		},
		{
			name:         "clickhouse_proxy_amp_proxySecret_x_1_proxy_host",
			dsn:          "clickhouse://default:pw@127.0.0.1:9000/default?http_proxy=http://u:proxySecret&x=1@proxy:8080",
			wantAbsent:   []string{"proxySecret", ":pw@"},
			wantContains: []string{"ClickHouse", "default:***@127.0.0.1:9000/default", "http://u:***@proxy:8080"},
		},
		{
			name:         "http_proxy_encoded_hash_and_amp",
			dsn:          "clickhouse://127.0.0.1:9000/default?http_proxy=http%3A%2F%2Fu%3AproxySecret%23123%40127.0.0.1%3A8080",
			wantAbsent:   []string{"proxySecret", "#123", "%23123"},
			wantContains: []string{"ClickHouse", "127.0.0.1:9000/default"},
		},
	}

	for _, tc := range realOpenCases {
		t.Run("real_open/"+tc.name, func(t *testing.T) {
			_, openErr := OpenClickHouse(tc.dsn)
			if openErr == nil {
				t.Skipf("DSN %q unexpectedly connected in test environment", tc.dsn)
			}
			m := NewCHManager(NewRuntimeConfig(&fakeRuntimeSettings{}, true, tc.dsn))
			q, state, mgrErr := m.ResolveWithState(ctx)
			if q != nil || state != CHStateUnavailable || mgrErr == nil {
				t.Fatalf("ResolveWithState(%q) = (%v, %s, %v), want (nil, UNAVAILABLE, err)", tc.dsn, q, state, mgrErr)
			}
			for _, labelAndMsg := range []struct {
				label string
				msg   string
			}{
				{"OpenClickHouse", openErr.Error()},
				{"ResolveWithState", mgrErr.Error()},
			} {
				for _, absent := range tc.wantAbsent {
					if strings.Contains(labelAndMsg.msg, absent) {
						t.Fatalf("%s leaked %q in %q", labelAndMsg.label, absent, labelAndMsg.msg)
					}
				}
				for _, want := range tc.wantContains {
					if !strings.Contains(labelAndMsg.msg, want) {
						t.Fatalf("%s expected %q in %q", labelAndMsg.label, want, labelAndMsg.msg)
					}
				}
			}
		})
	}

	// 2. SanitizeCHError and InvalidateOnError cases (matching & mismatching m.dsn, %q-quoted & truncated)
	sanitizeCases := []struct {
		name         string
		mgrDSN       string
		err          error
		wantContains []string
		wantAbsent   []string
	}{
		{
			name:         "quoted_proxy_hash_p_ss_other_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New(`dial "clickhouse://127.0.0.1:9000/default?http_proxy=http://u:p#ss@proxy:8080": ping ClickHouse: dial tcp: lookup address port failed`),
			wantContains: []string{"clickhouse://127.0.0.1:9000/default?http_proxy=http://u:***@proxy:8080", "ClickHouse", "dial", "tcp", "port", "address", "ping", "lookup"},
			wantAbsent:   []string{"p#ss", ":p"},
		},
		{
			name:         "quoted_proxy_hash_proxySecret_123_other_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New(`dial "clickhouse://127.0.0.1:9000/default?http_proxy=http://u:proxySecret#123@proxy:8080": connection refused`),
			wantContains: []string{"clickhouse://127.0.0.1:9000/default?http_proxy=http://u:***@proxy:8080", "dial"},
			wantAbsent:   []string{"proxySecret", "#123"},
		},
		{
			name:         "quoted_proxy_hash_proxySecret_123_same_dsn",
			mgrDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://u:proxySecret#123@proxy:8080",
			err:          errors.New(`dial "clickhouse://127.0.0.1:9000/default?http_proxy=http://u:proxySecret#123@proxy:8080": connection refused`),
			wantContains: []string{"clickhouse://127.0.0.1:9000/default?http_proxy=http://u:***@proxy:8080", "dial"},
			wantAbsent:   []string{"proxySecret", "#123"},
		},
		{
			name:         "quoted_proxy_amp_proxySecret_x_1_other_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New(`dial "clickhouse://127.0.0.1:9000/default?http_proxy=http://u:proxySecret&x=1@proxy:8080": connection refused`),
			wantContains: []string{"clickhouse://127.0.0.1:9000/default?http_proxy=http://u:***@proxy:8080", "dial"},
			wantAbsent:   []string{"proxySecret"},
		},
		{
			name:         "quoted_proxy_amp_proxySecret_x_1_same_dsn",
			mgrDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://u:proxySecret&x=1@proxy:8080",
			err:          errors.New(`dial "clickhouse://127.0.0.1:9000/default?http_proxy=http://u:proxySecret&x=1@proxy:8080": connection refused`),
			wantContains: []string{"clickhouse://127.0.0.1:9000/default?http_proxy=http://u:***@proxy:8080", "dial"},
			wantAbsent:   []string{"proxySecret"},
		},
		{
			name:         "quoted_proxy_question_19999_other_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New(`dial "http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:19999?proxySecret@127.0.0.1:8080": connection refused`),
			wantContains: []string{"http://default:***@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:***@127.0.0.1:8080"},
			wantAbsent:   []string{"19999", "proxySecret", ":pw@"},
		},
		{
			name:         "quoted_main_numeric_question_19999_other_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New(`dial "http://127.0.0.1:19999?secret@127.0.0.1:8123/default": ping ClickHouse: dial tcp: lookup address port failed`),
			wantContains: []string{"http://127.0.0.1:***@127.0.0.1:8123/default", "ClickHouse", "dial", "tcp", "port", "address", "ping", "lookup"},
			wantAbsent:   []string{"19999", "secret"},
		},
		{
			name:         "truncated_parse_error_proxy_hash_same_dsn",
			mgrDSN:       "clickhouse://default:pw@127.0.0.1:9000/default?http_proxy=http://u:proxySecret#123@127.0.0.1:8080",
			err:          errors.New(`clickhouse [dsn parse]: http_proxy: parse "http://u:proxySecret": invalid port ":proxySecret" after host`),
			wantContains: []string{`http://u:***`, `invalid port "***" after host`},
			wantAbsent:   []string{"proxySecret", "#123", ":pw@"},
		},
		{
			name:         "truncated_parse_error_proxy_short_p_same_dsn",
			mgrDSN:       "clickhouse://default:pw@127.0.0.1:9000/default?http_proxy=http://u:p#ss@127.0.0.1:8080",
			err:          errors.New(`clickhouse [dsn parse]: http_proxy: parse "http://u:p": invalid port ":p" after host`),
			wantContains: []string{`http://u:***`, `invalid port "***" after host`, "http_proxy"},
			wantAbsent:   []string{"p#ss", ":p", ":pw@"},
		},
		{
			name:         "truncated_quoted_proxy_without_at_other_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New(`parse "clickhouse://127.0.0.1:9000/default?http_proxy=http://u:proxySecret": invalid port ":proxySecret" after host`),
			wantContains: []string{"http_proxy=***"},
			wantAbsent:   []string{"proxySecret"},
		},
		{
			name:         "quoted_nested_proxy_after_earlier_fragment_other_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New(`parse "http://127.0.0.1:8123/default?a=1#frag&http_proxy=http://u:proxySecret#123@proxy:8080": dial tcp: connection refused`),
			wantContains: []string{"http://u:***@proxy:8080", "dial", "tcp"},
			wantAbsent:   []string{"proxySecret", "#123"},
		},
		{
			name:         "passwordless_proxy_with_email_param_preserved",
			mgrDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://127.0.0.1:8080&email=a@b.com",
			err:          errors.New(`dial "clickhouse://127.0.0.1:9000/default?http_proxy=http://127.0.0.1:8080&email=a@b.com": ping ClickHouse: dial tcp: lookup address port failed`),
			wantContains: []string{"http_proxy=http://127.0.0.1:8080&email=a@b.com", "ClickHouse", "dial", "tcp", "port", "address", "ping", "lookup"},
			wantAbsent:   []string{"***"},
		},
	}

	for _, tc := range sanitizeCases {
		t.Run("sanitize/"+tc.name, func(t *testing.T) {
			direct := sanitizeCHError(tc.err, tc.mgrDSN).Error()
			d := &fakeDialer{}
			m := newTestCHManager(&fakeRuntimeSettings{}, tc.mgrDSN, d)
			q, state, err := m.ResolveWithState(ctx)
			if q == nil || state != CHStateConnected || err != nil {
				t.Fatalf("initial connect = (%v, %s, %v)", q, state, err)
			}
			m.InvalidateOnError(q, fmt.Errorf("ClickHouse dial tcp: %w", tc.err))
			_, state, invErr := m.ResolveWithState(ctx)
			if state != CHStateUnavailable || invErr == nil {
				t.Fatalf("after invalidate = (%s, %v)", state, invErr)
			}
			for _, labelAndMsg := range []struct {
				label string
				msg   string
			}{
				{"sanitizeCHError", direct},
				{"InvalidateOnError", invErr.Error()},
			} {
				for _, absent := range tc.wantAbsent {
					if strings.Contains(labelAndMsg.msg, absent) {
						t.Fatalf("%s leaked %q in %q", labelAndMsg.label, absent, labelAndMsg.msg)
					}
				}
				for _, want := range tc.wantContains {
					if !strings.Contains(labelAndMsg.msg, want) {
						t.Fatalf("%s expected %q in %q", labelAndMsg.label, want, labelAndMsg.msg)
					}
				}
			}
		})
	}
}

func TestCHDSNSanitizationIteration6PortlessAndTruncatedCases(t *testing.T) {
	ctx := context.Background()

	// 1. Challenge 1: Real OpenClickHouse + CHManager.ResolveWithState for numeric-'?' / '#'
	// in main or http_proxy userinfo when the trailing host omits :port.
	realOpenCases := []struct {
		name         string
		dsn          string
		wantAbsent   []string
		wantContains []string
	}{
		{
			name:         "http_numeric_q_eq_secret_no_port_with_path",
			dsn:          "http://127.0.0.1:19999?x=secret@127.0.0.1/default",
			wantAbsent:   []string{"19999", "secret"},
			wantContains: []string{"http://127.0.0.1:***@127.0.0.1/default"},
		},
		{
			name:         "clickhouse_numeric_q_secret_no_port_no_path",
			dsn:          "clickhouse://127.0.0.1:19999?secret@127.0.0.1",
			wantAbsent:   []string{"19999", "secret"},
			wantContains: []string{"clickhouse://127.0.0.1:***@127.0.0.1"},
		},
		{
			name:         "http_numeric_q_secret_no_port_no_path",
			dsn:          "http://127.0.0.1:19999?secret@127.0.0.1",
			wantAbsent:   []string{"19999", "secret"},
			wantContains: []string{"http://127.0.0.1:***@127.0.0.1"},
		},
		{
			name:         "http_numeric_hash_secret_no_port_no_path",
			dsn:          "http://127.0.0.1:19999#secret@127.0.0.1",
			wantAbsent:   []string{"19999", "secret"},
			wantContains: []string{"http://127.0.0.1:***@127.0.0.1"},
		},
		{
			name:         "http_proxy_numeric_q_proxySecret_no_port_proxy",
			dsn:          "http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:19999?proxySecret@proxy",
			wantAbsent:   []string{"19999", "proxySecret", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy"},
		},
		{
			name:         "http_proxy_numeric_q_eq_proxySecret_no_port_proxy",
			dsn:          "http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:19999?x=proxySecret@proxy",
			wantAbsent:   []string{"19999", "proxySecret", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy"},
		},
		{
			name:         "http_proxy_numeric_q_eq_proxySecret_no_port_127",
			dsn:          "http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:19999?x=proxySecret@127.0.0.1",
			wantAbsent:   []string{"19999", "proxySecret", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@127.0.0.1"},
		},
		{
			name:         "http_proxy_numeric_hash_proxySecret_no_port_proxy",
			dsn:          "http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:19999#proxySecret@proxy",
			wantAbsent:   []string{"19999", "proxySecret", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy"},
		},
		{
			name:         "non_credentialed_badport_still_preserved",
			dsn:          "clickhouse://127.0.0.1:badport/default",
			wantAbsent:   []string{"invalid DSN syntax", "***"},
			wantContains: []string{"invalid port", "badport"},
		},
		{
			name:         "passwordless_user_host_query_colon_at_preserved",
			dsn:          "clickhouse://default@127.0.0.1:9000/default?k=v:1@evil.com",
			wantAbsent:   []string{"***"},
			wantContains: []string{"127.0.0.1:9000", "ClickHouse", "dial", "tcp"},
		},
	}

	for _, tc := range realOpenCases {
		t.Run("real_open/"+tc.name, func(t *testing.T) {
			_, openErr := OpenClickHouse(tc.dsn)
			if openErr == nil {
				t.Skipf("DSN %q unexpectedly connected in test environment", tc.dsn)
			}
			m := NewCHManager(NewRuntimeConfig(&fakeRuntimeSettings{}, true, tc.dsn))
			q, state, mgrErr := m.ResolveWithState(ctx)
			if q != nil || state != CHStateUnavailable || mgrErr == nil {
				t.Fatalf("ResolveWithState(%q) = (%v, %s, %v), want (nil, UNAVAILABLE, err)", tc.dsn, q, state, mgrErr)
			}
			for _, labelAndMsg := range []struct {
				label string
				msg   string
			}{
				{"OpenClickHouse", openErr.Error()},
				{"ResolveWithState", mgrErr.Error()},
			} {
				for _, absent := range tc.wantAbsent {
					if strings.Contains(labelAndMsg.msg, absent) {
						t.Fatalf("%s leaked %q in %q", labelAndMsg.label, absent, labelAndMsg.msg)
					}
				}
				for _, want := range tc.wantContains {
					if !strings.Contains(labelAndMsg.msg, want) {
						t.Fatalf("%s expected %q in %q", labelAndMsg.label, want, labelAndMsg.msg)
					}
				}
			}
		})
	}

	// 2. Challenges 1–3 in sanitizeCHError (matching, mismatching, and empty m.dsn) + InvalidateOnError
	sanitizeCases := []struct {
		name         string
		mgrDSN       string
		err          error
		wantContains []string
		wantAbsent   []string
	}{
		{
			name:         "truncated_proxy_long_mismatch_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New(`clickhouse [dsn parse]: http_proxy: parse "http://u:proxySecret": invalid port ":proxySecret" after host`),
			wantContains: []string{`http://u:***`, `invalid port "***" after host`},
			wantAbsent:   []string{"proxySecret"},
		},
		{
			name:         "truncated_proxy_long_empty_dsn",
			mgrDSN:       "",
			err:          errors.New(`clickhouse [dsn parse]: http_proxy: parse "http://u:proxySecret": invalid port ":proxySecret" after host`),
			wantContains: []string{`http://u:***`, `invalid port "***" after host`},
			wantAbsent:   []string{"proxySecret"},
		},
		{
			name:         "truncated_proxy_short_ab_mismatch_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New(`clickhouse [dsn parse]: http_proxy: parse "http://u:ab": invalid port ":ab" after host`),
			wantContains: []string{`http://u:***`, `invalid port "***" after host`},
			wantAbsent:   []string{`":ab"`, `http://u:ab`, ":ab"},
		},
		{
			name:         "truncated_proxy_short_ab_empty_dsn",
			mgrDSN:       "",
			err:          errors.New(`clickhouse [dsn parse]: http_proxy: parse "http://u:ab": invalid port ":ab" after host`),
			wantContains: []string{`http://u:***`, `invalid port "***" after host`},
			wantAbsent:   []string{`":ab"`, `http://u:ab`, ":ab"},
		},
		{
			name:         "truncated_proxy_short_a_mismatch_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New(`clickhouse [dsn parse]: http_proxy: parse "http://u:a": invalid port ":a" after host`),
			wantContains: []string{`http://u:***`, `invalid port "***" after host`},
			wantAbsent:   []string{`":a"`, `http://u:a`, ":a"},
		},
		{
			name:         "truncated_proxy_url_err_mismatch_dsn",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          &url.Error{Op: "parse", URL: "http://u:ab", Err: errors.New(`invalid port ":ab" after host`)},
			wantContains: []string{`http://u:***`, `invalid port "***" after host`},
			wantAbsent:   []string{`":ab"`, `http://u:ab`, ":ab"},
		},
		{
			name:         "non_credentialed_badport_sanitize_preserved",
			mgrDSN:       "clickhouse://other:pw@127.0.0.1:9000/default",
			err:          errors.New(`parse "clickhouse://127.0.0.1:badport/default": invalid port ":badport" after host`),
			wantContains: []string{`clickhouse://127.0.0.1:badport/default`, `invalid port ":badport" after host`},
			wantAbsent:   []string{"***"},
		},
		{
			name:         "portless_passwordless_http_proxy_with_email_preserved",
			mgrDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://proxy.local&email=a@b.com",
			err:          errors.New(`dial "clickhouse://127.0.0.1:9000/default?http_proxy=http://proxy.local&email=a@b.com": connection refused`),
			wantContains: []string{"http_proxy=http://proxy.local&email=a@b.com", "connection refused"},
			wantAbsent:   []string{"***"},
		},
		{
			name:         "runtime_quoted_numeric_q_eq_secret_no_port_scrubbed",
			mgrDSN:       "http://127.0.0.1:19999?x=secret@127.0.0.1/default",
			err:          errors.New(`ping ClickHouse: Post "http://default@127.0.0.1:19999?client_protocol_version=54460&x=secret%40127.0.0.1%2Fdefault": dial tcp 127.0.0.1:19999: connect: connection refused`),
			wantContains: []string{"ClickHouse", "dial tcp", "connection refused"},
			wantAbsent:   []string{"19999", "secret"},
		},
		{
			name:         "runtime_proxy_numeric_q_eq_proxySecret_no_port_scrubbed",
			mgrDSN:       "http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:19999?x=proxySecret@proxy",
			err:          errors.New(`ping ClickHouse: Post "http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:19999?x=proxySecret@proxy": proxyconnect tcp: dial tcp 127.0.0.1:19999: connect: connection refused`),
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy", "proxyconnect tcp"},
			wantAbsent:   []string{"19999", "proxySecret", ":pw@"},
		},
	}

	for _, tc := range sanitizeCases {
		t.Run("sanitize/"+tc.name, func(t *testing.T) {
			direct := sanitizeCHError(tc.err, tc.mgrDSN).Error()
			for _, absent := range tc.wantAbsent {
				if strings.Contains(direct, absent) {
					t.Fatalf("sanitizeCHError leaked %q in %q", absent, direct)
				}
			}
			for _, want := range tc.wantContains {
				if !strings.Contains(direct, want) {
					t.Fatalf("sanitizeCHError expected %q in %q", want, direct)
				}
			}

			if tc.mgrDSN == "" {
				return
			}
			d := &fakeDialer{}
			m := newTestCHManager(&fakeRuntimeSettings{}, tc.mgrDSN, d)
			q, state, err := m.ResolveWithState(ctx)
			if q == nil || state != CHStateConnected || err != nil {
				t.Fatalf("initial connect = (%v, %s, %v)", q, state, err)
			}
			m.InvalidateOnError(q, fmt.Errorf("dial tcp: %w", tc.err))
			_, state, invErr := m.ResolveWithState(ctx)
			if state != CHStateUnavailable || invErr == nil {
				t.Fatalf("after invalidate = (%s, %v)", state, invErr)
			}
			invMsg := invErr.Error()
			for _, absent := range tc.wantAbsent {
				if strings.Contains(invMsg, absent) {
					t.Fatalf("InvalidateOnError leaked %q in %q", absent, invMsg)
				}
			}
			for _, want := range tc.wantContains {
				if !strings.Contains(invMsg, want) {
					t.Fatalf("InvalidateOnError expected %q in %q", want, invMsg)
				}
			}
		})
	}
}

func TestCHDSNSanitizationIteration7Challenger6Cases(t *testing.T) {
	ctx := context.Background()

	// Loopback trap listener to prove 0 unintended TCP dials reach the numeric userinfo prefix.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen trap failed: %v", err)
	}
	var accepted atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})

	_, trapPort, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort(%q) failed: %v", ln.Addr().String(), err)
	}

	// 1. Challenges 1, 2, 3 via OpenClickHouse + ResolveWithState + trap listener (0 dials, 0 leaks)
	trapCases := []struct {
		name         string
		dsn          string
		wantAbsent   []string
		wantContains []string
	}{
		{
			name:         "c1_http_slash_q_secret_noport",
			dsn:          fmt.Sprintf("http://127.0.0.1:%s/ss?secret@127.0.0.1/default", trapPort),
			wantAbsent:   []string{trapPort, "secret"},
			wantContains: []string{"http://127.0.0.1:***@127.0.0.1/default"},
		},
		{
			name:         "c1_http_slash_hash_secret_noport",
			dsn:          fmt.Sprintf("http://127.0.0.1:%s/ss#secret@127.0.0.1/default", trapPort),
			wantAbsent:   []string{trapPort, "secret"},
			wantContains: []string{"http://127.0.0.1:***@127.0.0.1/default"},
		},
		{
			name:         "c1_ch_slash_hash_secret_noport",
			dsn:          fmt.Sprintf("clickhouse://127.0.0.1:%s/ss#secret@127.0.0.1/default", trapPort),
			wantAbsent:   []string{trapPort, "secret"},
			wantContains: []string{"clickhouse://127.0.0.1:***@127.0.0.1/default"},
		},
		{
			name:         "c1_proxy_slash_q_proxySecret_noport",
			dsn:          fmt.Sprintf("http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:%s/ss?proxySecret@proxy", trapPort),
			wantAbsent:   []string{trapPort, "proxySecret", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy"},
		},
		{
			name:         "c1_proxy_slash_hash_proxySecret_noport",
			dsn:          fmt.Sprintf("http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:%s/ss#proxySecret@proxy", trapPort),
			wantAbsent:   []string{trapPort, "proxySecret", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy"},
		},
		{
			name:         "c2_ch_hash_eq_secret_multilabel",
			dsn:          fmt.Sprintf("clickhouse://127.0.0.1:%s#x=secret@ch.internal", trapPort),
			wantAbsent:   []string{trapPort, "secret"},
			wantContains: []string{"clickhouse://127.0.0.1:***@ch.internal"},
		},
		{
			name:         "c2_http_hash_eq_secret_multilabel",
			dsn:          fmt.Sprintf("http://127.0.0.1:%s#x=secret@ch.internal", trapPort),
			wantAbsent:   []string{trapPort, "secret"},
			wantContains: []string{"http://127.0.0.1:***@ch.internal"},
		},
		{
			name:         "c3_proxy_q_amp_proxySecret_noport_proxy",
			dsn:          fmt.Sprintf("http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:%s?x=proxySecret&y=1@proxy", trapPort),
			wantAbsent:   []string{trapPort, "proxySecret", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy"},
		},
		{
			name:         "c3_proxy_q_amp_proxySecret_noport_127",
			dsn:          fmt.Sprintf("http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:%s?x=proxySecret&y=1@127.0.0.1", trapPort),
			wantAbsent:   []string{trapPort, "proxySecret", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@127.0.0.1"},
		},
	}

	for _, tc := range trapCases {
		t.Run("trap/"+tc.name, func(t *testing.T) {
			before := accepted.Load()
			_, openErr := OpenClickHouse(tc.dsn)
			if openErr == nil {
				t.Fatalf("OpenClickHouse(%q) unexpectedly succeeded", tc.dsn)
			}
			m := NewCHManager(NewRuntimeConfig(&fakeRuntimeSettings{}, true, tc.dsn))
			q, state, mgrErr := m.ResolveWithState(ctx)
			if q != nil || state != CHStateUnavailable || mgrErr == nil {
				t.Fatalf("ResolveWithState(%q) = (%v, %s, %v), want (nil, UNAVAILABLE, err)", tc.dsn, q, state, mgrErr)
			}
			after := accepted.Load()
			if after != before {
				t.Fatalf("UNINTENDED DIAL on trap port %s for %q (accepted %d -> %d)", trapPort, tc.dsn, before, after)
			}
			for _, labelAndMsg := range []struct {
				label string
				msg   string
			}{
				{"OpenClickHouse", openErr.Error()},
				{"ResolveWithState", mgrErr.Error()},
			} {
				for _, absent := range tc.wantAbsent {
					if strings.Contains(labelAndMsg.msg, absent) {
						t.Fatalf("%s leaked %q in %q", labelAndMsg.label, absent, labelAndMsg.msg)
					}
				}
				for _, want := range tc.wantContains {
					if !strings.Contains(labelAndMsg.msg, want) {
						t.Fatalf("%s expected %q in %q", labelAndMsg.label, want, labelAndMsg.msg)
					}
				}
			}
		})
	}

	// 2. Preservation checks for legitimate passwordless DSNs with '@' in query params
	t.Run("preservation", func(t *testing.T) {
		preserveDSNs := []struct {
			name    string
			dsn     string
			wantRed string
		}{
			{
				name:    "passwordless_email_query",
				dsn:     "clickhouse://127.0.0.1:9000/default?email=a@b.com",
				wantRed: "clickhouse://127.0.0.1:9000/default?email=a@b.com",
			},
			{
				name:    "passwordless_user_host_query_colon_at",
				dsn:     "clickhouse://default@127.0.0.1:9000/default?k=v:1@evil.com",
				wantRed: "clickhouse://default@127.0.0.1:9000/default?k=v:1@evil.com",
			},
			{
				name:    "passwordless_proxy_with_port_and_email_param",
				dsn:     "http://default:pw@127.0.0.1:18123/default?http_proxy=http://proxy.local:8080&email=a@b.com",
				wantRed: "http://default:***@127.0.0.1:18123/default?http_proxy=http://proxy.local:8080&email=a@b.com",
			},
			{
				name:    "passwordless_proxy_with_query_and_email_param",
				dsn:     "http://default:pw@127.0.0.1:18123/default?http_proxy=http://proxy.local:8080?x=1&email=a@b.com",
				wantRed: "http://default:***@127.0.0.1:18123/default?http_proxy=http://proxy.local:8080?x=1&email=a@b.com",
			},
		}
		for _, tc := range preserveDSNs {
			t.Run(tc.name, func(t *testing.T) {
				red, _, _ := redactClickHouseDSN(tc.dsn)
				if red != tc.wantRed {
					t.Fatalf("redactClickHouseDSN(%q) = %q, want %q", tc.dsn, red, tc.wantRed)
				}
				if hasUnsafeUserinfoSlashOrHash(tc.dsn) {
					t.Fatalf("hasUnsafeUserinfoSlashOrHash(%q) = true, want false", tc.dsn)
				}
			})
		}
	})

	// 3. Challenge 4: Real clickhouse.ParseDSN errors for #-truncated http_proxy with ?, /, :
	t.Run("real_parse_dsn_truncated_http_proxy", func(t *testing.T) {
		cases := []struct {
			name       string
			rawDSN     string
			wantAbsent []string
		}{
			{
				name:       "q_in_pw",
				rawDSN:     "clickhouse://127.0.0.1:9000/default?http_proxy=http://u:proxySecret?x=1#1@proxy:8080",
				wantAbsent: []string{"proxySecret", "http://u:proxySecret?x=1"},
			},
			{
				name:       "q_short_ab",
				rawDSN:     "clickhouse://127.0.0.1:9000/default?http_proxy=http://u:ab?x=1#1@proxy:8080",
				wantAbsent: []string{":ab", "http://u:ab?x=1"},
			},
			{
				name:       "slash_short_ab",
				rawDSN:     "clickhouse://127.0.0.1:9000/default?http_proxy=http://u:ab/path#1@proxy:8080",
				wantAbsent: []string{":ab", "http://u:ab/path"},
			},
			{
				name:       "colon_short_ab",
				rawDSN:     "clickhouse://127.0.0.1:9000/default?http_proxy=http://u:p:ab#1@proxy:8080",
				wantAbsent: []string{":ab", "p:ab", "http://u:p:ab"},
			},
			{
				name:       "colon_and_q_short_ab",
				rawDSN:     "clickhouse://127.0.0.1:9000/default?http_proxy=http://u:p:ab?x=1#1@proxy:8080",
				wantAbsent: []string{":ab", "p:ab", "http://u:p:ab?x=1"},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, parseErr := clickhouse.ParseDSN(tc.rawDSN)
				if parseErr == nil {
					t.Fatalf("clickhouse.ParseDSN(%q) unexpectedly succeeded", tc.rawDSN)
				}
				for _, mgrDSN := range []string{"clickhouse://other:pw@127.0.0.1:9000/default", ""} {
					direct := sanitizeCHError(parseErr, mgrDSN).Error()
					for _, absent := range tc.wantAbsent {
						if strings.Contains(direct, absent) {
							t.Fatalf("sanitizeCHError(mgrDSN=%q) leaked %q in %q", mgrDSN, absent, direct)
						}
					}
					if !strings.Contains(direct, "http://u:***") || !strings.Contains(direct, `invalid port "***" after host`) {
						t.Fatalf("sanitizeCHError(mgrDSN=%q) expected masked URL & port in %q", mgrDSN, direct)
					}

					d := &fakeDialer{}
					m := newTestCHManager(&fakeRuntimeSettings{}, mgrDSN, d)
					if mgrDSN != "" {
						q, state, err := m.ResolveWithState(ctx)
						if q == nil || state != CHStateConnected || err != nil {
							t.Fatalf("initial connect = (%v, %s, %v)", q, state, err)
						}
						m.InvalidateOnError(q, fmt.Errorf("dial tcp: %w", parseErr))
						_, state, invErr := m.ResolveWithState(ctx)
						if state != CHStateUnavailable || invErr == nil {
							t.Fatalf("after invalidate = (%s, %v)", state, invErr)
						}
						invMsg := invErr.Error()
						for _, absent := range tc.wantAbsent {
							if strings.Contains(invMsg, absent) {
								t.Fatalf("InvalidateOnError(mgrDSN=%q) leaked %q in %q", mgrDSN, absent, invMsg)
							}
						}
						if !strings.Contains(invMsg, "http://u:***") || !strings.Contains(invMsg, `invalid port "***" after host`) {
							t.Fatalf("InvalidateOnError(mgrDSN=%q) expected masked URL & port in %q", mgrDSN, invMsg)
						}
					}
				}
			})
		}

		// Non-credentialed badport outside http_proxy still preserves badport
		_, badPortErr := clickhouse.ParseDSN("clickhouse://127.0.0.1:badport/default")
		if badPortErr == nil {
			t.Fatal("expected badport parse error")
		}
		sanitizedBadPort := sanitizeCHError(badPortErr, "clickhouse://other:pw@127.0.0.1:9000/default").Error()
		if !strings.Contains(sanitizedBadPort, "badport") || strings.Contains(sanitizedBadPort, "***") {
			t.Fatalf("non-credentialed badport should stay preserved, got %q", sanitizedBadPort)
		}
	})
}

func TestCHDSNSanitizationIteration8Challenger7Cases(t *testing.T) {
	ctx := context.Background()

	// Loopback trap listener to prove 0 unintended TCP dials reach the numeric userinfo prefix.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen trap failed: %v", err)
	}
	var accepted atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})

	_, trapPort, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort(%q) failed: %v", ln.Addr().String(), err)
	}

	// 1. Challenge 1: '#' + '&' in unencoded http_proxy userinfo (trap listener + 19999 via OpenClickHouse & ResolveWithState)
	proxyHashAmpCases := []struct {
		name         string
		dsn          string
		wantAbsent   []string
		wantContains []string
	}{
		{
			name:         "trap_slash_hash_amp_noport",
			dsn:          fmt.Sprintf("http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:%s/ss#x=1&y=2@proxy", trapPort),
			wantAbsent:   []string{trapPort, ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy"},
		},
		{
			name:         "trap_slash_hash_amp_withport",
			dsn:          fmt.Sprintf("http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:%s/ss#x=1&y=2@proxy:8080", trapPort),
			wantAbsent:   []string{trapPort, ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy:8080"},
		},
		{
			name:         "trap_hash_amp_proxySecret_withport",
			dsn:          fmt.Sprintf("http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:%s#x=proxySecret&y=1@proxy:8080", trapPort),
			wantAbsent:   []string{trapPort, "proxySecret", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy:8080"},
		},
		{
			name:         "trap_hash_amp_proxySecret_noport",
			dsn:          fmt.Sprintf("http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:%s#x=proxySecret&y=1@proxy", trapPort),
			wantAbsent:   []string{trapPort, "proxySecret", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy"},
		},
		{
			name:         "19999_slash_hash_amp_noport",
			dsn:          "http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:19999/ss#x=1&y=2@proxy",
			wantAbsent:   []string{"19999", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy"},
		},
		{
			name:         "19999_slash_hash_amp_withport",
			dsn:          "http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:19999/ss#x=1&y=2@proxy:8080",
			wantAbsent:   []string{"19999", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy:8080"},
		},
		{
			name:         "19999_hash_amp_proxySecret_withport",
			dsn:          "http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:19999#x=proxySecret&y=1@proxy:8080",
			wantAbsent:   []string{"19999", "proxySecret", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy:8080"},
		},
		{
			name:         "19999_hash_amp_proxySecret_noport",
			dsn:          "http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:19999#x=proxySecret&y=1@proxy",
			wantAbsent:   []string{"19999", "proxySecret", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy"},
		},
	}

	for _, tc := range proxyHashAmpCases {
		t.Run("hash_amp/"+tc.name, func(t *testing.T) {
			before := accepted.Load()
			_, openErr := OpenClickHouse(tc.dsn)
			if openErr == nil {
				t.Fatalf("OpenClickHouse(%q) unexpectedly succeeded", tc.dsn)
			}
			m := NewCHManager(NewRuntimeConfig(&fakeRuntimeSettings{}, true, tc.dsn))
			q, state, mgrErr := m.ResolveWithState(ctx)
			if q != nil || state != CHStateUnavailable || mgrErr == nil {
				t.Fatalf("ResolveWithState(%q) = (%v, %s, %v), want (nil, UNAVAILABLE, err)", tc.dsn, q, state, mgrErr)
			}
			after := accepted.Load()
			if after != before {
				t.Fatalf("UNINTENDED DIAL on trap port %s for %q (accepted %d -> %d)", trapPort, tc.dsn, before, after)
			}
			for _, labelAndMsg := range []struct {
				label string
				msg   string
			}{
				{"OpenClickHouse", openErr.Error()},
				{"ResolveWithState", mgrErr.Error()},
			} {
				for _, absent := range tc.wantAbsent {
					if strings.Contains(labelAndMsg.msg, absent) {
						t.Fatalf("%s leaked %q in %q", labelAndMsg.label, absent, labelAndMsg.msg)
					}
				}
				for _, want := range tc.wantContains {
					if !strings.Contains(labelAndMsg.msg, want) {
						t.Fatalf("%s expected %q in %q", labelAndMsg.label, want, labelAndMsg.msg)
					}
				}
			}
		})
	}

	// 2. Challenge 2: #-truncated clickhouse.ParseDSN http_proxy errors with +/%20 (space) or RFC 3986 userinfo chars
	t.Run("truncated_http_proxy_userinfo_chars", func(t *testing.T) {
		cases := []struct {
			name         string
			rawDSN       string
			wantMasked   string
			wantAbsent   []string
			wantContains []string
		}{
			{
				name:         "plus_in_user_q_proxySecret",
				rawDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://user+1:proxySecret?x=1#1@proxy:8080",
				wantMasked:   "http://user 1:***",
				wantAbsent:   []string{"proxySecret", "http://user 1:proxySecret?x=1"},
				wantContains: []string{`invalid port "***" after host`},
			},
			{
				name:         "plus_in_user_q_short_ab",
				rawDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://user+1:ab?x=1#1@proxy:8080",
				wantMasked:   "http://user 1:***",
				wantAbsent:   []string{":ab", "ab?x=1", "http://user 1:ab?x=1"},
				wantContains: []string{`invalid port "***" after host`},
			},
			{
				name:         "pct20_in_user_q_short_ab",
				rawDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://user%201:ab?x=1#1@proxy:8080",
				wantMasked:   "http://user 1:***",
				wantAbsent:   []string{":ab", "ab?x=1", "http://user 1:ab?x=1"},
				wantContains: []string{`invalid port "***" after host`},
			},
			{
				name:         "rfc3986_subdelims_in_user_q_short_ab",
				rawDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://user~!$()*+,%3B=1:ab?x=1#1@proxy:8080",
				wantMasked:   "http://user~!$()* ,;=1:***",
				wantAbsent:   []string{":ab", "ab?x=1", "http://user~!$()* ,;=1:ab?x=1"},
				wantContains: []string{`invalid port "***" after host`},
			},
			{
				name:         "pct2b_plus_in_user_q_short_ab",
				rawDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://user%2B1:ab?x=1#1@proxy:8080",
				wantMasked:   "http://user+1:***",
				wantAbsent:   []string{":ab", "ab?x=1", "http://user+1:ab?x=1"},
				wantContains: []string{`invalid port "***" after host`},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, parseErr := clickhouse.ParseDSN(tc.rawDSN)
				if parseErr == nil {
					t.Fatalf("clickhouse.ParseDSN(%q) unexpectedly succeeded", tc.rawDSN)
				}
				for _, mgrDSN := range []string{"", "clickhouse://other:otherpw@127.0.0.1:9000/default"} {
					direct := sanitizeCHError(parseErr, mgrDSN).Error()
					for _, absent := range tc.wantAbsent {
						if strings.Contains(direct, absent) {
							t.Fatalf("sanitizeCHError(mgrDSN=%q) leaked %q in %q", mgrDSN, absent, direct)
						}
					}
					if !strings.Contains(direct, tc.wantMasked) {
						t.Fatalf("sanitizeCHError(mgrDSN=%q) expected %q in %q", mgrDSN, tc.wantMasked, direct)
					}
					for _, want := range tc.wantContains {
						if !strings.Contains(direct, want) {
							t.Fatalf("sanitizeCHError(mgrDSN=%q) expected %q in %q", mgrDSN, want, direct)
						}
					}

					if mgrDSN != "" {
						d := &fakeDialer{}
						m := newTestCHManager(&fakeRuntimeSettings{}, mgrDSN, d)
						q, state, err := m.ResolveWithState(ctx)
						if q == nil || state != CHStateConnected || err != nil {
							t.Fatalf("initial connect = (%v, %s, %v)", q, state, err)
						}
						m.InvalidateOnError(q, fmt.Errorf("dial tcp: %w", parseErr))
						_, state, invErr := m.ResolveWithState(ctx)
						if state != CHStateUnavailable || invErr == nil {
							t.Fatalf("after invalidate = (%s, %v)", state, invErr)
						}
						invMsg := invErr.Error()
						for _, absent := range tc.wantAbsent {
							if strings.Contains(invMsg, absent) {
								t.Fatalf("InvalidateOnError(mgrDSN=%q) leaked %q in %q", mgrDSN, absent, invMsg)
							}
						}
						if !strings.Contains(invMsg, tc.wantMasked) {
							t.Fatalf("InvalidateOnError(mgrDSN=%q) expected %q in %q", mgrDSN, tc.wantMasked, invMsg)
						}
						for _, want := range tc.wantContains {
							if !strings.Contains(invMsg, want) {
								t.Fatalf("InvalidateOnError(mgrDSN=%q) expected %q in %q", mgrDSN, want, invMsg)
							}
						}
					}
				}

				// Also verify maskEmbeddedURLsSafeWithSecrets directly on %q-quoted parse error.
				masked, _ := maskEmbeddedURLsSafeWithSecrets(parseErr.Error())
				for _, absent := range tc.wantAbsent {
					if strings.Contains(masked, absent) {
						t.Fatalf("maskEmbeddedURLsSafeWithSecrets leaked %q in %q", absent, masked)
					}
				}
				if !strings.Contains(masked, tc.wantMasked) || !strings.Contains(masked, `invalid port "***" after host`) {
					t.Fatalf("maskEmbeddedURLsSafeWithSecrets unexpected output: %q", masked)
				}
			})
		}
	})

	// 3. Preservation checks for non-credentialed badport and passwordless http_proxy + email=a@b.com
	t.Run("preservation", func(t *testing.T) {
		_, badPortErr := clickhouse.ParseDSN("clickhouse://127.0.0.1:badport/default")
		if badPortErr == nil {
			t.Fatal("expected badport parse error")
		}
		for _, mgrDSN := range []string{"", "clickhouse://other:otherpw@127.0.0.1:9000/default"} {
			got := sanitizeCHError(badPortErr, mgrDSN).Error()
			if !strings.Contains(got, "badport") || strings.Contains(got, "***") {
				t.Fatalf("badport(mgrDSN=%q) should stay preserved, got %q", mgrDSN, got)
			}
		}

		proxyEmailDSN := "clickhouse://127.0.0.1:9000/default?http_proxy=http://proxy.local:8080&email=a@b.com"
		red, _, changed := redactClickHouseDSN(proxyEmailDSN)
		if changed || red != proxyEmailDSN || hasUnsafeUserinfoSlashOrHash(proxyEmailDSN) {
			t.Fatalf("passwordless proxy+email modified or flagged unsafe: red=%q changed=%v unsafe=%v",
				red, changed, hasUnsafeUserinfoSlashOrHash(proxyEmailDSN))
		}
		sanitizedProxyEmail := sanitizeCHError(fmt.Errorf("dial %q: connection refused", proxyEmailDSN), proxyEmailDSN).Error()
		if !strings.Contains(sanitizedProxyEmail, "http_proxy=http://proxy.local:8080&email=a@b.com") || strings.Contains(sanitizedProxyEmail, "***") {
			t.Fatalf("passwordless proxy+email sanitize modified: %q", sanitizedProxyEmail)
		}
	})
}

func TestCHDSNSanitizationIteration9Challenger8Cases(t *testing.T) {
	ctx := context.Background()

	// Loopback trap listener to prove 0 unintended TCP dials reach the numeric userinfo prefix.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen trap failed: %v", err)
	}
	var accepted atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})

	_, trapPort, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort(%q) failed: %v", ln.Addr().String(), err)
	}

	// 1. Defect 1: '://' inside '#' fragment of unencoded http_proxy userinfo
	hashSchemeCases := []struct {
		name         string
		dsn          string
		wantAbsent   []string
		wantContains []string
	}{
		{
			name:         "trap_hash_url_amp_withport",
			dsn:          fmt.Sprintf("http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:%s#url=http://foo&y=1@proxy:8080", trapPort),
			wantAbsent:   []string{trapPort, "http://foo", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy:8080"},
		},
		{
			name:         "trap_hash_url_only_withport",
			dsn:          fmt.Sprintf("http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:%s#url=http://foo@proxy:8080", trapPort),
			wantAbsent:   []string{trapPort, "http://foo", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy:8080"},
		},
		{
			name:         "trap_slash_hash_url_withport",
			dsn:          fmt.Sprintf("http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:%s/ss#url=http://foo@proxy:8080", trapPort),
			wantAbsent:   []string{trapPort, "http://foo", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy:8080"},
		},
		{
			name:         "trap_slash_hash_url_amp_noport",
			dsn:          fmt.Sprintf("http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:%s/ss#url=http://foo&y=1@proxy", trapPort),
			wantAbsent:   []string{trapPort, "http://foo", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy"},
		},
		{
			name:         "19999_hash_url_amp_withport",
			dsn:          "http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:19999#url=http://foo&y=1@proxy:8080",
			wantAbsent:   []string{"19999", "http://foo", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy:8080"},
		},
		{
			name:         "19999_hash_url_only_withport",
			dsn:          "http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:19999#url=http://foo@proxy:8080",
			wantAbsent:   []string{"19999", "http://foo", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy:8080"},
		},
		{
			name:         "19999_slash_hash_url_withport",
			dsn:          "http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:19999/ss#url=http://foo@proxy:8080",
			wantAbsent:   []string{"19999", "http://foo", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy:8080"},
		},
		{
			name:         "19999_q_amp_hash_url_withport",
			dsn:          "http://default:pw@127.0.0.1:18123/default?http_proxy=http://127.0.0.1:19999?a=1&b=2#url=http://foo@proxy:8080",
			wantAbsent:   []string{"19999", "http://foo", ":pw@"},
			wantContains: []string{"http://default:***@127.0.0.1:18123/default", "http://127.0.0.1:***@proxy:8080"},
		},
	}

	for _, tc := range hashSchemeCases {
		t.Run("hash_scheme/"+tc.name, func(t *testing.T) {
			before := accepted.Load()
			_, openErr := OpenClickHouse(tc.dsn)
			if openErr == nil {
				t.Fatalf("OpenClickHouse(%q) unexpectedly succeeded", tc.dsn)
			}
			m := NewCHManager(NewRuntimeConfig(&fakeRuntimeSettings{}, true, tc.dsn))
			q, state, mgrErr := m.ResolveWithState(ctx)
			if q != nil || state != CHStateUnavailable || mgrErr == nil {
				t.Fatalf("ResolveWithState(%q) = (%v, %s, %v), want (nil, UNAVAILABLE, err)", tc.dsn, q, state, mgrErr)
			}
			after := accepted.Load()
			if after != before {
				t.Fatalf("UNINTENDED DIAL on trap port %s for %q (accepted %d -> %d)", trapPort, tc.dsn, before, after)
			}
			for _, labelAndMsg := range []struct {
				label string
				msg   string
			}{
				{"OpenClickHouse", openErr.Error()},
				{"ResolveWithState", mgrErr.Error()},
			} {
				for _, absent := range tc.wantAbsent {
					if strings.Contains(labelAndMsg.msg, absent) {
						t.Fatalf("%s leaked %q in %q", labelAndMsg.label, absent, labelAndMsg.msg)
					}
				}
				for _, want := range tc.wantContains {
					if !strings.Contains(labelAndMsg.msg, want) {
						t.Fatalf("%s expected %q in %q", labelAndMsg.label, want, labelAndMsg.msg)
					}
				}
			}
		})
	}

	// 2. Defect 2: '@' in /path or ?query of #-truncated clickhouse.ParseDSN http_proxy errors
	t.Run("truncated_http_proxy_at_in_path_or_query", func(t *testing.T) {
		cases := []struct {
			name         string
			rawDSN       string
			wantMasked   string
			wantAbsent   []string
			wantContains []string
		}{
			{
				name:         "plus_user_ab_email_a_at_b",
				rawDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://user+1:ab?email=a@b#1@proxy:8080",
				wantMasked:   "http://user 1:***",
				wantAbsent:   []string{":ab", "ab?email=a@b", "email=a@b"},
				wantContains: []string{`invalid port "***" after host`},
			},
			{
				name:         "plus_user_ab_email_a_at_b_com",
				rawDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://user+1:ab?email=a@b.com#1@proxy:8080",
				wantMasked:   "http://user 1:***",
				wantAbsent:   []string{":ab", "ab?email=a@b.com", "email=a@b.com"},
				wantContains: []string{`invalid port "***" after host`},
			},
			{
				name:         "plain_user1_ab_email_a_at_b_com",
				rawDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://user1:ab?email=a@b.com#1@proxy:8080",
				wantMasked:   "http://user1:***",
				wantAbsent:   []string{":ab", "ab?email=a@b.com", "email=a@b.com"},
				wantContains: []string{`invalid port "***" after host`},
			},
			{
				name:         "plus_user_ab_path_a_at_b",
				rawDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://user+1:ab/a@b#1@proxy:8080",
				wantMasked:   "http://user 1:***",
				wantAbsent:   []string{":ab", "ab/a@b", "/a@b"},
				wantContains: []string{`invalid port "***" after host`},
			},
			{
				name:         "plus_user_1char_a_path_b_at_c",
				rawDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://user+1:a/b@c#1@proxy:8080",
				wantMasked:   "http://user 1:***",
				wantAbsent:   []string{`":a"`, "a/b@c", "/b@c"},
				wantContains: []string{`invalid port "***" after host`},
			},
			{
				name:         "plus_user_multi_colon_p_ab_email_a_at_b",
				rawDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://user+1:p:ab?email=a@b#1@proxy:8080",
				wantMasked:   "http://user 1:***",
				wantAbsent:   []string{":ab", "p:ab", "email=a@b"},
				wantContains: []string{`invalid port "***" after host`},
			},
			{
				name:         "ip_host_ab_email_a_at_b",
				rawDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://127.0.0.1:ab?email=a@b#1@proxy:8080",
				wantMasked:   "http://127.0.0.1:***",
				wantAbsent:   []string{":ab", "ab?email=a@b", "email=a@b"},
				wantContains: []string{`invalid port "***" after host`},
			},
			{
				name:         "plus_user_ab_q_x_amp_email_pct26",
				rawDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://user+1:ab?x=1%26email=a@b.com#1@proxy:8080",
				wantMasked:   "http://user 1:***",
				wantAbsent:   []string{":ab", "ab?x=1", "email=a@b.com"},
				wantContains: []string{`invalid port "***" after host`},
			},
			{
				name:         "plus_user_ab_q_x_raw_amp_email",
				rawDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://user+1:ab?x=1&email=a@b.com#1@proxy:8080",
				wantMasked:   "http://user 1:***",
				wantAbsent:   []string{":ab", "ab?x=1"},
				wantContains: []string{`invalid port "***" after host`},
			},
			{
				name:         "plus_user_ab_path_a_at_b_slash_c",
				rawDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://user+1:ab/a@b/c#1@proxy:8080",
				wantMasked:   "http://user 1:***",
				wantAbsent:   []string{":ab", "ab/a"},
				wantContains: []string{`invalid port "***" after host`},
			},
			{
				name:         "plus_user_ab_email_a_at_127_0_0_1",
				rawDSN:       "clickhouse://127.0.0.1:9000/default?http_proxy=http://user+1:ab?email=a@127.0.0.1#1@proxy:8080",
				wantMasked:   "http://user 1:***",
				wantAbsent:   []string{":ab", "ab?email=a"},
				wantContains: []string{`invalid port "***" after host`},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, parseErr := clickhouse.ParseDSN(tc.rawDSN)
				if parseErr == nil {
					t.Fatalf("clickhouse.ParseDSN(%q) unexpectedly succeeded", tc.rawDSN)
				}
				mgrDSNs := []string{
					"",
					tc.rawDSN,
					"clickhouse://other:otherpw@127.0.0.1:9000/default",
				}
				for _, mgrDSN := range mgrDSNs {
					direct := sanitizeCHError(parseErr, mgrDSN).Error()
					for _, absent := range tc.wantAbsent {
						if strings.Contains(direct, absent) {
							t.Fatalf("sanitizeCHError(mgrDSN=%q) leaked %q in %q", mgrDSN, absent, direct)
						}
					}
					if !strings.Contains(direct, tc.wantMasked) {
						t.Fatalf("sanitizeCHError(mgrDSN=%q) expected %q in %q", mgrDSN, tc.wantMasked, direct)
					}
					for _, want := range tc.wantContains {
						if !strings.Contains(direct, want) {
							t.Fatalf("sanitizeCHError(mgrDSN=%q) expected %q in %q", mgrDSN, want, direct)
						}
					}

					if mgrDSN != "" {
						d := &fakeDialer{}
						m := newTestCHManager(&fakeRuntimeSettings{}, mgrDSN, d)
						q, state, err := m.ResolveWithState(ctx)
						if q == nil || state != CHStateConnected || err != nil {
							t.Fatalf("initial connect = (%v, %s, %v)", q, state, err)
						}
						m.InvalidateOnError(q, fmt.Errorf("dial tcp: %w", parseErr))
						_, state, invErr := m.ResolveWithState(ctx)
						if state != CHStateUnavailable || invErr == nil {
							t.Fatalf("after invalidate = (%s, %v)", state, invErr)
						}
						invMsg := invErr.Error()
						for _, absent := range tc.wantAbsent {
							if strings.Contains(invMsg, absent) {
								t.Fatalf("InvalidateOnError(mgrDSN=%q) leaked %q in %q", mgrDSN, absent, invMsg)
							}
						}
						if !strings.Contains(invMsg, tc.wantMasked) {
							t.Fatalf("InvalidateOnError(mgrDSN=%q) expected %q in %q", mgrDSN, tc.wantMasked, invMsg)
						}
						for _, want := range tc.wantContains {
							if !strings.Contains(invMsg, want) {
								t.Fatalf("InvalidateOnError(mgrDSN=%q) expected %q in %q", mgrDSN, want, invMsg)
							}
						}
					}
				}

				masked, _ := maskEmbeddedURLsSafeWithSecrets(parseErr.Error())
				for _, absent := range tc.wantAbsent {
					if strings.Contains(masked, absent) {
						t.Fatalf("maskEmbeddedURLsSafeWithSecrets leaked %q in %q", absent, masked)
					}
				}
				if !strings.Contains(masked, tc.wantMasked) || !strings.Contains(masked, `invalid port "***" after host`) {
					t.Fatalf("maskEmbeddedURLsSafeWithSecrets unexpected output: %q", masked)
				}
			})
		}
	})

	// 3. Preservation checks for legitimate passwordless URLs with '@' in query/path and non-credentialed badport
	t.Run("preservation", func(t *testing.T) {
		preserveDSNs := []string{
			"clickhouse://127.0.0.1:9000/default?http_proxy=http://proxy.local:8080?email=a@b.com",
			"clickhouse://127.0.0.1:9000/default?http_proxy=http://proxy.local:8080/a@b",
			"clickhouse://127.0.0.1:9000/default?http_proxy=http://proxy.local:8080&email=a@b.com",
			"clickhouse://127.0.0.1:9000/default?http_proxy=http://proxy.local:8080&other=http://example.com",
			"clickhouse://127.0.0.1:9000/default?http_proxy=http://proxy.local:8080&other=http://example.com/a@b",
			"clickhouse://default@127.0.0.1:9000/default?k=v:1@evil.com",
		}
		for _, dsn := range preserveDSNs {
			red, _, changed := redactClickHouseDSN(dsn)
			if changed || red != dsn || hasUnsafeUserinfoSlashOrHash(dsn) {
				t.Fatalf("preserved DSN %q modified or flagged unsafe: red=%q changed=%v unsafe=%v",
					dsn, red, changed, hasUnsafeUserinfoSlashOrHash(dsn))
			}
			san := sanitizeCHError(fmt.Errorf("dial %q: connection refused", dsn), dsn).Error()
			if !strings.Contains(san, dsn) || strings.Contains(san, "***") {
				t.Fatalf("sanitizeCHError modified preserved DSN %q: %q", dsn, san)
			}
		}

		for _, proxyErr := range []struct {
			raw     string
			wantSub string
		}{
			{
				raw:     `clickhouse [dsn parse]: http_proxy: parse "http://proxy.local:8080?email=a@b.com": timeout`,
				wantSub: `http://proxy.local:8080?email=a@b.com`,
			},
			{
				raw:     `clickhouse [dsn parse]: http_proxy: parse "http://proxy.local:8080/a@b": timeout`,
				wantSub: `http://proxy.local:8080/a@b`,
			},
			{
				raw:     `clickhouse [dsn parse]: http_proxy: parse "http://user 1:123?email=a@b.com": invalid character " " in host name`,
				wantSub: `http://user 1:123?email=a@b.com`,
			},
		} {
			for _, mgrDSN := range []string{"", "clickhouse://other:otherpw@127.0.0.1:9000/default"} {
				got := sanitizeCHError(errors.New(proxyErr.raw), mgrDSN).Error()
				if !strings.Contains(got, proxyErr.wantSub) || strings.Contains(got, "***") {
					t.Fatalf("sanitizeCHError(mgrDSN=%q) over-redacted %q -> %q", mgrDSN, proxyErr.raw, got)
				}
			}
			masked, _ := maskEmbeddedURLsSafeWithSecrets(proxyErr.raw)
			if !strings.Contains(masked, proxyErr.wantSub) || strings.Contains(masked, "***") {
				t.Fatalf("maskEmbeddedURLsSafeWithSecrets over-redacted %q -> %q", proxyErr.raw, masked)
			}
		}

		_, badPortErr := clickhouse.ParseDSN("clickhouse://127.0.0.1:badport/default")
		if badPortErr == nil {
			t.Fatal("expected badport parse error")
		}
		for _, mgrDSN := range []string{"", "clickhouse://other:otherpw@127.0.0.1:9000/default"} {
			got := sanitizeCHError(badPortErr, mgrDSN).Error()
			if !strings.Contains(got, "badport") || strings.Contains(got, "***") {
				t.Fatalf("badport(mgrDSN=%q) should stay preserved, got %q", mgrDSN, got)
			}
		}
	})
}
