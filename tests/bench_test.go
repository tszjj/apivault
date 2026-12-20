package tests

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"apivault/internal/model"
)

func envInt(name string, def int) int {
	if v := os.Getenv(name); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

// percentile 返回 p 分位数（0..1），采用最近秩法。
func percentile(durs []time.Duration, p float64) time.Duration {
	if len(durs) == 0 {
		return 0
	}
	sorted := append([]time.Duration(nil), durs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	idx := int(float64(len(sorted)-1) * p)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func avgDuration(durs []time.Duration) time.Duration {
	if len(durs) == 0 {
		return 0
	}
	var total time.Duration
	for _, d := range durs {
		total += d
	}
	return total / time.Duration(len(durs))
}

func maxDuration(durs []time.Duration) time.Duration {
	var m time.Duration
	for _, d := range durs {
		if d > m {
			m = d
		}
	}
	return m
}

func logLatency(t *testing.T, label string, durs []time.Duration) {
	t.Helper()
	line := fmt.Sprintf("[BENCH] %-32s n=%-3d p50=%-9s p95=%-9s avg=%-9s max=%-9s",
		label, len(durs), percentile(durs, 0.50), percentile(durs, 0.95), avgDuration(durs), maxDuration(durs))
	t.Log(line)
	fmt.Println(line)
}

// runPool 以固定并发度执行 total 个任务（fn 参数为任务序号）。
func runPool(workers, total int, fn func(i int) error) error {
	if workers < 1 {
		workers = 1
	}
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
		counter  atomic.Int64
	)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(counter.Add(1)) - 1
				if i >= total {
					return
				}
				if err := fn(i); err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = fmt.Errorf("第 %d 项: %w", i, err)
					}
					mu.Unlock()
					return
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}

var benchTagPool = []string{"支付", "订单", "用户", "搜索", "消息", "结算", "风控", "内容"}

func benchTags(i int) []string {
	t1 := benchTagPool[i%len(benchTagPool)]
	t2 := benchTagPool[(i/7+3)%len(benchTagPool)]
	if t1 == t2 {
		return []string{t1}
	}
	return []string{t1, t2}
}

// TestBenchSearchAndGetAPI 是可选基准测试（默认跳过，RUN_BENCH=1 时运行；推荐用 scripts/bench.ps1）。
//
// 默认规模：BENCH_SERVICES=1000、BENCH_ENDPOINTS_PER_SERVICE=10（共 10000 端点）。
// 可通过环境变量下调（例如快速验证：BENCH_SERVICES=200 BENCH_ENDPOINTS_PER_SERVICE=10）。
// 断言（本地环境放宽）：管理端搜索 p95 < 200ms（需求目标 100ms）、MCP search_apis p95 < 200ms、MCP get_api p95 < 500ms。
func TestBenchSearchAndGetAPI(t *testing.T) {
	if os.Getenv("RUN_BENCH") != "1" {
		t.Skip("基准测试默认跳过：设置 RUN_BENCH=1 后运行（或使用 scripts/bench.ps1）")
	}
	nServices := envInt("BENCH_SERVICES", 1000)
	epsPer := envInt("BENCH_ENDPOINTS_PER_SERVICE", 10)
	workers := envInt("BENCH_CONCURRENCY", 4)
	iters := envInt("BENCH_ITER", 50)

	srv := startServer(t, serverOpts{
		InitialAdminPassword: testAdminPassword,
		RateLimitRPM:         100000,
		RateLimitBurst:       100000,
		DataDir:              os.Getenv("BENCH_DATA_DIR"),
		LogLevel:             "warn",
	})
	admin := newClient(t, srv.BaseURL, true)
	admin.mustLogin(testAdminPassword)

	// ---- 1. 造数据（通过管理 API，并发）----
	seedStart := time.Now()
	svcIDs := make([]int64, nServices)
	err := runPool(workers, nServices, func(i int) error {
		body := map[string]any{
			"name":     fmt.Sprintf("bench-svc-%04d", i),
			"website":  fmt.Sprintf("https://bench-%04d.example.com", i),
			"docs_url": fmt.Sprintf("https://docs.bench-%04d.example.com/api", i),
			"notes":    fmt.Sprintf("基准数据集服务 %d，用于搜索与 MCP 调用延迟测量", i),
			"tags":     benchTags(i),
		}
		r, err := admin.tryRequest("POST", "/api/v1/services", body, nil)
		if err != nil {
			return err
		}
		if r.Status != 201 {
			return fmt.Errorf("创建服务 HTTP %d: %s", r.Status, truncateStr(r.text(), 200))
		}
		var svc model.Service
		if err := json.Unmarshal(r.Body, &svc); err != nil {
			return fmt.Errorf("解析服务响应失败: %w", err)
		}
		svcIDs[i] = svc.ID
		return nil
	})
	if err != nil {
		t.Fatalf("造数据（服务）失败: %v", err)
	}

	methods := []string{"GET", "POST", "PUT", "DELETE", "PATCH"}
	err = runPool(workers, nServices*epsPer, func(k int) error {
		si := k / epsPer
		ei := k % epsPer
		r, err := admin.tryRequest("POST", fmt.Sprintf("/api/v1/services/%d/endpoints", svcIDs[si]), map[string]any{
			"name":        fmt.Sprintf("基准端点-%d-%d", si, ei),
			"method":      methods[(si+ei)%len(methods)],
			"url":         fmt.Sprintf("https://bench.example.com/v1/svc/%d/resource/%d", si, ei),
			"params_desc": "id,page,size",
			"notes":       "基准数据",
		}, nil)
		if err != nil {
			return err
		}
		if r.Status != 201 {
			return fmt.Errorf("创建端点 HTTP %d: %s", r.Status, truncateStr(r.text(), 200))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("造数据（端点）失败: %v", err)
	}
	seedDur := time.Since(seedStart)

	// 校验数据集规模
	var lr listResp[model.Service]
	admin.get("/api/v1/services?page_size=1").expect(t, 200).decode(t, &lr)
	if lr.Total != nServices {
		t.Fatalf("数据集服务数应为 %d，实际 %d", nServices, lr.Total)
	}
	detail0 := getServiceDetail(t, admin, svcIDs[0])
	if detail0.EndpointCount != epsPer {
		t.Fatalf("基准服务 0 的端点数应为 %d，实际 %d", epsPer, detail0.EndpointCount)
	}
	header := fmt.Sprintf("[BENCH] 数据集: %d 服务 / %d 端点，造数据耗时 %s（并发 %d）", nServices, nServices*epsPer, seedDur.Round(time.Millisecond), workers)
	t.Log(header)
	fmt.Println(header)

	measure := func(label string, n int, fn func(i int) error) []time.Duration {
		t.Helper()
		durs := make([]time.Duration, 0, n)
		for i := 0; i < n; i++ {
			t0 := time.Now()
			if err := fn(i); err != nil {
				t.Fatalf("%s 第 %d 次测量失败: %v", label, i, err)
			}
			durs = append(durs, time.Since(t0))
		}
		return durs
	}

	// ---- 2. 管理端搜索接口（目标 p95 < 100ms，断言放宽到 200ms）----
	httpKeyword := measure("HTTP 搜索 q=服务名", iters, func(i int) error {
		r, err := admin.tryRequest("GET", fmt.Sprintf("/api/v1/services?q=bench-svc-%04d", (i*37)%nServices), nil, nil)
		if err != nil {
			return err
		}
		if r.Status != 200 {
			return fmt.Errorf("HTTP %d", r.Status)
		}
		return nil
	})
	httpBroad := measure("HTTP 搜索 q=bench（宽匹配）", iters, func(i int) error {
		r, err := admin.tryRequest("GET", fmt.Sprintf("/api/v1/services?q=bench&page=%d&page_size=20", 1+i%20), nil, nil)
		if err != nil {
			return err
		}
		if r.Status != 200 {
			return fmt.Errorf("HTTP %d", r.Status)
		}
		return nil
	})
	httpTag := measure("HTTP 搜索 tag=支付", iters, func(i int) error {
		r, err := admin.tryRequest("GET", fmt.Sprintf("/api/v1/services?tag=%s&page=%d&page_size=20", queryEscape("支付"), 1+i%10), nil, nil)
		if err != nil {
			return err
		}
		if r.Status != 200 {
			return fmt.Errorf("HTTP %d", r.Status)
		}
		return nil
	})
	logLatency(t, "HTTP GET /services q=服务名", httpKeyword)
	logLatency(t, "HTTP GET /services q=bench(宽匹配)", httpBroad)
	logLatency(t, "HTTP GET /services tag=支付", httpTag)

	// ---- 3. MCP search_apis / get_api（目标 p95 < 200ms，断言放宽）----
	_, tokenPlain, _ := admin.createToken("bench-agent-" + randSuffix())
	cs := connectMCP(t, srv, tokenPlain, nil)
	mcpCall := func(name string, args map[string]any) error {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			return err
		}
		if res == nil || res.IsError {
			return fmt.Errorf("工具 %s 返回错误: %s", name, toolResultText(res))
		}
		return nil
	}
	// 预热
	if err := mcpCall("search_apis", map[string]any{"keyword": "bench-svc-0", "limit": 20}); err != nil {
		t.Fatalf("MCP 预热 search_apis 失败: %v", err)
	}
	if err := mcpCall("get_api", map[string]any{"id": svcIDs[0]}); err != nil {
		t.Fatalf("MCP 预热 get_api 失败: %v", err)
	}

	mcpSearch := measure("MCP search_apis", iters, func(i int) error {
		return mcpCall("search_apis", map[string]any{"keyword": fmt.Sprintf("bench-svc-%04d", (i*7)%nServices), "limit": 20})
	})
	mcpGetAPI := measure("MCP get_api（每服务 10 端点）", iters, func(i int) error {
		return mcpCall("get_api", map[string]any{"id": svcIDs[(i*37)%nServices]})
	})
	publicAPI := measure("MCP get_api（按名称）", iters, func(i int) error {
		return mcpCall("get_api", map[string]any{"name": fmt.Sprintf("BENCH-SVC-%04d", (i*53)%nServices)})
	})
	logLatency(t, "MCP search_apis", mcpSearch)
	logLatency(t, "MCP get_api(id)", mcpGetAPI)
	logLatency(t, "MCP get_api(name)", publicAPI)

	// ---- 4. 断言（宽松上限，本地环境）----
	const (
		httpSearchLimit = 200 * time.Millisecond
		mcpSearchLimit  = 200 * time.Millisecond
		mcpGetAPILimit  = 500 * time.Millisecond
	)
	if p95 := percentile(httpKeyword, 0.95); p95 > httpSearchLimit {
		t.Errorf("管理端搜索 q=服务名 p95=%s 超过上限 %s", p95, httpSearchLimit)
	}
	if p95 := percentile(httpBroad, 0.95); p95 > httpSearchLimit {
		t.Errorf("管理端搜索 q=bench（宽匹配）p95=%s 超过上限 %s", p95, httpSearchLimit)
	}
	if p95 := percentile(httpTag, 0.95); p95 > httpSearchLimit {
		t.Errorf("管理端搜索 tag=支付 p95=%s 超过上限 %s", p95, httpSearchLimit)
	}
	if p95 := percentile(mcpSearch, 0.95); p95 > mcpSearchLimit {
		t.Errorf("MCP search_apis p95=%s 超过上限 %s", p95, mcpSearchLimit)
	}
	if p95 := percentile(mcpGetAPI, 0.95); p95 > mcpGetAPILimit {
		t.Errorf("MCP get_api(id) p95=%s 超过上限 %s", p95, mcpGetAPILimit)
	}
	if p95 := percentile(mcpGetAPI, 0.95); p95 > 200*time.Millisecond {
		t.Logf("[BENCH] 注意: MCP get_api p95=%s 超过需求目标 200ms（测试上限已放宽为 500ms）", p95)
	}
	if p95 := percentile(httpKeyword, 0.95); p95 > 100*time.Millisecond {
		t.Logf("[BENCH] 注意: 管理端搜索 p95=%s 超过需求目标 100ms（测试上限已放宽为 200ms）", p95)
	}
}
