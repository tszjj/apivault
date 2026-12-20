package mcpserver

import (
	"testing"
	"time"
)

func TestIPRateLimiterBurstAndRefill(t *testing.T) {
	l := newIPRateLimiter(60, 3) // 1 token/s，突发 3
	now := time.Unix(1700000000, 0)
	l.now = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		if !l.allow("1.1.1.1") {
			t.Fatalf("第 %d 次请求应放行", i+1)
		}
	}
	if l.allow("1.1.1.1") {
		t.Fatal("突发耗尽后应被限流")
	}
	// 1 秒后补充 1 个令牌
	now = now.Add(time.Second)
	if !l.allow("1.1.1.1") {
		t.Fatal("1 秒后应补充 1 个令牌")
	}
	if l.allow("1.1.1.1") {
		t.Fatal("补充的令牌消耗后应再次被限流")
	}
	// 按 IP 隔离：其他 IP 不受影响
	if !l.allow("2.2.2.2") {
		t.Fatal("其他 IP 应独立计数")
	}
}

func TestIPRateLimiterDefaults(t *testing.T) {
	l := newIPRateLimiter(0, 0)
	if l.ratePerSec != 1.0 || l.burst != 20 {
		t.Fatalf("默认值错误: rate=%v burst=%v", l.ratePerSec, l.burst)
	}
	now := time.Unix(1700000000, 0)
	l.now = func() time.Time { return now }
	for i := 0; i < 20; i++ {
		if !l.allow("9.9.9.9") {
			t.Fatalf("默认突发 20 内第 %d 次应放行", i+1)
		}
	}
	if l.allow("9.9.9.9") {
		t.Fatal("默认突发耗尽后应被限流")
	}
}

func TestIPRateLimiterRelease(t *testing.T) {
	l := newIPRateLimiter(60, 1)
	now := time.Unix(1700000000, 0)
	l.now = func() time.Time { return now }

	if !l.allow("1.1.1.1") {
		t.Fatal("首次应放行")
	}
	if l.allow("1.1.1.1") {
		t.Fatal("第二次应被限流")
	}
	// 鉴权成功后归还令牌：不应超过 burst 上限
	l.release("1.1.1.1")
	l.release("1.1.1.1")
	if !l.allow("1.1.1.1") {
		t.Fatal("归还后应重新放行")
	}
	if l.allow("1.1.1.1") {
		t.Fatal("归还不得超过 burst 上限")
	}
	// 不存在的 IP 归还不报错
	l.release("8.8.8.8")
}

func TestIPRateLimiterPruneAndEvict(t *testing.T) {
	l := newIPRateLimiter(60, 1)
	now := time.Unix(1700000000, 0)
	l.now = func() time.Time { return now }

	// 填满条目上限
	for i := 0; i < ipLimiterMaxEntries; i++ {
		l.allow(ipKey(i))
	}
	l.mu.Lock()
	n := len(l.buckets)
	l.mu.Unlock()
	if n != ipLimiterMaxEntries {
		t.Fatalf("桶数量应为 %d，实际 %d", ipLimiterMaxEntries, n)
	}

	// 空闲超过 TTL 且已回满 → 触发 pruneLocked
	now = now.Add(20 * time.Minute)
	l.allow("trigger-prune")
	l.mu.Lock()
	n = len(l.buckets)
	l.mu.Unlock()
	if n > 2 {
		t.Fatalf("空闲桶应被清理，仍有 %d 个", n)
	}

	// 条目超上限且无法清理 → 触发 evictOldestLocked
	l2 := newIPRateLimiter(60, 1)
	now2 := time.Unix(1700000000, 0)
	l2.now = func() time.Time { return now2 }
	for i := 0; i < ipLimiterMaxEntries+10; i++ {
		l2.allow(ipKey(i))
	}
	l2.mu.Lock()
	n2 := len(l2.buckets)
	l2.mu.Unlock()
	if n2 > ipLimiterMaxEntries {
		t.Fatalf("条目数应被限制在 %d 以内，实际 %d", ipLimiterMaxEntries, n2)
	}
}

func TestAuditSamplerWindow(t *testing.T) {
	a := newAuditSampler(60*time.Second, 4)
	now := time.Unix(1700000000, 0)
	a.now = func() time.Time { return now }

	allowed, skipped := a.allow("1.1.1.1")
	if !allowed || skipped != 0 {
		t.Fatalf("首次应允许写入: allowed=%v skipped=%d", allowed, skipped)
	}
	// 窗口内同 IP 只写 1 条，其余跳过并计数
	for i := 1; i <= 3; i++ {
		allowed, skipped = a.allow("1.1.1.1")
		if allowed {
			t.Fatalf("窗口内第 %d 次不应再写审计", i+1)
		}
		if skipped != i {
			t.Fatalf("跳过计数应为 %d，实际 %d", i, skipped)
		}
	}
	// 其他 IP 独立
	if allowed, _ := a.allow("2.2.2.2"); !allowed {
		t.Fatal("其他 IP 应独立允许写入")
	}
	// 窗口结束后重新允许
	now = now.Add(61 * time.Second)
	if allowed, _ := a.allow("1.1.1.1"); !allowed {
		t.Fatal("窗口结束后应重新允许写入")
	}
}

func TestAuditSamplerDefaults(t *testing.T) {
	a := newAuditSampler(0, 0)
	if a.window != auditSamplerWindow || a.maxEntries != auditSamplerMaxEntries {
		t.Fatalf("默认值错误: window=%v max=%d", a.window, a.maxEntries)
	}
}

func TestAuditSamplerPruneAndEvict(t *testing.T) {
	a := newAuditSampler(60*time.Second, 4)
	now := time.Unix(1700000000, 0)
	a.now = func() time.Time { return now }

	for i := 0; i < a.maxEntries; i++ {
		a.allow(ipKey(i))
	}
	// 超过窗口 10 倍 → 触发 pruneLocked
	now = now.Add(61 * time.Second * 11)
	a.allow("trigger-prune")
	a.mu.Lock()
	n := len(a.entries)
	a.mu.Unlock()
	if n > 2 {
		t.Fatalf("过期条目应被清理，仍有 %d 个", n)
	}

	// 条目超上限且无法清理 → 触发 evictOldestLocked
	a2 := newAuditSampler(60*time.Second, 4)
	now2 := time.Unix(1700000000, 0)
	a2.now = func() time.Time { return now2 }
	for i := 0; i < 50; i++ {
		a2.allow(ipKey(i))
	}
	a2.mu.Lock()
	n2 := len(a2.entries)
	a2.mu.Unlock()
	if n2 > a2.maxEntries {
		t.Fatalf("条目数应被限制在 %d 以内，实际 %d", a2.maxEntries, n2)
	}
}

// ipKey 生成互不相同的 IP 字符串（用于构造大量条目）。
func ipKey(i int) string {
	return "10.0." + string(rune('a'+i/256)) + string(rune('a'+i%256))
}
