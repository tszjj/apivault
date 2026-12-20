package mcpserver

import (
	"testing"
	"time"
)

func TestRateLimiterBurstAndRefill(t *testing.T) {
	l := newRateLimiter(60, 3) // 1 token/s，突发 3
	now := time.Unix(1700000000, 0)
	l.now = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		if !l.allow(1) {
			t.Fatalf("第 %d 次请求应放行", i+1)
		}
	}
	if l.allow(1) {
		t.Fatal("突发耗尽后应被限流")
	}

	// 1 秒后补充 1 个令牌
	now = now.Add(time.Second)
	if !l.allow(1) {
		t.Fatal("1 秒后应补充 1 个令牌")
	}
	if l.allow(1) {
		t.Fatal("补充的令牌消耗后应再次被限流")
	}

	// 10 秒后最多补满到 burst=3（而非 12）
	now = now.Add(10 * time.Second)
	for i := 0; i < 3; i++ {
		if !l.allow(1) {
			t.Fatalf("回满后第 %d 次请求应放行", i+1)
		}
	}
	if l.allow(1) {
		t.Fatal("回满后应受突发上限约束")
	}
}

func TestRateLimiterPerTokenIsolation(t *testing.T) {
	l := newRateLimiter(60, 1)
	now := time.Unix(1700000000, 0)
	l.now = func() time.Time { return now }

	if !l.allow(1) {
		t.Fatal("token 1 首次应放行")
	}
	if l.allow(1) {
		t.Fatal("token 1 第二次应被限流")
	}
	if !l.allow(2) {
		t.Fatal("token 2 应独立计数，首次放行")
	}
	if !l.allow(3) {
		t.Fatal("token 3 应独立计数，首次放行")
	}
}

func TestRateLimiterDefaults(t *testing.T) {
	l := newRateLimiter(0, 0)
	if l.ratePerSec != 1.0 || l.burst != 20 {
		t.Fatalf("默认值错误: rate=%v burst=%v", l.ratePerSec, l.burst)
	}
	// 突发 20 次全部放行
	now := time.Unix(1700000000, 0)
	l.now = func() time.Time { return now }
	for i := 0; i < 20; i++ {
		if !l.allow(9) {
			t.Fatalf("默认突发 20 内第 %d 次应放行", i+1)
		}
	}
	if l.allow(9) {
		t.Fatal("默认突发耗尽后应被限流")
	}
}

func TestRateLimiterPrune(t *testing.T) {
	l := newRateLimiter(60, 1)
	now := time.Unix(1700000000, 0)
	l.now = func() time.Time { return now }

	for id := int64(1); id <= 2000; id++ {
		l.allow(id) // 每个桶各消耗 1 个令牌，之后回满
	}
	if len(l.buckets) == 0 {
		t.Fatal("桶数量不应为 0")
	}
	// 20 分钟后触发清理：所有桶均已回满且空闲超过 10 分钟
	now = now.Add(20 * time.Minute)
	l.allow(999999)
	l.mu.Lock()
	n := len(l.buckets)
	l.mu.Unlock()
	if n > 2 {
		t.Fatalf("空闲桶应被清理，仍有 %d 个", n)
	}
}
