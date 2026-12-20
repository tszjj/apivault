package mcpserver

import (
	"math"
	"sync"
	"time"
)

// tokenBucket 是单个 MCP Token 的令牌桶状态。
type tokenBucket struct {
	tokens float64
	last   time.Time
}

// rateLimiter 是按 Token ID 隔离的令牌桶限流器（仅使用标准库实现）。
// 容量为 burst，补充速率为 rpm/60 每秒。
type rateLimiter struct {
	mu         sync.Mutex
	ratePerSec float64
	burst      float64
	buckets    map[int64]*tokenBucket
	now        func() time.Time
}

func newRateLimiter(rpm, burst int) *rateLimiter {
	if rpm <= 0 {
		rpm = 60
	}
	if burst <= 0 {
		burst = 20
	}
	return &rateLimiter{
		ratePerSec: float64(rpm) / 60.0,
		burst:      float64(burst),
		buckets:    make(map[int64]*tokenBucket),
		now:        time.Now,
	}
}

// allow 判断该 Token 当前是否允许一次请求；允许时消耗一个令牌。
func (l *rateLimiter) allow(tokenID int64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	b := l.buckets[tokenID]
	if b == nil {
		if len(l.buckets) >= 1024 {
			l.pruneLocked(now)
		}
		b = &tokenBucket{tokens: l.burst, last: now}
		l.buckets[tokenID] = b
	} else if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = math.Min(l.burst, b.tokens+elapsed*l.ratePerSec)
		b.last = now
	}

	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

// pruneLocked 清理已回满且长时间空闲的桶，防止已吊销/历史 Token 造成内存无限增长。
func (l *rateLimiter) pruneLocked(now time.Time) {
	for id, b := range l.buckets {
		idle := now.Sub(b.last)
		if idle > 10*time.Minute && b.tokens+idle.Seconds()*l.ratePerSec >= l.burst {
			delete(l.buckets, id)
		}
	}
}
