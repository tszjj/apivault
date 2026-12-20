package mcpserver

import (
	"math"
	"sync"
	"time"
)

const (
	// ipLimiterMaxEntries 限制按 IP 维护的令牌桶条目数量，避免 IP 维度内存无限增长。
	ipLimiterMaxEntries = 4096
	// ipLimiterIdleTTL 空闲超过该时长的桶条目会被回收。
	ipLimiterIdleTTL = 10 * time.Minute
	// auditSamplerMaxEntries 限制审计采样器的 IP 条目数量。
	auditSamplerMaxEntries = 4096
	// auditSamplerWindow 同一 IP 在该窗口内最多写一条鉴权失败审计。
	auditSamplerWindow = 60 * time.Second
)

// ipBucket 是单个客户端 IP 的令牌桶状态。
type ipBucket struct {
	tokens float64
	last   time.Time
}

// ipRateLimiter 是按客户端 IP 隔离的令牌桶限流器。
// 用于在 Bearer 鉴权之前限制"未认证请求"的到达速率，防止远程攻击者以高速率
// 消耗服务端 CPU 与审计写入能力。速率与突发与按 Token 的限流器一致。
type ipRateLimiter struct {
	mu         sync.Mutex
	ratePerSec float64
	burst      float64
	buckets    map[string]*ipBucket
	now        func() time.Time
}

// newIPRateLimiter 构造按 IP 的令牌桶限流器（rpm<=0 取默认 60，burst<=0 取默认 20）。
func newIPRateLimiter(rpm, burst int) *ipRateLimiter {
	if rpm <= 0 {
		rpm = 60
	}
	if burst <= 0 {
		burst = 20
	}
	return &ipRateLimiter{
		ratePerSec: float64(rpm) / 60.0,
		burst:      float64(burst),
		buckets:    make(map[string]*ipBucket),
		now:        time.Now,
	}
}

// allow 判断该 IP 当前是否允许一次请求；允许时消耗一个令牌。
func (l *ipRateLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	b := l.buckets[ip]
	if b == nil {
		if len(l.buckets) >= ipLimiterMaxEntries {
			l.pruneLocked(now)
			if len(l.buckets) >= ipLimiterMaxEntries {
				l.evictOldestLocked()
			}
		}
		b = &ipBucket{tokens: l.burst, last: now}
		l.buckets[ip] = b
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

// release 归还一个令牌（鉴权成功时调用，使已认证流量不占用未认证请求的额度）。
func (l *ipRateLimiter) release(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[ip]
	if b == nil {
		return
	}
	if b.tokens < l.burst {
		b.tokens++
	}
}

// pruneLocked 清理已回满且长时间空闲的桶条目。
func (l *ipRateLimiter) pruneLocked(now time.Time) {
	for ip, b := range l.buckets {
		idle := now.Sub(b.last)
		if idle > ipLimiterIdleTTL && b.tokens+idle.Seconds()*l.ratePerSec >= l.burst {
			delete(l.buckets, ip)
		}
	}
}

// evictOldestLocked 在条目数仍超上限时淘汰最久未使用的条目，保证内存有界。
func (l *ipRateLimiter) evictOldestLocked() {
	for len(l.buckets) >= ipLimiterMaxEntries {
		oldestIP := ""
		var oldest time.Time
		for ip, b := range l.buckets {
			if oldestIP == "" || b.last.Before(oldest) {
				oldestIP, oldest = ip, b.last
			}
		}
		if oldestIP == "" {
			return
		}
		delete(l.buckets, oldestIP)
	}
}

// auditSampleEntry 记录单个 IP 的最近一次审计写入时间与被跳过次数。
type auditSampleEntry struct {
	last    time.Time
	skipped int
}

// auditSampler 按客户端 IP 对鉴权失败审计做采样：同一 IP 在窗口内只写一条，
// 其余请求跳过（仅计数），避免未认证洪泛放大审计表写入量。
type auditSampler struct {
	mu         sync.Mutex
	window     time.Duration
	maxEntries int
	entries    map[string]*auditSampleEntry
	now        func() time.Time
}

// newAuditSampler 构造审计采样器（window<=0 取默认 60s，maxEntries<=0 取默认 4096）。
func newAuditSampler(window time.Duration, maxEntries int) *auditSampler {
	if window <= 0 {
		window = auditSamplerWindow
	}
	if maxEntries <= 0 {
		maxEntries = auditSamplerMaxEntries
	}
	return &auditSampler{
		window:     window,
		maxEntries: maxEntries,
		entries:    make(map[string]*auditSampleEntry),
		now:        time.Now,
	}
}

// allow 判断该 IP 是否可以写审计。
// 返回 (是否可写, 该 IP 累计被跳过的次数)；被跳过时只计数，不写审计。
func (a *auditSampler) allow(ip string) (bool, int) {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.now()
	e := a.entries[ip]
	if e == nil {
		if len(a.entries) >= a.maxEntries {
			a.pruneLocked(now)
			if len(a.entries) >= a.maxEntries {
				a.evictOldestLocked()
			}
		}
		e = &auditSampleEntry{}
		a.entries[ip] = e
	}
	if !e.last.IsZero() && now.Sub(e.last) < a.window {
		e.skipped++
		return false, e.skipped
	}
	e.last = now
	return true, 0
}

// pruneLocked 清理超出窗口且长时间未再写入的 IP 条目。
func (a *auditSampler) pruneLocked(now time.Time) {
	for ip, e := range a.entries {
		if now.Sub(e.last) > a.window*10 {
			delete(a.entries, ip)
		}
	}
}

// evictOldestLocked 在条目数仍超上限时淘汰最久未使用的条目，保证内存有界。
func (a *auditSampler) evictOldestLocked() {
	for len(a.entries) >= a.maxEntries {
		oldestIP := ""
		var oldest time.Time
		for ip, e := range a.entries {
			if oldestIP == "" || e.last.Before(oldest) {
				oldestIP, oldest = ip, e.last
			}
		}
		if oldestIP == "" {
			return
		}
		delete(a.entries, oldestIP)
	}
}
