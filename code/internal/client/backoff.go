package client

import (
	"math/rand"
	"strings"
	"time"
)

type failureKind int

const (
	failureNetwork failureKind = iota
	failureBind
	failureAuth
)

func (k failureKind) String() string {
	switch k {
	case failureBind:
		return "bind"
	case failureAuth:
		return "auth"
	default:
		return "network"
	}
}

type backoffPolicy struct {
	networkBase time.Duration
	networkMax  time.Duration
	authBase    time.Duration
	authMax     time.Duration
	jitter      func(time.Duration) time.Duration
}

type backoffState struct {
	networkAttempts int
	authAttempts    int
}

func defaultBackoffPolicy() backoffPolicy {
	return backoffPolicy{
		networkBase: 1 * time.Second,
		networkMax:  60 * time.Second,
		authBase:    30 * time.Second,
		authMax:     300 * time.Second,
		jitter:      jitter20,
	}
}

func jitter20(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	// +-20% uniform jitter.
	factor := 0.8 + rand.Float64()*0.4
	return time.Duration(float64(d) * factor)
}

func (p backoffPolicy) Next(st *backoffState, kind failureKind, stable bool) time.Duration {
	if stable {
		st.networkAttempts = 0
		st.authAttempts = 0
	}
	var base, max time.Duration
	var attempt int
	if kind == failureAuth {
		base, max = p.authBase, p.authMax
		attempt = st.authAttempts
		st.authAttempts++
	} else {
		base, max = p.networkBase, p.networkMax
		attempt = st.networkAttempts
		st.networkAttempts++
	}
	if base <= 0 {
		base = time.Second
	}
	d := base
	for i := 0; i < attempt && d < max; i++ {
		d *= 2
		if d > max || d <= 0 {
			d = max
			break
		}
	}
	if max > 0 && d > max {
		d = max
	}
	if p.jitter != nil {
		d = p.jitter(d)
	}
	if max > 0 && d > max {
		d = max
	}
	if d < 0 {
		d = 0
	}
	return d
}

// classifyFailure turns ssh stderr/exit into a backoff/refresh category.
func classifyFailure(stderr string, err error) failureKind {
	text := strings.ToLower(stderr)
	if err != nil && !strings.Contains(text, "permission denied") {
		// Keep err text as a secondary signal, without overriding clear stderr.
		text += " " + strings.ToLower(err.Error())
	}
	bindPatterns := []string{
		"remote port forwarding failed",
		"remote forward failure",
		"port forwarding failed",
		"forwarding failed",
		"cannot listen to port",
		"address already in use",
		"bind [",
	}
	for _, p := range bindPatterns {
		if strings.Contains(text, p) {
			return failureBind
		}
	}
	authPatterns := []string{
		"permission denied",
		"publickey",
		"authentication failed",
		"no more authentication methods",
		"too many authentication failures",
		"host key verification failed",
		"remote host identification has changed",
		"no such identity",
	}
	for _, p := range authPatterns {
		if strings.Contains(text, p) {
			return failureAuth
		}
	}
	return failureNetwork
}
