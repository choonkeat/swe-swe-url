// Package registry maps client fingerprints to their live tunnel sessions.
package registry

import "sync"

// Closer is anything the registry can evict.
type Closer interface{ Close() error }

// Registry is safe for concurrent use. At most one session per fingerprint.
type Registry[S comparable] struct {
	mu sync.RWMutex
	m  map[string]S
}

// New creates an empty registry.
func New[S comparable]() *Registry[S] { return &Registry[S]{m: map[string]S{}} }

// Register makes s the current session for fp, closing any previous session.
// The returned release removes s only if it is still current, so a replaced
// session tearing down never evicts its replacement. release is idempotent.
func (r *Registry[S]) Register(fp string, s S) (release func()) {
	r.mu.Lock()
	old, had := r.m[fp]
	r.m[fp] = s
	r.mu.Unlock()
	if had && old != s {
		if c, ok := any(old).(Closer); ok {
			c.Close()
		}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			if cur, ok := r.m[fp]; ok && cur == s {
				delete(r.m, fp)
			}
			r.mu.Unlock()
		})
	}
}

// Get returns the current session for fp.
func (r *Registry[S]) Get(fp string) (S, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.m[fp]
	return s, ok
}

// Len is the number of registered sessions.
func (r *Registry[S]) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.m)
}

// All returns a snapshot of the current sessions.
func (r *Registry[S]) All() []S {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]S, 0, len(r.m))
	for _, s := range r.m {
		out = append(out, s)
	}
	return out
}
