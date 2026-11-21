package registry

import (
	"sync"
	"testing"
)

type fake struct {
	mu     sync.Mutex
	closed bool
}

func (f *fake) Close() error   { f.mu.Lock(); f.closed = true; f.mu.Unlock(); return nil }
func (f *fake) isClosed() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.closed }

func TestRegisterGetRelease(t *testing.T) {
	r := New[*fake]()
	a := &fake{}
	release := r.Register("fp", a)
	if got, ok := r.Get("fp"); !ok || got != a {
		t.Fatalf("Get = %v %v", got, ok)
	}
	if r.Len() != 1 {
		t.Errorf("Len = %d", r.Len())
	}
	release()
	if _, ok := r.Get("fp"); ok {
		t.Error("still registered after release")
	}
	release() // idempotent
}

func TestReplaceClosesOld(t *testing.T) {
	r := New[*fake]()
	a, b := &fake{}, &fake{}
	releaseA := r.Register("fp", a)
	r.Register("fp", b)
	if !a.isClosed() {
		t.Error("old session not closed on replace")
	}
	if got, _ := r.Get("fp"); got != b {
		t.Error("new session not current")
	}
	releaseA() // stale release must not remove the replacement
	if got, ok := r.Get("fp"); !ok || got != b {
		t.Error("stale release removed replacement")
	}
	if b.isClosed() {
		t.Error("replacement was closed")
	}
}

func TestConcurrent(t *testing.T) {
	r := New[*fake]()
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rel := r.Register("fp", &fake{})
			r.Get("fp")
			rel()
		}()
	}
	wg.Wait()
	if r.Len() > 1 {
		t.Errorf("Len = %d", r.Len())
	}
}
