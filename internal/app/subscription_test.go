package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSubscriptionReturnsConfiguredFixedLeaseSet(t *testing.T) {
	h := Subscription("opencode", "egress-filter", 1080, "shared-secret", "test-token", []string{"freeproxy02", "freeproxy01"})
	w := httptest.NewRecorder()
	h(w, httptest.NewRequest(http.MethodGet, "/subscription/test-token", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	want := []string{"socks5://opencode.freeproxy01:shared-secret@egress-filter:1080", "socks5://opencode.freeproxy02:shared-secret@egress-filter:1080"}
	got := strings.Split(strings.TrimSpace(w.Body.String()), string([]byte{10}))
	if len(got) != len(want) {
		t.Fatalf("entries=%d want=%d body=%q", len(got), len(want), w.Body.String())
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("entry[%d]=%q want=%q", i, got[i], want[i])
		}
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("cache-control=%q", w.Header().Get("Cache-Control"))
	}
}

func TestSubscriptionRejectsWrongTokenAndMethod(t *testing.T) {
	h := Subscription("opencode", "egress-filter", 1080, "shared-secret", "test-token", []string{"lease-a"})
	for _, tc := range []struct {
		method, path string
		want         int
	}{{http.MethodGet, "/subscription/wrong", http.StatusNotFound}, {http.MethodPost, "/subscription/test-token", http.StatusMethodNotAllowed}} {
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.want {
			t.Fatalf("%s %s status=%d want=%d", tc.method, tc.path, w.Code, tc.want)
		}
	}
}

func TestSubscriptionRejectsEmptyDuplicateOrInvalidLeases(t *testing.T) {
	for _, leases := range [][]string{nil, {}, {"lease-a", "lease-a"}, {"bad.lease"}, {""}} {
		w := httptest.NewRecorder()
		h := Subscription("opencode", "egress-filter", 1080, "pw", "test-token", leases)
		h(w, httptest.NewRequest(http.MethodGet, "/subscription/test-token", nil))
		if w.Code != http.StatusServiceUnavailable && w.Code != http.StatusInternalServerError {
			t.Fatalf("leases=%q status=%d", leases, w.Code)
		}
	}
}

func TestSubscriptionRejectsUnsafeConfiguration(t *testing.T) {
	for _, tc := range []struct {
		platform, host string
		port           int
		password       string
	}{{"", "egress-filter", 1080, "pw"}, {"op.encode", "egress-filter", 1080, "pw"}, {"opencode", "bad/host", 1080, "pw"}, {"opencode", "egress-filter", 70000, "pw"}, {"opencode", "egress-filter", 1080, ""}} {
		w := httptest.NewRecorder()
		h := Subscription(tc.platform, tc.host, tc.port, tc.password, "test-token", []string{"lease-a"})
		h(w, httptest.NewRequest(http.MethodGet, "/subscription/test-token", nil))
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("config=%+v status=%d", tc, w.Code)
		}
	}
}
