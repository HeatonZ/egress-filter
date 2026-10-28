package app

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// Subscription renders the currently selectable leases as oc2api-compatible
// SOCKS5 URI lines. It exposes only routes known to the passive pool and uses
// the existing shared proxy password to authenticate each generated URI.
func Subscription(platform, host string, port int, password, token string, leases []string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if token == "" || r.URL.Path != "/subscription/"+token {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !validHost(host) || port < 1 || port > 65535 || !validPlatform(platform) || password == "" || token == "" {
			http.Error(w, "invalid subscription configuration", http.StatusInternalServerError)
			return
		}

		seen := make(map[string]struct{}, len(leases))
		lines := make([]string, 0, len(leases))
		for _, lease := range leases {
			lease = strings.TrimSpace(lease)
			if !validLease(lease) {
				http.Error(w, "invalid lease in subscription configuration", http.StatusInternalServerError)
				return
			}
			if _, ok := seen[lease]; ok {
				http.Error(w, "duplicate lease in subscription configuration", http.StatusInternalServerError)
				return
			}
			seen[lease] = struct{}{}
			user := url.QueryEscape(platform + "." + lease)
			userinfo := user + ":" + url.QueryEscape(password)
			lines = append(lines, fmt.Sprintf("socks5://%s@%s:%d", userinfo, host, port))
		}
		if len(lines) == 0 {
			http.Error(w, "subscription has no configured leases", http.StatusServiceUnavailable)
			return
		}
		sort.Strings(lines)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintln(w, strings.Join(lines, "\n"))
	}
}

func validHost(host string) bool {
	if host == "" || strings.ContainsAny(host, "/@?# \t\r\n") {
		return false
	}
	return true
}

func validPlatform(platform string) bool {
	return platform != "" && !strings.ContainsAny(platform, ". /@?#:\t\r\n")
}

func validLease(lease string) bool {
	return lease != "" && !strings.ContainsAny(lease, ". /@?#:	\r\n")
}
