package runner

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/httpx/common/authprovider/authx"
	"github.com/stretchr/testify/require"
)

func TestQueryAuthIsSentButNotReported(t *testing.T) {
	for _, unsafe := range []bool{false, true} {
		t.Run(fmt.Sprintf("unsafe=%v", unsafe), func(t *testing.T) {
			var mu sync.Mutex
			var seen string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seen = r.URL.RawQuery
				mu.Unlock()
				_, _ = w.Write([]byte("ok"))
			}))
			defer srv.Close()

			host := strings.TrimPrefix(srv.URL, "http://")
			secrets := filepath.Join(t.TempDir(), "secrets.yaml")
			require.NoError(t, os.WriteFile(secrets, []byte(fmt.Sprintf(`id: test
info:
  name: test
static:
  - type: Query
    domains:
      - %s
    params:
      - key: api_key
        value: SECRET-QUERY-KEY
`, host)), 0o600))

			var results []Result
			options := &Options{
				Methods:         "GET",
				InputTargetHost: goflags.StringSlice{srv.URL + "/path?keep=1"},
				SecretFile:      secrets,
				Unsafe:          unsafe,
				Threads:         1,
				Timeout:         5,
				OnResult:        func(r Result) { results = append(results, r) },
			}
			require.NoError(t, options.ValidateOptions())
			r, err := New(options)
			require.NoError(t, err)
			r.RunEnumeration()
			r.Close()

			require.Len(t, results, 1)
			require.NoError(t, results[0].Err)
			mu.Lock()
			defer mu.Unlock()
			require.Contains(t, seen, "api_key=SECRET-QUERY-KEY", "query auth missing on the wire")
			require.Contains(t, seen, "keep=1")
			require.NotContains(t, results[0].URL, "SECRET-QUERY-KEY", "query auth leaked into the reported URL")
		})
	}
}

func TestQueryAuthIsNotReportedInFaviconURL(t *testing.T) {
	for _, unsafe := range []bool{false, true} {
		t.Run(fmt.Sprintf("unsafe=%v", unsafe), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("icon"))
			}))
			defer srv.Close()

			host := strings.TrimPrefix(srv.URL, "http://")
			secrets := filepath.Join(t.TempDir(), "secrets.yaml")
			require.NoError(t, os.WriteFile(secrets, []byte(fmt.Sprintf(`id: test
info:
  name: test
static:
  - type: Query
    domains:
      - %s
    params:
      - key: api_key
        value: SECRET-QUERY-KEY
`, host)), 0o600))

			var results []Result
			options := &Options{
				Methods:         "GET",
				InputTargetHost: goflags.StringSlice{srv.URL + "/favicon.ico?keep=1"},
				SecretFile:      secrets,
				Unsafe:          unsafe,
				Favicon:         true,
				Threads:         1,
				Timeout:         5,
				OnResult:        func(r Result) { results = append(results, r) },
			}
			require.NoError(t, options.ValidateOptions())
			r, err := New(options)
			require.NoError(t, err)
			r.RunEnumeration()
			r.Close()

			require.Len(t, results, 1)
			require.NoError(t, results[0].Err)
			require.NotEmpty(t, results[0].FaviconURL)
			require.Contains(t, results[0].FaviconURL, "keep=1")
			require.NotContains(t, results[0].FaviconURL, "SECRET-QUERY-KEY", "query auth leaked into the favicon URL")
		})
	}
}

func TestQueryAuthIsNotReportedInFinalURL(t *testing.T) {
	t.Run("same-host redirect strips encoded query auth", func(t *testing.T) {
		for _, hostOnly := range []bool{false, true} {
			name := "follow-redirects"
			if hostOnly {
				name = "follow-host-redirects"
			}
			t.Run(name, func(t *testing.T) {
				var mu sync.Mutex
				var finalWireQuery string
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/start" {
						http.Redirect(w, r, "/done?keep=1", http.StatusFound)
						return
					}
					mu.Lock()
					finalWireQuery = r.URL.RawQuery
					mu.Unlock()
					_, _ = w.Write([]byte("ok"))
				}))
				defer srv.Close()

				host := strings.TrimPrefix(srv.URL, "http://")
				secrets := filepath.Join(t.TempDir(), "secrets.yaml")
				require.NoError(t, os.WriteFile(secrets, []byte(fmt.Sprintf(`id: test
info:
  name: test
static:
  - type: Query
    domains:
      - %s
    params:
      - key: api_key
        value: "a+b c"
`, host)), 0o600))

				var results []Result
				options := &Options{
					Methods:             "GET",
					InputTargetHost:     goflags.StringSlice{srv.URL + "/start"},
					SecretFile:          secrets,
					FollowRedirects:     !hostOnly,
					FollowHostRedirects: hostOnly,
					Location:            true,
					NoColor:             true,
					Threads:             1,
					Timeout:             5,
					OnResult:            func(r Result) { results = append(results, r) },
				}
				require.NoError(t, options.ValidateOptions())
				r, err := New(options)
				require.NoError(t, err)
				r.RunEnumeration()
				r.Close()

				require.Len(t, results, 1)
				require.NoError(t, results[0].Err)
				mu.Lock()
				wire := finalWireQuery
				mu.Unlock()
				require.Contains(t, wire, "api_key=a+b+c", "query auth missing on redirected wire request")
				require.Contains(t, wire, "keep=1")
				require.Equal(t, srv.URL+"/done?keep=1", results[0].FinalURL)
				require.NotContains(t, results[0].str, "api_key=", "query auth leaked into -location output")
				require.NotContains(t, results[0].str, "a+b+c", "query auth value leaked into -location output")
			})
		}
	})

	t.Run("cross-host redirect strips destination-only query auth", func(t *testing.T) {
		var mu sync.Mutex
		var finalWireQuery string
		dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			finalWireQuery = r.URL.RawQuery
			mu.Unlock()
			_, _ = w.Write([]byte("done"))
		}))
		defer dst.Close()

		src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, dst.URL+"/target?keep=1", http.StatusFound)
		}))
		defer src.Close()

		dstHost := strings.TrimPrefix(dst.URL, "http://")
		secrets := filepath.Join(t.TempDir(), "secrets.yaml")
		require.NoError(t, os.WriteFile(secrets, []byte(fmt.Sprintf(`id: test
info:
  name: test
static:
  - type: Query
    domains:
      - %s
    params:
      - key: token
        value: DEST-ONLY-SECRET
`, dstHost)), 0o600))

		var results []Result
		options := &Options{
			Methods:         "GET",
			InputTargetHost: goflags.StringSlice{src.URL + "/start"},
			SecretFile:      secrets,
			FollowRedirects: true,
			Location:        true,
			NoColor:         true,
			Threads:         1,
			Timeout:         5,
			OnResult:        func(r Result) { results = append(results, r) },
		}
		require.NoError(t, options.ValidateOptions())
		r, err := New(options)
		require.NoError(t, err)
		r.RunEnumeration()
		r.Close()

		require.Len(t, results, 1)
		require.NoError(t, results[0].Err)
		mu.Lock()
		wire := finalWireQuery
		mu.Unlock()
		require.Contains(t, wire, "token=DEST-ONLY-SECRET", "destination query auth missing on wire")
		require.Equal(t, dst.URL+"/target?keep=1", results[0].FinalURL)
		require.NotContains(t, results[0].str, "DEST-ONLY-SECRET", "destination query auth leaked into -location output")
	})

	t.Run("cross-host redirect strips echoed initial query auth and preserves non-secret param", func(t *testing.T) {
		dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("done"))
		}))
		defer dst.Close()

		src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, dst.URL+"/target?"+r.URL.RawQuery+"&token=public_val", http.StatusFound)
		}))
		defer src.Close()

		srcHost := strings.TrimPrefix(src.URL, "http://")
		dstHost := strings.TrimPrefix(dst.URL, "http://")
		secrets := filepath.Join(t.TempDir(), "secrets.yaml")
		require.NoError(t, os.WriteFile(secrets, []byte(fmt.Sprintf(`id: test
info:
  name: test
static:
  - type: Query
    domains:
      - %s
    params:
      - key: api_key
        value: HOP1-SECRET
  - type: Query
    domains:
      - %s
    params:
      - key: token
        value: HOP2-SECRET
`, srcHost, dstHost)), 0o600))

		var results []Result
		options := &Options{
			Methods:         "GET",
			InputTargetHost: goflags.StringSlice{src.URL + "/start?keep=1"},
			SecretFile:      secrets,
			FollowRedirects: true,
			Location:        true,
			NoColor:         true,
			Threads:         1,
			Timeout:         5,
			OnResult:        func(r Result) { results = append(results, r) },
		}
		require.NoError(t, options.ValidateOptions())
		r, err := New(options)
		require.NoError(t, err)
		r.RunEnumeration()
		r.Close()

		require.Len(t, results, 1)
		require.NoError(t, results[0].Err)
		require.Equal(t, dst.URL+"/target?keep=1&token=public_val", results[0].FinalURL)
		require.NotContains(t, results[0].str, "HOP1-SECRET")
		require.NotContains(t, results[0].str, "HOP2-SECRET")
	})

	t.Run("strips duplicate query auth copies echoed across overlapping rules", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/start" {
				http.Redirect(w, r, "/done?"+r.URL.RawQuery, http.StatusFound)
				return
			}
			_, _ = w.Write([]byte("ok"))
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "http://")
		secrets := filepath.Join(t.TempDir(), "secrets.yaml")
		require.NoError(t, os.WriteFile(secrets, []byte(fmt.Sprintf(`id: test
info:
  name: test
static:
  - type: Query
    domains:
      - %s
    domains-regex:
      - '^%s$'
    params:
      - key: api_key
        value: DUP-SECRET
`, host, strings.ReplaceAll(host, ".", `\.`))), 0o600))

		var results []Result
		options := &Options{
			Methods:         "GET",
			InputTargetHost: goflags.StringSlice{srv.URL + "/start?keep=1"},
			SecretFile:      secrets,
			FollowRedirects: true,
			Location:        true,
			NoColor:         true,
			Threads:         1,
			Timeout:         5,
			OnResult:        func(r Result) { results = append(results, r) },
		}
		require.NoError(t, options.ValidateOptions())
		r, err := New(options)
		require.NoError(t, err)
		r.RunEnumeration()
		r.Close()

		require.Len(t, results, 1)
		require.NoError(t, results[0].Err)
		require.Equal(t, srv.URL+"/done?keep=1", results[0].FinalURL)
		require.NotContains(t, results[0].str, "DUP-SECRET")
	})

	t.Run("strips echoed query auth from Location header output", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/next?"+r.URL.RawQuery, http.StatusFound)
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "http://")
		secrets := filepath.Join(t.TempDir(), "secrets.yaml")
		require.NoError(t, os.WriteFile(secrets, []byte(fmt.Sprintf(`id: test
info:
  name: test
static:
  - type: Query
    domains:
      - %s
    params:
      - key: api_key
        value: LOC-SECRET
`, host)), 0o600))

		var results []Result
		options := &Options{
			Methods:         "GET",
			InputTargetHost: goflags.StringSlice{srv.URL + "/start?keep=1"},
			SecretFile:      secrets,
			Location:        true,
			NoColor:         true,
			Threads:         1,
			Timeout:         5,
			OnResult:        func(r Result) { results = append(results, r) },
		}
		require.NoError(t, options.ValidateOptions())
		r, err := New(options)
		require.NoError(t, err)
		r.RunEnumeration()
		r.Close()

		require.Len(t, results, 1)
		require.NoError(t, results[0].Err)
		require.Equal(t, "/next?keep=1", results[0].Location)
		require.NotContains(t, results[0].str, "LOC-SECRET")
	})

	t.Run("keeps raw final URL for favicon fetch while stripping FaviconURL", func(t *testing.T) {
		var mu sync.Mutex
		var faviconQueries []string
		dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("token") != "DEST-FAV-SECRET" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			mu.Lock()
			faviconQueries = append(faviconQueries, r.URL.RawQuery)
			callNum := len(faviconQueries)
			mu.Unlock()
			if callNum == 1 {
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<link rel="icon" href="#icon">`))
				return
			}
			w.Header().Set("Content-Type", "image/gif")
			_, _ = w.Write([]byte("GIF89a\x01\x00\x01\x00\x00\x00\x00;"))
		}))
		defer dst.Close()

		src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, dst.URL+"/page?keep=1", http.StatusFound)
		}))
		defer src.Close()

		dstHost := strings.TrimPrefix(dst.URL, "http://")
		secrets := filepath.Join(t.TempDir(), "secrets.yaml")
		require.NoError(t, os.WriteFile(secrets, []byte(fmt.Sprintf(`id: test
info:
  name: test
static:
  - type: Query
    domains:
      - %s
    params:
      - key: token
        value: DEST-FAV-SECRET
`, dstHost)), 0o600))

		var results []Result
		options := &Options{
			Methods:         "GET",
			InputTargetHost: goflags.StringSlice{src.URL + "/start"},
			SecretFile:      secrets,
			FollowRedirects: true,
			Favicon:         true,
			NoColor:         true,
			Threads:         1,
			Timeout:         5,
			OnResult:        func(r Result) { results = append(results, r) },
		}
		require.NoError(t, options.ValidateOptions())
		r, err := New(options)
		require.NoError(t, err)
		r.RunEnumeration()
		r.Close()

		require.Len(t, results, 1)
		require.NoError(t, results[0].Err)
		mu.Lock()
		nCalls := len(faviconQueries)
		mu.Unlock()
		require.GreaterOrEqual(t, nCalls, 2, "expected authenticated page and fragment-only favicon fetches")
		require.NotEmpty(t, results[0].FavIconMMH3)
		require.Equal(t, dst.URL+"/page?keep=1", results[0].FinalURL)
		require.NotContains(t, results[0].FaviconURL, "DEST-FAV-SECRET")
		require.Contains(t, results[0].FaviconURL, "keep=1")
	})
}

func writeQuerySecret(t *testing.T, host, key, value string) string {
	t.Helper()
	secrets := filepath.Join(t.TempDir(), "secrets.yaml")
	require.NoError(t, os.WriteFile(secrets, []byte(fmt.Sprintf(`id: test
info:
  name: test
static:
  - type: Query
    domains:
      - %s
    params:
      - key: %s
        value: %q
`, host, key, value)), 0o600))
	return secrets
}

func TestStripQueryAuth(t *testing.T) {
	tests := []struct {
		name   string
		rawURL string
		params []authx.KV
		want   string
	}{
		{
			name:   "secret is only query parameter",
			rawURL: "/next?api_key=SECRET",
			params: []authx.KV{{Key: "api_key", Value: "SECRET"}},
			want:   "/next",
		},
		{
			name:   "secret is only query parameter with fragment",
			rawURL: "/next?api_key=SECRET#section",
			params: []authx.KV{{Key: "api_key", Value: "SECRET"}},
			want:   "/next#section",
		},
		{
			name:   "plus in secret echoed as percent space",
			rawURL: "/next?keep=1&api_key=ab%20cd",
			params: []authx.KV{{Key: "api_key", Value: "ab+cd"}},
			want:   "/next?keep=1",
		},
		{
			name:   "percent in secret echoed with plus",
			rawURL: "/done?api_key=a+b&keep=1",
			params: []authx.KV{{Key: "api_key", Value: "a%20b"}},
			want:   "/done?keep=1",
		},
		{
			name:   "encoded secret still matches escaped echo",
			rawURL: "/done?api_key=a%252Fb",
			params: []authx.KV{{Key: "api_key", Value: "a%2Fb"}},
			want:   "/done",
		},
		{
			name:   "plus in key echoed as percent space",
			rawURL: "/done?a%20b=v",
			params: []authx.KV{{Key: "a+b", Value: "v"}},
			want:   "/done",
		},
		{
			name:   "non-secret value with same key is kept",
			rawURL: "/done?api_key=public&api_key=SECRET",
			params: []authx.KV{{Key: "api_key", Value: "SECRET"}},
			want:   "/done?api_key=public",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, stripQueryAuth(tt.rawURL, tt.params))
		})
	}
}

func TestQueryAuthUnsafeRedirectStripsDestinationLocation(t *testing.T) {
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/next?keep=1&"+r.URL.RawQuery, http.StatusFound)
	}))
	defer dst.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dst.URL+"/target", http.StatusFound)
	}))
	defer src.Close()

	secrets := writeQuerySecret(t, strings.TrimPrefix(dst.URL, "http://"), "token", "DESTVAL")
	var results []Result
	options := &Options{
		Methods:         "GET",
		InputTargetHost: goflags.StringSlice{src.URL + "/start"},
		SecretFile:      secrets,
		Unsafe:          true,
		FollowRedirects: true,
		MaxRedirects:    1,
		Location:        true,
		NoColor:         true,
		Threads:         1,
		Timeout:         5,
		OnResult:        func(r Result) { results = append(results, r) },
	}
	require.NoError(t, options.ValidateOptions())
	r, err := New(options)
	require.NoError(t, err)
	r.RunEnumeration()
	r.Close()

	require.Len(t, results, 1)
	require.NoError(t, results[0].Err)
	require.Equal(t, "/next?keep=1", results[0].Location)
	require.NotContains(t, results[0].str, "DESTVAL")
}

func TestQueryAuthStripsIntermediateHopAndSecretOnlyQuery(t *testing.T) {
	t.Run("intermediate hop secret", func(t *testing.T) {
		var mu sync.Mutex
		var midWire string
		final := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("done"))
		}))
		defer final.Close()
		mid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			midWire = r.URL.RawQuery
			mu.Unlock()
			http.Redirect(w, r, final.URL+"/final?"+r.URL.RawQuery, http.StatusFound)
		}))
		defer mid.Close()
		src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, mid.URL+"/mid?keep=1", http.StatusFound)
		}))
		defer src.Close()

		secrets := writeQuerySecret(t, strings.TrimPrefix(mid.URL, "http://"), "token", "MID-SECRET")
		var results []Result
		options := &Options{
			Methods:         "GET",
			InputTargetHost: goflags.StringSlice{src.URL + "/start"},
			SecretFile:      secrets,
			FollowRedirects: true,
			Location:        true,
			NoColor:         true,
			Threads:         1,
			Timeout:         5,
			OnResult:        func(r Result) { results = append(results, r) },
		}
		require.NoError(t, options.ValidateOptions())
		r, err := New(options)
		require.NoError(t, err)
		r.RunEnumeration()
		r.Close()

		require.Len(t, results, 1)
		require.NoError(t, results[0].Err)
		mu.Lock()
		wire := midWire
		mu.Unlock()
		require.Contains(t, wire, "token=MID-SECRET")
		require.Equal(t, final.URL+"/final?keep=1", results[0].FinalURL)
		require.NotContains(t, results[0].str, "MID-SECRET")
	})

	t.Run("secret only query keeps no separator", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/start" {
				http.Redirect(w, r, "/next?"+r.URL.RawQuery, http.StatusFound)
				return
			}
			_, _ = w.Write([]byte("ok"))
		}))
		defer srv.Close()

		secrets := writeQuerySecret(t, strings.TrimPrefix(srv.URL, "http://"), "api_key", "ONLY-SECRET")
		var results []Result
		options := &Options{
			Methods:         "GET",
			InputTargetHost: goflags.StringSlice{srv.URL + "/start"},
			SecretFile:      secrets,
			Location:        true,
			NoColor:         true,
			Threads:         1,
			Timeout:         5,
			OnResult:        func(r Result) { results = append(results, r) },
		}
		require.NoError(t, options.ValidateOptions())
		r, err := New(options)
		require.NoError(t, err)
		r.RunEnumeration()
		r.Close()

		require.Len(t, results, 1)
		require.NoError(t, results[0].Err)
		require.Equal(t, "/next", results[0].Location)
		require.NotContains(t, results[0].str, "ONLY-SECRET")
	})
}

func TestQueryAuthIsNotReportedInChainAndStoredResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/mid?"+r.URL.RawQuery+"&keep=1", http.StatusFound)
		case "/mid":
			http.Redirect(w, r, "/done?keep=1", http.StatusFound)
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer srv.Close()

	secrets := writeQuerySecret(t, strings.TrimPrefix(srv.URL, "http://"), "api_key", "SECRET")
	dir := t.TempDir()
	var results []Result
	options := &Options{
		Methods:          "GET",
		InputTargetHost:  goflags.StringSlice{srv.URL + "/start?keep=1"},
		SecretFile:       secrets,
		FollowRedirects:  true,
		Location:         true,
		ChainInStdout:    true,
		ResponseInStdout: true,
		StoreResponse:    true,
		StoreChain:       true,
		StoreResponseDir: dir,
		NoColor:          true,
		Threads:          1,
		Timeout:          5,
		OnResult:         func(r Result) { results = append(results, r) },
	}
	require.NoError(t, options.ValidateOptions())
	r, err := New(options)
	require.NoError(t, err)
	r.RunEnumeration()
	r.Close()

	require.Len(t, results, 1)
	require.NoError(t, results[0].Err)
	require.Equal(t, srv.URL+"/done?keep=1", results[0].FinalURL)
	require.NotContains(t, results[0].Request, "SECRET")
	require.Contains(t, results[0].Request, "GET /start?keep=1 HTTP/1.1")
	require.NotEmpty(t, results[0].Chain)
	for _, item := range results[0].Chain {
		require.NotContains(t, item.RequestURL, "SECRET")
		require.NotContains(t, item.Location, "SECRET")
		require.NotContains(t, item.Request, "SECRET")
		require.NotContains(t, item.Response, "SECRET")
	}
	files := 0
	require.NoError(t, filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		data, readErr := os.ReadFile(path)
		require.NoError(t, readErr)
		require.NotContains(t, string(data), "SECRET", path)
		files++
		return nil
	}))
	require.GreaterOrEqual(t, files, 2)
}
