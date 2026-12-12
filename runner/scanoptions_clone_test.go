package runner

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A -path scan probes through scanopts.Clone(), so a field Clone() leaves out
// is set for the plain branch of the same if and unset for the -path branch.
// Every field has to survive the copy, not only the ones read today.
func TestScanOptionsCloneCopiesEveryField(t *testing.T) {
	var source ScanOptions
	value := reflect.ValueOf(&source).Elem()
	typ := value.Type()

	for i := 0; i < value.NumField(); i++ {
		if typ.Field(i).PkgPath != "" {
			continue // unexported, checked below
		}
		field := value.Field(i)
		switch field.Kind() {
		case reflect.Bool:
			field.SetBool(true)
		case reflect.String:
			field.SetString("set")
		case reflect.Int:
			field.SetInt(5)
		case reflect.Int64: // time.Duration
			field.SetInt(int64(5 * time.Second))
		case reflect.Slice:
			field.Set(reflect.ValueOf([]string{"set"}))
		default:
			t.Fatalf("add a sample value for %s (%s) so the copy of new fields stays covered", typ.Field(i).Name, field.Kind())
		}
	}
	source.extractRegexps = map[string]*regexp.Regexp{"set": regexp.MustCompile("set")}

	clone := source.Clone()

	cloned := reflect.ValueOf(clone).Elem()
	var missing []string
	for i := 0; i < value.NumField(); i++ {
		if typ.Field(i).PkgPath != "" {
			continue
		}
		if !reflect.DeepEqual(value.Field(i).Interface(), cloned.Field(i).Interface()) {
			missing = append(missing, typ.Field(i).Name)
		}
	}
	require.Empty(t, missing, "Clone() does not copy these ScanOptions fields")
	require.Equal(t, source.extractRegexps, clone.extractRegexps)
}

// A vhost-input line without a comma carries no Host header to probe, so the
// scan skips it. -path never gets that far: it passes a clone without
// VHostInput, and the line was probed as a plain target.
func TestVHostInputIsSkippedWithPath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("vhost input"))
	}))
	t.Cleanup(srv.Close)

	var (
		mu      sync.Mutex
		results []Result
	)
	options := &Options{
		Threads:         1,
		RateLimit:       10,
		Retries:         0,
		Timeout:         5,
		Methods:         http.MethodGet,
		Delay:           -1,
		VHostInput:      true,
		RequestURIs:     "/a",
		InputTargetHost: []string{strings.TrimPrefix(srv.URL, "http://")},
		OnResult: func(r Result) {
			if r.Err != nil || r.URL == "" {
				return
			}
			mu.Lock()
			results = append(results, r)
			mu.Unlock()
		},
	}

	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()
	r.RunEnumeration()

	mu.Lock()
	defer mu.Unlock()
	require.Empty(t, results, "a vhost-input line without a comma has no Host header to probe")
}
