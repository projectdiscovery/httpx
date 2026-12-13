package runner

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// -er matches were only kept in Extracts, which has no CSV column, so the
// extract_regex field (CSV, database) was always empty. The matches of several
// -er values also came out in map order.
func TestExtractRegexFillsResultField(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("id=A1 id=B2 key=K9 id=A1"))
	}))
	defer ts.Close()

	for i := 0; i < 20; i++ {
		results := probe(t, &Options{OutputExtractRegexs: []string{`key=\w+`, `id=\w+`}}, ts.URL)
		require.Len(t, results, 1)
		require.Equal(t, []string{"id=A1", "id=B2", "key=K9"}, results[0].ExtractRegex)
		require.Equal(t, map[string][]string{`id=\w+`: {"id=A1", "id=B2"}, `key=\w+`: {"key=K9"}}, results[0].Extracts)
	}
}
