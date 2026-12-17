package runner

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

func runExclusionScan(t *testing.T, options *Options) {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("excluded fields"))
	}))
	t.Cleanup(srv.Close)

	options.Threads = 1
	options.RateLimit = 10
	options.Timeout = 5
	options.Methods = http.MethodGet
	options.Delay = -1
	options.NoFallbackScheme = true
	options.DisableStdout = true
	options.InputTargetHost = []string{srv.URL}
	require.NoError(t, options.ValidateOptions())

	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()
	r.RunEnumeration()
	require.NoError(t, r.Err())
}

// -eof zeroed the struct field, but a field whose json tag has no omitempty
// still marshals its zero value, so -eof status_code, failed and timestamp
// changed nothing in the output.
func TestExcludeOutputFieldsDropsJSONKeys(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "out.json")
	options := Options{
		JSONOutput:          true,
		Output:              outputPath,
		ExcludeOutputFields: []string{"status_code", "failed", "timestamp"},
	}
	runExclusionScan(t, &options)

	content, err := os.ReadFile(outputPath)
	require.NoError(t, err)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(string(content))), &decoded))
	for _, key := range []string{"status_code", "failed", "timestamp"} {
		require.NotContains(t, decoded, key)
	}
	require.Contains(t, decoded, "url")
	require.Contains(t, decoded, "host")
}

// The csv column stays in the header when the field is only zeroed, and the
// row keeps a cell for it, so the two disagree with what -eof asked for.
func TestExcludeOutputFieldsDropsCSVColumns(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "out.csv")
	options := Options{
		CSVOutput:           true,
		Output:              outputPath,
		ExcludeOutputFields: []string{"status_code", "tech"},
	}
	runExclusionScan(t, &options)

	content, err := os.ReadFile(outputPath)
	require.NoError(t, err)

	records, err := csv.NewReader(strings.NewReader(strings.TrimSpace(string(content)))).ReadAll()
	require.NoError(t, err)
	require.Len(t, records, 2, "expected a header and one row: %q", string(content))

	header := records[0]
	require.NotContains(t, header, "status_code")
	require.NotContains(t, header, "tech")
	require.Contains(t, header, "url")
	require.Len(t, records[1], len(header), "row cells do not line up with the header")
}

func TestExcludeOutputFieldsDropsMarkdownColumns(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "out.md")
	options := Options{
		MarkDownOutput:      true,
		Output:              outputPath,
		ExcludeOutputFields: []string{"status_code", "words"},
	}
	runExclusionScan(t, &options)

	content, err := os.ReadFile(outputPath)
	require.NoError(t, err)

	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	require.Len(t, lines, 3, "expected a header, a separator and one row: %q", string(content))

	header := trimmedCells(splitMarkdownCells(lines[0]))
	require.NotContains(t, header, "status_code")
	require.NotContains(t, header, "words")
	require.Contains(t, header, "url")
	require.Len(t, splitMarkdownCells(lines[1]), len(header), "the separator does not match the header")
	require.Len(t, splitMarkdownCells(lines[2]), len(header), "the row does not match the header")
}

func trimmedCells(cells []string) []string {
	trimmed := make([]string, len(cells))
	for i, cell := range cells {
		trimmed[i] = strings.TrimSpace(cell)
	}
	return trimmed
}

// A field named by its Go name, which is what -eof accepted before, still goes.
func TestExcludeOutputFieldsAcceptsGoFieldName(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "out.json")
	options := Options{
		JSONOutput:          true,
		Output:              outputPath,
		ExcludeOutputFields: []string{"URL"},
	}
	runExclusionScan(t, &options)

	content, err := os.ReadFile(outputPath)
	require.NoError(t, err)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(string(content))), &decoded))
	require.NotContains(t, decoded, "url")
	require.Contains(t, decoded, "host")
}

// Without -eof the output keeps every key it had.
func TestNoExcludeOutputFieldsKeepsEveryKey(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "out.json")
	options := Options{JSONOutput: true, Output: outputPath}
	runExclusionScan(t, &options)

	content, err := os.ReadFile(outputPath)
	require.NoError(t, err)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(string(content))), &decoded))
	for _, key := range []string{"status_code", "failed", "timestamp", "url"} {
		require.Contains(t, decoded, key)
	}
}

// gocsv flattens a nested struct into dotted columns, so -eof has to reach the
// columns a field prints as well as the field itself.
func TestExcludeOutputFieldsDropsFlattenedCSVColumns(t *testing.T) {
	tests := []struct {
		name    string
		exclude string
		gone    []string
		kept    []string
	}{
		{
			name:    "parent field",
			exclude: "wordpress",
			gone:    []string{"wordpress.Plugins", "wordpress.Themes"},
		},
		{
			name:    "one flattened column",
			exclude: "wordpress.Plugins",
			gone:    []string{"wordpress.Plugins"},
			kept:    []string{"wordpress.Themes"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			outputPath := filepath.Join(t.TempDir(), "out.csv")
			options := Options{
				CSVOutput:           true,
				Output:              outputPath,
				ExcludeOutputFields: []string{tt.exclude},
			}
			runExclusionScan(t, &options)

			content, err := os.ReadFile(outputPath)
			require.NoError(t, err)
			records, err := csv.NewReader(strings.NewReader(strings.TrimSpace(string(content)))).ReadAll()
			require.NoError(t, err)
			require.NotEmpty(t, records)

			header := records[0]
			for _, column := range tt.gone {
				require.NotContains(t, header, column)
			}
			for _, column := range tt.kept {
				require.Contains(t, header, column)
			}
			for _, record := range records[1:] {
				require.Len(t, record, len(header), "row cells do not line up with the header")
			}
		})
	}
}

// A dotted name drops that key of the object, not the object.
func TestExcludeOutputFieldsDropsNestedJSONKey(t *testing.T) {
	result := Result{
		URL:       "https://example.com/",
		WordPress: &WordPressInfo{Plugins: []string{"akismet"}, Themes: []string{"twentytwentyfour"}},
	}
	data := []byte(result.JSON(&ScanOptions{}))

	dropped := newFieldExclusions([]string{"wordpress.plugins"}).dropJSON(data)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal(dropped, &decoded))
	wordpress, ok := decoded["wordpress"].(map[string]any)
	require.True(t, ok, "the wordpress object must stay: %s", string(dropped))
	require.NotContains(t, wordpress, "plugins")
	require.Contains(t, wordpress, "themes")

	// Naming the parent still drops the whole object.
	dropped = newFieldExclusions([]string{"wordpress"}).dropJSON(data)

	var whole map[string]any
	require.NoError(t, json.Unmarshal(dropped, &whole))
	require.NotContains(t, whole, "wordpress")
}

// A dotted name on a field that is not an object leaves the value alone: it
// used to come back as an empty object and lose the title.
func TestExcludeOutputFieldsKeepsNonObjectForDottedName(t *testing.T) {
	result := Result{URL: "https://example.com/", Title: "Example Domain"}
	data := []byte(result.JSON(&ScanOptions{}))

	dropped := newFieldExclusions([]string{"title.foo"}).dropJSON(data)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal(dropped, &decoded))
	require.Equal(t, "Example Domain", decoded["title"])
}

// The markdown cell holds the whole object, so a nested name has to reach it
// there too, and keep the sibling.
func TestExcludeOutputFieldsDropsNestedMarkdownKey(t *testing.T) {
	exclusions := newFieldExclusions([]string{"wordpress.plugins"})
	require.NotNil(t, exclusions)

	result := Result{
		URL:       "https://example.com/",
		WordPress: &WordPressInfo{Plugins: []string{"akismet"}, Themes: []string{"twentytwentyfour"}},
	}
	dropped := exclusions.dropMarkdownColumns(result.MarkdownHeader() + result.MarkdownRow(nil))

	lines := strings.Split(strings.TrimSpace(dropped), "\n")
	require.Len(t, lines, 3)

	header := trimmedCells(splitMarkdownCells(lines[0]))
	wordpressColumn := -1
	for i, name := range header {
		if name == "wordpress" {
			wordpressColumn = i
		}
	}
	require.NotEqual(t, -1, wordpressColumn, "the wordpress column must stay")

	cell := splitMarkdownCells(lines[2])[wordpressColumn]
	require.NotContains(t, cell, "plugins")
	require.Contains(t, cell, "themes")
}

// A column that prints a scalar is never treated as an object, even when the
// text it holds looks like json.
func TestExcludeOutputFieldsKeepsJSONLookingMarkdownScalar(t *testing.T) {
	exclusions := newFieldExclusions([]string{"title.foo"})
	require.NotNil(t, exclusions)

	title := `{"foo":"secret","bar":"keep"}`
	result := Result{URL: "https://example.com/", Title: title}
	dropped := exclusions.dropMarkdownColumns(result.MarkdownHeader() + result.MarkdownRow(nil))

	lines := strings.Split(strings.TrimSpace(dropped), "\n")
	require.Len(t, lines, 3)
	require.Contains(t, lines[2], `{"foo":"secret","bar":"keep"}`, "the title text must be untouched: %s", lines[2])
}

func TestDropJSONKeepsKeyOrder(t *testing.T) {
	exclusions := newFieldExclusions([]string{"failed"})
	require.NotNil(t, exclusions)

	dropped := exclusions.dropJSON([]byte(`{"timestamp":"t","failed":false,"url":"u","status_code":200}`))
	require.Equal(t, `{"timestamp":"t","url":"u","status_code":200}`, string(dropped))
}

// An escaped pipe inside a cell is not a column separator, so dropping a
// column must not split that cell.
func TestDropMarkdownColumnsKeepsEscapedPipes(t *testing.T) {
	exclusions := newFieldExclusions([]string{"failed"})
	require.NotNil(t, exclusions)

	result := Result{Title: "a|b", URL: "http://x"}
	dropped := exclusions.dropMarkdownColumns(result.MarkdownHeader() + result.MarkdownRow(nil))

	lines := strings.Split(strings.TrimSpace(dropped), "\n")
	require.Len(t, lines, 3)

	header := trimmedCells(splitMarkdownCells(lines[0]))
	require.NotContains(t, header, "failed")
	require.Len(t, splitMarkdownCells(lines[1]), len(header))
	require.Len(t, splitMarkdownCells(lines[2]), len(header))
	require.Contains(t, lines[2], `a\|b`, "the escaped pipe in the title was split")
}

// A retained cell can end in whitespace of its own, and the csv writer does
// not quote it. Only the record terminator the writer adds is dropped, so the
// value that came out of the header or the row is the value that stays.
func TestDropCSVCellsKeepsTrailingWhitespace(t *testing.T) {
	for name, row := range map[string]string{
		"non-breaking space": "https://example.com,200,nginx\u00a0",
		"space":              "https://example.com,200,nginx ",
	} {
		t.Run(name, func(t *testing.T) {
			got := dropCSVCells(row, []int{1})
			require.Equal(t, "https://example.com,"+strings.TrimPrefix(row, "https://example.com,200,"), got)
		})
	}
}

// The Result handed to OnResult carries the same removals as the printed
// formats: a name matched by json key, Go name, csv or markdown column, or a
// dotted name inside an object, is zeroed and the original is left alone.
func TestExcludeOutputFieldsZeroesResultForOnResult(t *testing.T) {
	result := Result{
		URL:             "https://example.com/",
		StatusCode:      200,
		ResponseHeaders: map[string]interface{}{"Server": "nginx"},
		ResponseBody:    "secret",
		WordPress:       &WordPressInfo{Plugins: []string{"akismet"}, Themes: []string{"twentytwentyfour"}},
		KnowledgeBase:   map[string]any{"PageType": "login", "CPE": "cpe:/a:x"},
	}
	exclusions := newFieldExclusions([]string{"status_code", "header", "body", "wordpress.plugins", "knowledgebase.PageType"})
	require.NotNil(t, exclusions)

	filtered := exclusions.filterResult(result)
	require.Zero(t, filtered.StatusCode)
	require.Nil(t, filtered.ResponseHeaders)
	require.Empty(t, filtered.ResponseBody)
	require.NotNil(t, filtered.WordPress)
	require.Nil(t, filtered.WordPress.Plugins)
	require.Equal(t, []string{"twentytwentyfour"}, filtered.WordPress.Themes)
	require.NotContains(t, filtered.KnowledgeBase, "PageType")
	require.Equal(t, "cpe:/a:x", filtered.KnowledgeBase["CPE"])
	require.Equal(t, "https://example.com/", filtered.URL)

	require.Equal(t, 200, result.StatusCode)
	require.Equal(t, "secret", result.ResponseBody)
	require.Equal(t, []string{"akismet"}, result.WordPress.Plugins)
	require.Contains(t, result.KnowledgeBase, "PageType")

	byGoName := newFieldExclusions([]string{"URL", "WordPress"})
	require.NotNil(t, byGoName)
	filtered = byGoName.filterResult(result)
	require.Empty(t, filtered.URL)
	require.Nil(t, filtered.WordPress)
	require.Equal(t, 200, filtered.StatusCode)
}

// The same exclusions reach OnResult in a real scan, not only the files.
func TestExcludeOutputFieldsZeroesResultInOnResult(t *testing.T) {
	var got Result
	options := Options{
		ExcludeOutputFields: []string{"status_code", "header", "body"},
		OnResult:            func(result Result) { got = result },
	}
	runExclusionScan(t, &options)

	require.Zero(t, got.StatusCode)
	require.Nil(t, got.ResponseHeaders)
	require.Empty(t, got.ResponseBody)
	require.NotEmpty(t, got.URL)
}

// The knowledge base keys are Go names with capitals (PageType, GotConn), and a
// dotted -eof name is lowercased, so the child lookup has to compare the
// lowercased key as well.
func TestExcludeOutputFieldsDropsNestedKeyWithCapitals(t *testing.T) {
	result := Result{
		URL:           "https://example.com/",
		KnowledgeBase: map[string]any{"PageType": "login", "CPE": "cpe:/a:x"},
	}
	data := []byte(result.JSON(&ScanOptions{}))

	dropped := newFieldExclusions([]string{"knowledgebase.PageType"}).dropJSON(data)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal(dropped, &decoded))
	kb, ok := decoded["knowledgebase"].(map[string]any)
	require.True(t, ok, "the knowledge base object must stay: %s", string(dropped))
	require.NotContains(t, kb, "PageType")
	require.Contains(t, kb, "CPE")
}

// A dotted Go field name drops the json key that field prints under.
func TestExcludeOutputFieldsDropsNestedGoNamedJSONKeys(t *testing.T) {
	result := Result{
		URL:     "https://example.com/",
		ASN:     &AsnResponse{AsNumber: "AS13335", AsName: "CLOUDFLARENET"},
		TLSData: &clients.Response{ProbeStatus: true, CertificateResponse: &clients.CertificateResponse{SubjectCN: "example.com", IssuerCN: "Let's Encrypt"}},
	}
	for _, tc := range []struct {
		name, field, parent, jsonKey string
	}{
		{"asn Go name", "asn.AsNumber", "asn", "as_number"},
		{"tls Go name", "tls.ProbeStatus", "tls", "probe_status"},
		{"tls promoted Go name", "tls.SubjectCN", "tls", "subject_cn"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exclusions := newFieldExclusions([]string{tc.field})
			require.NotNil(t, exclusions)

			filtered := exclusions.filterResult(result)
			row := exclusions.dropJSON([]byte(filtered.JSON(&ScanOptions{})))
			var decoded map[string]any
			require.NoError(t, json.Unmarshal(row, &decoded))
			parent, ok := decoded[tc.parent].(map[string]any)
			require.True(t, ok, "the %s object must stay: %s", tc.parent, string(row))
			require.NotContains(t, parent, tc.jsonKey)
		})
	}
}

// A dotted Go field name for a promoted field of an embedded struct zeroes that
// field in OnResult without mutating the original, and drops its json key.
func TestExcludeOutputFieldsDropsPromotedNestedField(t *testing.T) {
	result := Result{
		URL: "https://example.com/",
		TLSData: &clients.Response{
			ProbeStatus: true,
			CertificateResponse: &clients.CertificateResponse{
				SubjectCN: "example.com",
				IssuerCN:  "Let's Encrypt",
			},
		},
	}
	exclusions := newFieldExclusions([]string{"tls.SubjectCN"})
	require.NotNil(t, exclusions)

	filtered := exclusions.filterResult(result)
	require.NotNil(t, filtered.TLSData)
	require.NotNil(t, filtered.TLSData.CertificateResponse)
	require.Empty(t, filtered.TLSData.SubjectCN)
	require.Equal(t, "Let's Encrypt", filtered.TLSData.IssuerCN)
	require.Equal(t, "example.com", result.TLSData.SubjectCN, "original result must not be mutated")

	row := exclusions.dropJSON([]byte(result.JSON(&ScanOptions{})))
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(row, &decoded))
	tlsObj, ok := decoded["tls"].(map[string]any)
	require.True(t, ok, "the tls object must stay: %s", string(row))
	require.NotContains(t, tlsObj, "subject_cn")
	require.Equal(t, "Let's Encrypt", tlsObj["issuer_cn"])
}
