package runner

import (
	"strings"
	"testing"
	"time"
)

func benchmarkResult() Result {
	body := strings.Repeat("the quick brown fox jumps over the lazy dog ", 200)
	return Result{
		Timestamp:     time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC),
		URL:           "https://example.com/some/path?with=query&and=more",
		Input:         "example.com",
		Location:      "https://example.com/",
		Title:         "Example Domain",
		Scheme:        "https",
		WebServer:     "nginx",
		ContentType:   "text/html",
		Method:        "GET",
		Host:          "example.com",
		HostIP:        "93.184.216.34",
		Path:          "/some/path",
		FinalURL:      "https://example.com/some/path?with=query&and=more",
		ResponseTime:  "12.5ms",
		A:             []string{"93.184.216.34"},
		AAAA:          []string{"2606:2800:220:1:248:1893:25c8:1946"},
		Technologies:  []string{"Nginx", "PHP:8.1", "jQuery"},
		Words:         1800,
		Lines:         120,
		StatusCode:    200,
		ContentLength: 9000,
		BodyPreview:   body[:200],
		ResponseBody:  body,
		Raw:           "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n" + body,
		RequestRaw:    []byte("GET /some/path HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		FavIconMMH3:   "1234567890",
		FavIconMD5:    "d41d8cd98f00b204e9800998ecf8427e",
		KnowledgeBase: map[string]any{"pHash": uint64(0)},
		WordPress:     &WordPressInfo{Plugins: []string{"akismet", "jetpack"}, Themes: []string{"twentytwentyfour"}},
	}
}

// BenchmarkCSVRow is the cost a scan pays per result with -csv.
func BenchmarkCSVRow(b *testing.B) {
	result := benchmarkResult()
	scanopts := &ScanOptions{MaxResponseBodySizeToSave: 5000}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = result.CSVRow(scanopts)
	}
}
