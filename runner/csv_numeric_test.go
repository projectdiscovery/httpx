package runner

import (
	"encoding/csv"
	"strings"
	"testing"
)

// The favicon hash is an int32, so about half of all hashes are negative. They
// are what users paste into Shodan (http.favicon.hash:-1234567), so the CSV
// formula guard must not turn them into text with a leading apostrophe.
func TestCSVRowKeepsNegativeFaviconHash(t *testing.T) {
	r := Result{URL: "https://example.com", FavIconMMH3: "-1165433915"}
	header, err := csv.NewReader(strings.NewReader(r.CSVHeader())).Read()
	if err != nil {
		t.Fatal(err)
	}
	row, err := csv.NewReader(strings.NewReader(r.CSVRow(nil))).Read()
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range header {
		if name == "favicon" {
			if row[i] != "-1165433915" {
				t.Fatalf("favicon column = %q, want -1165433915", row[i])
			}
			return
		}
	}
	t.Fatal("no favicon column")
}

// The guard must keep protecting values that can run as a formula.
func TestCSVRowStillGuardsFormulas(t *testing.T) {
	r := Result{URL: "https://example.com", Title: "=1+1"}
	row := r.CSVRow(nil)
	if !strings.Contains(row, "'=1+1") {
		t.Fatalf("formula not guarded: %s", row)
	}
}
