package customlist

import (
	"strings"
	"testing"
)

func TestCustomListStrictRejectsInvalidEntries(t *testing.T) {
	for _, entry := range []string{
		"10.0.0.0/33",
		"AS15169",
		"example.com",
		"does-not-exist.txt",
	} {
		t.Run(entry, func(t *testing.T) {
			var list CustomList
			err := list.Set(entry)
			if err == nil {
				t.Fatalf("Set(%q) returned nil error", entry)
			}
			if !strings.Contains(err.Error(), entry) {
				t.Fatalf("error %q does not name offending entry %q", err, entry)
			}
		})
	}
}

func TestCustomListStrictAcceptsValidEntries(t *testing.T) {
	var list CustomList
	if err := list.Set("10.0.0.1,10.0.0.0/24"); err != nil {
		t.Fatalf("Set(valid entries) returned error: %v", err)
	}
	if got, want := []string(list), []string{"10.0.0.1", "10.0.0.0/24"}; len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("list = %v, want %v", got, want)
	}
}
