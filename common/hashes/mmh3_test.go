package hashes

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/spaolacci/murmur3"
)

// Mmh3 must match the Shodan style favicon hash: the standard base64 text is
// wrapped at 76 characters with one newline per line, as Python's
// base64.encodebytes does. When the base64 text is an exact multiple of 76
// characters the last line gets a single newline, not two.
func TestMmh3SingleTrailingNewline(t *testing.T) {
	for _, size := range []int{1, 56, 57, 58, 114, 171} {
		data := []byte(strings.Repeat("a", size))
		enc := base64.StdEncoding.EncodeToString(data)
		var want strings.Builder
		for len(enc) > 76 {
			want.WriteString(enc[:76] + "\n")
			enc = enc[76:]
		}
		want.WriteString(enc + "\n")
		h := murmur3.New32WithSeed(0)
		_, _ = h.Write([]byte(want.String()))
		if got, exp := Mmh3(data), fmt.Sprintf("%d", int32(h.Sum32())); got != exp {
			t.Errorf("size %d: Mmh3 = %s, want %s", size, got, exp)
		}
	}
}
