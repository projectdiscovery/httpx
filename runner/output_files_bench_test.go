package runner

import (
	"path/filepath"
	"strings"
	"testing"
)

// The output files were written one syscall per line; the buffer in front of
// them pays one per 64 KiB. The direct case is what the writers did before.
func BenchmarkOutputFileWrite(b *testing.B) {
	line := strings.Repeat("x", 512) + "\n"

	for _, buffered := range []bool{false, true} {
		name := "direct"
		if buffered {
			name = "buffered"
		}
		b.Run(name, func(b *testing.B) {
			file := openOutputFile(false, filepath.Join(b.TempDir(), "out.json"))
			defer file.file.Close() //nolint:errcheck

			b.SetBytes(int64(len(line)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				var err error
				if buffered {
					_, err = file.buf.WriteString(line)
				} else {
					_, err = file.file.WriteString(line)
				}
				if err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			if err := file.buf.Flush(); err != nil {
				b.Fatal(err)
			}
		})
	}
}
