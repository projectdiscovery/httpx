package customport

import (
	"fmt"
	"sync"
	"testing"

	"github.com/projectdiscovery/httpx/common/httpx"
	"github.com/stretchr/testify/require"
)

// A rejected Set must leave the parsed ports exactly as they were: the earlier
// entries of the value were valid, but the run they belong to was not.
func TestSetIsAtomicOnValidationError(t *testing.T) {
	Ports = make(map[int]string)
	t.Cleanup(func() { Ports = make(map[int]string) })

	var ports CustomPorts
	require.NoError(t, ports.Set("http:80"))

	err := ports.Set("https:80,8080-8082,0")
	require.Error(t, err)

	require.Equal(t, map[int]string{80: httpx.HTTP}, Snapshot(), "a rejected value changed the ports")
	require.Equal(t, []string{"http:80"}, []string(ports), "a rejected value was recorded")
}

// Set can be called while another goroutine reads the ports, which a scan does
// when it walks them per target. Run with -race.
func TestConcurrentSetAndReadAreSynchronized(t *testing.T) {
	Ports = make(map[int]string)
	t.Cleanup(func() { Ports = make(map[int]string) })

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var ports CustomPorts
			require.NoError(t, ports.Set(fmt.Sprintf("http:%d-%d", 9000+i*10, 9009+i*10)))
		}(i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = Snapshot()
			}
		}()
	}
	wg.Wait()

	require.Len(t, Snapshot(), 80)
}
