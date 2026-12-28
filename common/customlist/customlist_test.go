package customlist

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// A value that cannot apply must not be dropped: the scan would then probe a
// host the user listed as allowed or denied.
func TestCustomListRejectsAnEntryThatCannotApply(t *testing.T) {
	for _, value := range []string{
		"10.0.0.0/33",
		"AS15169",
		"example.com",
		"10.0.0.1,10.0.0/8x",
	} {
		t.Run(value, func(t *testing.T) {
			list := CustomList{}
			err := list.Set(value)
			require.Error(t, err)
			require.Empty(t, list)
		})
	}
}

func TestCustomListTakesIPsCIDRsAndFiles(t *testing.T) {
	list := CustomList{}
	require.NoError(t, list.Set("10.0.0.1,10.0.0.0/8"))
	require.Equal(t, []string{"10.0.0.1", "10.0.0.0/8"}, []string(list))

	dir := t.TempDir()
	file := filepath.Join(dir, "deny.txt")
	require.NoError(t, os.WriteFile(file, []byte("192.0.2.1\n192.0.2.0/24\n\n"), 0o600))

	fromFile := CustomList{}
	require.NoError(t, fromFile.Set(file))
	require.Equal(t, []string{"192.0.2.1", "192.0.2.0/24"}, []string(fromFile))

	commented := filepath.Join(dir, "commented.txt")
	require.NoError(t, os.WriteFile(commented, []byte("# office ranges\n10.0.0.0/8\n  # vpn\n192.0.2.1\n"), 0o600))
	fromCommented := CustomList{}
	require.NoError(t, fromCommented.Set(commented))
	require.Equal(t, []string{"10.0.0.0/8", "192.0.2.1"}, []string(fromCommented))

	nested := filepath.Join(dir, "nested.txt")
	require.NoError(t, os.WriteFile(nested, []byte(file+"\n198.51.100.1\n"), 0o600))
	fromNested := CustomList{}
	require.NoError(t, fromNested.Set(nested))
	require.Equal(t, []string{"192.0.2.1", "192.0.2.0/24", "198.51.100.1"}, []string(fromNested))

	self := filepath.Join(dir, "self.txt")
	require.NoError(t, os.WriteFile(self, []byte(self+"\n"), 0o600))
	selfList := CustomList{}
	err := selfList.Set(self)
	require.ErrorContains(t, err, "files are nested too deeply")
	require.Empty(t, selfList)

	badFile := filepath.Join(dir, "bad.txt")
	require.NoError(t, os.WriteFile(badFile, []byte("192.0.2.1\nAS15169\n"), 0o600))
	bad := CustomList{}
	err = bad.Set(badFile)
	require.Error(t, err)
	require.Contains(t, err.Error(), "AS15169")
	require.Contains(t, err.Error(), "bad.txt")
}
