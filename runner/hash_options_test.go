package runner

import (
	"testing"

	httpxcommon "github.com/projectdiscovery/httpx/common/httpx"
	"github.com/stretchr/testify/require"
)

func TestValidateOptionsRejectsUnsupportedHashType(t *testing.T) {
	for _, hashes := range []string{"bogus", "md5,bogus"} {
		options := &Options{Hashes: hashes, Threads: 1, Protocol: string(httpxcommon.UNKNOWN)}
		err := options.ValidateOptions()
		require.Error(t, err, hashes)
		require.Contains(t, err.Error(), "bogus")
	}
}

func TestValidateOptionsTrimsHashTypes(t *testing.T) {
	options := &Options{Hashes: "MD5, sha1,", Threads: 1, Protocol: string(httpxcommon.UNKNOWN)}
	require.NoError(t, options.ValidateOptions())
	require.Equal(t, "md5,sha1", options.Hashes)
}
