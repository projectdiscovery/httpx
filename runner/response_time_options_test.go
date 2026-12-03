package runner

import (
	"testing"

	httpxcommon "github.com/projectdiscovery/httpx/common/httpx"
	"github.com/stretchr/testify/require"
)

func TestValidateOptionsResponseTime(t *testing.T) {
	for _, flag := range []string{"-mrt", "-frt"} {
		for _, expression := range []string{"abc>1s", ">1s2", ">1m30", ">1s<2s", ">=", ">10000000000"} {
			t.Run(flag+"/invalid/"+expression, func(t *testing.T) {
				options := &Options{Threads: 1, Protocol: string(httpxcommon.UNKNOWN)}
				if flag == "-mrt" {
					options.OutputMatchResponseTime = expression
				} else {
					options.OutputFilterResponseTime = expression
				}
				err := options.ValidateOptions()
				require.Error(t, err)
				require.Contains(t, err.Error(), flag)
			})
		}
		for _, expression := range []string{"", ">2", "<.5", ">-0.5", ">=1m30s", " != 100ms "} {
			t.Run(flag+"/valid/"+expression, func(t *testing.T) {
				options := &Options{Threads: 1, Protocol: string(httpxcommon.UNKNOWN)}
				if flag == "-mrt" {
					options.OutputMatchResponseTime = expression
				} else {
					options.OutputFilterResponseTime = expression
				}
				require.NoError(t, options.ValidateOptions())
			})
		}
	}
}
