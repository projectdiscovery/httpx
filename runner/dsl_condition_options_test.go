package runner

import (
	"testing"

	httpxcommon "github.com/projectdiscovery/httpx/common/httpx"
	"github.com/stretchr/testify/require"
)

func TestValidateOptionsDSLConditions(t *testing.T) {
	for _, flag := range []string{"-mdc", "-fdc"} {
		set := func(expression string) *Options {
			options := &Options{Threads: 1, Protocol: string(httpxcommon.UNKNOWN)}
			if flag == "-mdc" {
				options.OutputMatchCondition = expression
			} else {
				options.OutputFilterCondition = expression
			}
			return options
		}
		for _, expression := range []string{"status_code ==", "status_code == 200 &&", "contains(body, 'x'", "(status_code == 200", "status_code === 200"} {
			t.Run(flag+"/invalid/"+expression, func(t *testing.T) {
				err := set(expression).ValidateOptions()
				require.Error(t, err)
				require.Contains(t, err.Error(), flag)
			})
		}
		for _, expression := range []string{"", "status_code == 200", "contains(body, 'x') && content_length > 10", "no_such_variable == 1"} {
			t.Run(flag+"/valid/"+expression, func(t *testing.T) {
				require.NoError(t, set(expression).ValidateOptions())
			})
		}
	}
}
