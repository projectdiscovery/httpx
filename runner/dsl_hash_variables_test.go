package runner

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDSLHashVariables(t *testing.T) {
	listed, err := dslVariables()
	require.NoError(t, err)

	for _, hashType := range []string{"md5", "mmh3", "sha1", "sha256", "sha512", "simhash"} {
		for _, name := range []string{"body_" + hashType, "header_" + hashType} {
			t.Run(name, func(t *testing.T) {
				require.Contains(t, listed, name)
				result := Result{Hashes: map[string]interface{}{name: "abc123"}}
				require.True(t, evalDslExpr(result, name+" == 'abc123'"))
				require.False(t, evalDslExpr(result, name+" == 'other'"))
			})
		}
	}
}

func TestDSLHashVariablesKeepResponseFields(t *testing.T) {
	result := Result{
		StatusCode:      200,
		ResponseBody:    "hello",
		ResponseHeaders: map[string]interface{}{"content_type": "text/plain"},
		Hashes:          map[string]interface{}{"body_md5": "abc123", "header_md5": "def456"},
	}
	for _, expression := range []string{
		"status_code == 200 && body_md5 == 'abc123'",
		"contains(body, 'hello') && header_md5 == 'def456'",
		"contains(header, 'text/plain')",
	} {
		require.True(t, evalDslExpr(result, expression), expression)
	}
}
