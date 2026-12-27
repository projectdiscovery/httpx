package httpx

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// goja reads a top-level await as an identifier and stops at the token after it,
// so the await the parser stopped at has to be found without counting one that
// sits in a comment, a string, a regexp literal or a template.
func TestModuleSyntaxAwaitInsideCommentsAndLiterals(t *testing.T) {
	cases := []struct{ name, script string }{
		{"comment", `const r = await /* await / */ fetch("https://api.example.org/v1");`},
		{"regexp", "const re = /.\"/; const r = await fetch(\"https://api.example.org/v1\");"},
		{"nested-template", "const t = `${`.'`}`; const r = await fetch(\"https://api.example.org/v1\");"},
		{"template-expression", "const t = `${1 + 2}`; const r = await fetch(\"https://api.example.org/v1\");"},
		{"line-comment", "// await\nconst r = await fetch(\"https://api.example.org/v1\");"},
		{"plain", `const r = await fetch("https://api.example.org/v1");`},
	}
	for _, c := range cases {
		domains := map[string]struct{}{}
		fqdns := map[string]struct{}{}
		extractDomainsFromJS(c.script, domains, fqdns, "")
		require.Contains(t, domains, "example.org", c.name)
	}
}

// A property named await is not module syntax: the script stays a broken script
// and its domains are not extracted from the AST path.
func TestModuleSyntaxPropertyAwaitIsNotModuleSyntax(t *testing.T) {
	script := "const r = `${obj.await fetch(\"https://api.example.org/v1\")}`;"
	domains := map[string]struct{}{}
	fqdns := map[string]struct{}{}
	extractDomainsFromJS(script, domains, fqdns, "")
	require.NotContains(t, domains, "example.org")
}

// A body with thousands of comments that each hold an await must not make the
// scan quadratic: every candidate used to be tested against the whole tail.
func TestModuleSyntaxScanStaysLinearOnRepeatedComments(t *testing.T) {
	script := strings.Repeat("// await\n", 4000) + "var x = ;"
	start := time.Now()
	extractDomainsFromJS(script, map[string]struct{}{}, map[string]struct{}{}, "")
	require.Less(t, time.Since(start), 500*time.Millisecond, "the scan reads the body more than once")
}

// Awaits followed by a regexp literal on one long line must not make the scan
// quadratic: every candidate used to read on to the next line break.
func TestModuleSyntaxScanStaysLinearOnAwaitRegexps(t *testing.T) {
	script := strings.Repeat("await/x;", 40000) + "\nvar x = ;"
	start := time.Now()
	extractDomainsFromJS(script, map[string]struct{}{}, map[string]struct{}{}, "")
	require.Less(t, time.Since(start), 500*time.Millisecond, "the scan reads the line once per await")
}
