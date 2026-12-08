package httpx

import "testing"

// An inline SVG can carry its own <title>. It names the graphic, not the page,
// so a page without an HTML title has an empty title.
func TestExtractTitleIgnoresSVGTitle(t *testing.T) {
	tests := map[string]string{
		`<html><body><svg><title>Logo</title></svg></body></html>`:                                 "",
		`<html><body><svg><title>Logo</title></svg><title>Late</title></body></html>`:              "Late",
		`<html><head><title>Real</title></head><body><svg><title>Logo</title></svg></body></html>`: "Real",
	}
	for body, want := range tests {
		if got := ExtractTitle(&Response{Data: []byte(body), Raw: body}); got != want {
			t.Errorf("ExtractTitle(%q) = %q, want %q", body, got, want)
		}
	}
}

// A title the DOM parser does not expose, as inside <noscript>, is still the
// page title. Only a title inside an SVG is skipped.
func TestExtractTitleRegexFallbackSkipsOnlySVG(t *testing.T) {
	tests := map[string]string{
		`<html><body><noscript><title>Enable JS</title></noscript></body></html>`:                               "Enable JS",
		`<html><body><svg><title>Logo</title></svg><noscript><title>Enable JS</title></noscript></body></html>`: "Enable JS",
		`<html><body><svg><title>Logo</title></svg></body></html>`:                                              "",
	}
	for body, want := range tests {
		if got := ExtractTitle(&Response{Data: []byte(body), Raw: body}); got != want {
			t.Errorf("ExtractTitle(%q) = %q, want %q", body, got, want)
		}
	}
}

// An unclosed or nested SVG, and SVG tags inside a comment, must neither leak
// an SVG title nor hide a real one.
func TestExtractTitleSVGEdgeCases(t *testing.T) {
	tests := map[string]string{
		`<html><body><svg><title>icon</title><p>hi</p></body></html>`:                                     "",
		`<html><body><svg><svg><title>a</title></svg><title>b</title></svg></body></html>`:                "",
		`<html><head><!-- <svg> --><noscript><title>Real</title></noscript><!-- </svg> --></head></html>`: "Real",
	}
	for body, want := range tests {
		if got := ExtractTitle(&Response{Data: []byte(body), Raw: body}); got != want {
			t.Errorf("ExtractTitle(%q) = %q, want %q", body, got, want)
		}
	}
}

// A <noscript> title must not beat a later ordinary title: a browser with
// scripting on ignores the noscript content.
func TestExtractTitleNoscriptDoesNotBeatLaterTitle(t *testing.T) {
	body := `<html><head><noscript><title>Enable JS</title></noscript><title>Real</title></head></html>`
	if got := ExtractTitle(&Response{Data: []byte(body), Raw: body}); got != "Real" {
		t.Errorf("ExtractTitle(%q) = %q, want %q", body, got, "Real")
	}
}
