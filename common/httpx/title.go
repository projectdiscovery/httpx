package httpx

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"strings"

	"golang.org/x/net/html"
	"slices"
)

// errTitleNotFound reports a document that parsed but has no HTML title.
var errTitleNotFound = errors.New("title not found")

var (
	reTitle                 = regexp.MustCompile(`(?im)<\s*title.*>(.*?)<\s*/\s*title>`)
	reContentType           = regexp.MustCompile(`(?is)<meta\b[^>]*?charset\s*=\s*["']?([^"'\s;>/]+)`)
	reGenerator             = regexp.MustCompile(`(?i)<meta\b[^>]*?name\s*=\s*["']generator["'][^>]*?content\s*=\s*["']([^"']+)["']|<meta\b[^>]*?content\s*=\s*["']([^"']+)["'][^>]*?name\s*=\s*["']generator["']`)
	supportedTitleMimeTypes = []string{
		"text/html",
		"application/xhtml+xml",
		"application/xml",
		"application/rss+xml",
		"application/atom+xml",
		"application/xhtml+xml",
		"application/vnd.wap.xhtml+xml",
	}
)

// ExtractTitle from a response
func ExtractTitle(r *Response) (title string) {
	// Try to parse the DOM
	titleDom, err := getTitleWithDom(r)
	// The DOM is parsed with scripting off, so a title inside <noscript> is an
	// element like any other, and one inside an SVG stays in the SVG namespace.
	// A document that parsed and has no HTML title has no title; the regex is
	// only for a document the parser failed on.
	if err != nil {
		if !errors.Is(err, errTitleNotFound) {
			for _, match := range reTitle.FindAllString(r.Raw, -1) {
				title = match
				break
			}
		}
	} else if titleDom != nil {
		title = renderNode(titleDom)
	}

	title = html.UnescapeString(trimTitleTags(title))

	// Collapse runs of ASCII whitespace into one space, as browsers do for
	// document.title. Deleting line breaks and tabs instead glued the words
	// around them together ("Foo\nBar" became "FooBar"). The ends are trimmed of
	// any Unicode space, such as a no-break space, as before; one inside the
	// title is kept.
	title = collapseTitleSpace(title)

	return title
}

// collapseTitleSpace replaces each run of ASCII whitespace with one space in a
// single pass, without allocating a slice entry per word, so a huge title
// costs one buffer. The ends are trimmed of any Unicode space.
func collapseTitleSpace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	pendingSpace := false
	for _, r := range s {
		if isTitleSpace(r) {
			pendingSpace = true
			continue
		}
		if pendingSpace && b.Len() > 0 {
			b.WriteByte(' ')
		}
		pendingSpace = false
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func isTitleSpace(r rune) bool {
	return r == ' ' || r == '\n' || r == '\t' || r == '\v' || r == '\f' || r == '\r'
}

// ExtractGenerator extracts the content of <meta name="generator"> from a response.
func ExtractGenerator(r *Response) string {
	matches := reGenerator.FindSubmatch(r.Data)
	var raw []byte
	if len(matches) >= 3 {
		if len(matches[1]) > 0 {
			raw = matches[1]
		} else if len(matches[2]) > 0 {
			raw = matches[2]
		}
	}
	if len(raw) == 0 {
		return ""
	}
	// Postgres rejects NUL in TEXT, and one bad value rolls back the whole batch.
	value := strings.ReplaceAll(string(raw), "\x00", "")
	return strings.TrimSpace(html.UnescapeString(value))
}

func CanHaveTitleTag(mimeType string) bool {
	return slices.Contains(supportedTitleMimeTypes, strings.ToLower(strings.TrimSpace(mimeType)))
}

func getTitleWithDom(r *Response) (*html.Node, error) {
	// Parse as a browser with scripting on does first, so a <noscript> title
	// never beats a later ordinary one. Only when that finds no title and the
	// document contains a <noscript> element is it reparsed with scripting off,
	// which exposes a <noscript> title.
	htmlDoc, err := html.ParseWithOptions(bytes.NewReader(r.Data), html.ParseOptionEnableScripting(true))
	if err != nil {
		return nil, err
	}
	title, hasNoscript := findHTMLTitleAndNoscript(htmlDoc)
	if title != nil {
		return title, nil
	}
	if !hasNoscript {
		return nil, errTitleNotFound
	}
	htmlDoc, err = html.ParseWithOptions(bytes.NewReader(r.Data), html.ParseOptionEnableScripting(false))
	if err != nil {
		return nil, err
	}
	if title := findHTMLTitle(htmlDoc); title != nil {
		return title, nil
	}
	return nil, errTitleNotFound
}

// findHTMLTitleAndNoscript returns the first <title> in the HTML namespace and
// reports whether the document contains any HTML <noscript> element.
func findHTMLTitleAndNoscript(node *html.Node) (title *html.Node, hasNoscript bool) {
	if node.Type == html.ElementNode && node.Namespace == "" {
		if node.Data == "title" {
			return node, false
		}
		if node.Data == "noscript" {
			hasNoscript = true
		}
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		childTitle, childNoscript := findHTMLTitleAndNoscript(child)
		if childTitle != nil {
			return childTitle, true
		}
		if childNoscript {
			hasNoscript = true
		}
	}
	return nil, hasNoscript
}

// findHTMLTitle returns the first <title> in the HTML namespace. An SVG
// <title> names the graphic, not the page.
func findHTMLTitle(node *html.Node) *html.Node {
	if node.Type == html.ElementNode && node.Data == "title" && node.Namespace == "" {
		return node
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if title := findHTMLTitle(child); title != nil {
			return title
		}
	}
	return nil
}

func renderNode(n *html.Node) string {
	var buf bytes.Buffer
	w := io.Writer(&buf)
	html.Render(w, n) //nolint
	return buf.String()
}

func trimTitleTags(title string) string {
	titleBegin := strings.Index(title, ">")
	titleEnd := strings.Index(title, "</")
	if titleEnd < 0 || titleBegin < 0 || titleEnd <= titleBegin {
		return title
	}
	return title[titleBegin+1 : titleEnd]
}
