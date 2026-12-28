package httpx

import (
	"bytes"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/goja/ast"
	"github.com/projectdiscovery/goja/parser"
	mapsutil "github.com/projectdiscovery/utils/maps"
	stringsutil "github.com/projectdiscovery/utils/strings"
	"github.com/weppos/publicsuffix-go/publicsuffix"
)

const (
	potentialDomainRegex = `(?:^|['"/@])` + `([a-z0-9]+[a-z0-9.-]*\.[a-z]{2,})` + `(?:['"/@]|$)`
)

// jsBlank matches one whitespace character or comment in JavaScript.
const jsBlank = `(?:[\s\v\p{Z}\x{FEFF}]|/\*(?:[^*]|\*+[^*/])*\*+/|//[^\n\r\x{2028}\x{2029}]*[\n\r\x{2028}\x{2029}])`

var (
	potentialDomainsCompiled = regexp.MustCompile(potentialDomainRegex)
	reModuleKeyword          = regexp.MustCompile(`^(?:import|export|await)\b`)
	// The operand can be a regexp literal, which goja reads as divisions.
	reAwaitBefore    = regexp.MustCompile(`\bawait` + jsBlank + `*(?:` + jsBlank + `|/[^\n\r]*)?$`)
	reTrailingBlanks = regexp.MustCompile(jsBlank + `+$`)
	reURLInScript    = regexp.MustCompile("(?i)\\b[a-z][a-z0-9+.-]*://[^\\s'\"`<>\\\\]+")
	defaultDenylist  = []string{".3g2", ".3gp", ".7z", ".apk", ".arj", ".avi", ".axd", ".bmp", ".csv", ".deb", ".dll", ".doc", ".drv", ".eot", ".exe", ".flv", ".gif", ".gifv", ".gz", ".h264", ".ico", ".iso", ".jar", ".jpeg", ".jpg", ".lock", ".m4a", ".m4v", ".map", ".mkv", ".mov", ".mp3", ".mp4", ".mpeg", ".mpg", ".msi", ".ogg", ".ogm", ".ogv", ".otf", ".pdf", ".pkg", ".png", ".ppt", ".psd", ".rar", ".rm", ".rpm", ".svg", ".swf", ".sys", ".tar.gz", ".tar", ".tif", ".tiff", ".ttf", ".txt", ".vob", ".wav", ".webm", ".webp", ".wmv", ".woff", ".woff2", ".xcf", ".xls", ".xlsx", ".zip", ".css", ".js", ".map", ".php", ".sheet", ".ms", ".wp", ".html", ".htm", ".md"}
	suffixBlacklist  = map[string]struct{}{}

	urlAttrs = []string{"href", "src", "action", "formaction", "poster", "cite", "data-url", "data-href"}

	maxInlineScriptSize = 512 * 1024 // skip JS AST parsing for scripts larger than 512KB
)

type BodyDomain struct {
	Fqdns   []string `json:"body_fqdn,omitempty"`
	Domains []string `json:"body_domains,omitempty"`
}

func (h *HTTPX) BodyDomainGrab(r *Response) *BodyDomain {
	domains := make(map[string]struct{})
	fqdns := make(map[string]struct{})

	if len(r.Data) > 0 {
		switch {
		case looksLikeHTML(r.Data):
			inlineScripts := extractDomainsFromHTML(r.Data, domains, fqdns, r.Input)
			for _, script := range inlineScripts {
				if len(script) <= maxInlineScriptSize {
					extractDomainsFromJS(script, domains, fqdns, r.Input)
				}
			}
		case looksLikeJavaScript(r.Data, r.GetHeader("Content-Type")):
			if len(r.Data) <= maxInlineScriptSize {
				extractDomainsFromJS(string(r.Data), domains, fqdns, r.Input)
			} else {
				extractDomainsFromRegex(string(r.Data), domains, fqdns, r.Input)
			}
		default:
			extractDomainsFromRegex(r.Raw, domains, fqdns, r.Input)
		}
	} else {
		extractDomainsFromRegex(r.Raw, domains, fqdns, r.Input)
	}

	return &BodyDomain{Domains: mapsutil.GetKeys(domains), Fqdns: mapsutil.GetKeys(fqdns)}
}

func looksLikeHTML(data []byte) bool {
	trimmed := trimmedBodyPrefix(data)
	return len(trimmed) > 0 && trimmed[0] == '<'
}

func looksLikeJavaScript(data []byte, contentType string) bool {
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "javascript") || strings.Contains(ct, "ecmascript") {
		return true
	}

	trimmed := trimmedBodyPrefix(data)
	if len(trimmed) == 0 {
		return false
	}

	s := string(trimmed)
	return strings.HasPrefix(s, "var ") ||
		strings.HasPrefix(s, "const ") ||
		strings.HasPrefix(s, "let ") ||
		strings.HasPrefix(s, "function") ||
		strings.HasPrefix(s, "(function") ||
		strings.HasPrefix(s, "/*") ||
		strings.HasPrefix(s, "//") ||
		strings.HasPrefix(s, "import ") ||
		strings.HasPrefix(s, "export ") ||
		strings.HasPrefix(s, "!") ||
		strings.HasPrefix(s, "\"use strict\"") ||
		strings.HasPrefix(s, "'use strict'")
}

func trimmedBodyPrefix(data []byte) []byte {
	prefix := data
	if len(prefix) > 1024 {
		prefix = prefix[:1024]
	}
	// a UTF-8 BOM may be followed by whitespace before the first tag or token
	trimmed := bytes.TrimPrefix(bytes.TrimSpace(prefix), []byte{0xEF, 0xBB, 0xBF})
	return bytes.TrimSpace(trimmed)
}

func inputHostname(input string) string {
	input = strings.ToLower(strings.TrimSpace(input))
	if input == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(input); err == nil {
		return host
	}
	return input
}

// extractDomainsFromHTML parses HTML and extracts hostnames from URL-bearing
// attributes (href, src, action, etc.), meta tags, and srcset values.
// It returns the text content of inline <script> tags for downstream JS parsing.
func extractDomainsFromHTML(data []byte, domains, fqdns map[string]struct{}, input string) []string {
	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(data))
	if err != nil {
		return nil
	}

	var inlineScripts []string

	// URL-bearing attributes
	for _, attr := range urlAttrs {
		doc.Find("[" + attr + "]").Each(func(_ int, s *goquery.Selection) {
			if val, exists := s.Attr(attr); exists {
				if host := hostnameFromURL(val); host != "" {
					addDomainCandidate(host, domains, fqdns, input)
				}
			}
		})
	}

	// srcset contains comma-separated "url size" pairs
	doc.Find("[srcset]").Each(func(_ int, s *goquery.Selection) {
		if val, exists := s.Attr("srcset"); exists {
			for _, entry := range strings.Split(val, ",") {
				parts := strings.Fields(strings.TrimSpace(entry))
				if len(parts) > 0 {
					if host := hostnameFromURL(parts[0]); host != "" {
						addDomainCandidate(host, domains, fqdns, input)
					}
				}
			}
		}
	})

	// <meta> content attributes (open graph, canonical hints, etc.)
	doc.Find("meta[content]").Each(func(_ int, s *goquery.Selection) {
		content, exists := s.Attr("content")
		if !exists {
			return
		}
		if host := hostnameFromURL(content); host != "" {
			addDomainCandidate(host, domains, fqdns, input)
		}
		// <meta http-equiv="refresh" content="0;url=https://...">
		if httpEquiv, _ := s.Attr("http-equiv"); strings.EqualFold(httpEquiv, "refresh") {
			if host := hostnameFromURL(metaRefreshURL(content)); host != "" {
				addDomainCandidate(host, domains, fqdns, input)
			}
		}
	})

	// Collect inline <script> text for JS AST parsing or regex extraction
	doc.Find("script").Each(func(_ int, s *goquery.Selection) {
		if _, hasSrc := s.Attr("src"); hasSrc {
			return
		}
		text := strings.TrimSpace(s.Text())
		if text == "" {
			return
		}
		scriptType, _ := s.Attr("type")
		if strings.EqualFold(scriptType, "application/ld+json") || strings.EqualFold(scriptType, "application/json") {
			// JSON blocks can't be parsed by goja; extract domains via regex
			extractDomainsFromRegex(text, domains, fqdns, input)
		} else {
			inlineScripts = append(inlineScripts, text)
		}
	})

	return inlineScripts
}

// extractDomainsFromJS parses JavaScript using goja's AST parser and extracts
// domain candidates from string literals and template literal elements.
// ES modules, dynamic import() and top-level await are valid scripts that goja
// cannot parse, so those go through the regex instead. Broken scripts are skipped.
func extractDomainsFromJS(script string, domains, fqdns map[string]struct{}, input string) {
	program, err := parser.ParseFile(nil, "", script, 0)
	if err != nil {
		if isModuleSyntaxError(script, err) {
			extractDomainsFromRegex(script, domains, fqdns, input)
			// the regex needs a quote or slash after the host, so URLs with a
			// port, query or fragment there are read as URLs too
			for _, u := range reURLInScript.FindAllString(script, -1) {
				if host := hostnameFromURL(u); host != "" {
					addDomainCandidate(host, domains, fqdns, input)
				}
			}
		}
		return
	}
	defer func() {
		_ = recover()
	}()
	walkProgram(program, func(value string) {
		for _, match := range potentialDomainsCompiled.FindAllStringSubmatch(value, -1) {
			if len(match) >= 2 {
				addDomainCandidate(match[1], domains, fqdns, input)
			}
		}
		if host := hostnameFromURL(value); host != "" {
			addDomainCandidate(host, domains, fqdns, input)
		}
	})
}

// isModuleSyntaxError reports whether goja stopped at module syntax. The first
// error is at the import, export or "for await" keyword, or, because goja reads a
// top-level await as an identifier, at the token after it. Only whitespace,
// comments and a part of a regexp literal can be between the two.
func isModuleSyntaxError(script string, err error) bool {
	offset, ok := firstErrorOffset(script, err)
	if !ok {
		return false
	}
	if reModuleKeyword.MatchString(script[offset:]) {
		return true
	}
	start, property, ok := awaitKeywordBefore(script[:offset])
	if ok && property {
		return false
	}
	if !ok {
		// The scanner can read a slash the wrong way and lose the await. Then
		// the check that does not read the source as code decides.
		loc := reAwaitBefore.FindStringIndex(script[:offset])
		if loc == nil || isPropertyName(script[:loc[0]]) {
			return false
		}
		start = loc[0]
	}
	// The await can be part of a comment. Then the same error is still there
	// without it.
	const keyword = "await"
	blanked := script[:start] + strings.Repeat(" ", len(keyword)) + script[start+len(keyword):]
	_, err = parser.ParseFile(nil, "", blanked, 0)
	if err == nil {
		return true
	}
	next, ok := firstErrorOffset(blanked, err)
	return ok && next != offset
}

// awaitKeywordBefore returns the start of the last await keyword that is code in
// src, and whether it names a property of the object before it. Comments, string
// literals, regexp literals and template literals are skipped, including the
// expressions inside a template, so an await in any of them is not taken for the
// keyword the parser stopped at.
func awaitKeywordBefore(src string) (int, bool, bool) {
	scan := &jsScan{src: src}
	scan.code(0, false)
	lastBreak := strings.LastIndexAny(src, "\n\r")
	for i := len(scan.awaits) - 1; i >= 0; i-- {
		if awaitTailOK(src[scan.awaits[i].end:], lastBreak-scan.awaits[i].end) {
			return scan.awaits[i].start, scan.awaits[i].property, true
		}
	}
	return 0, false, false
}

// awaitTailOK reports whether only blanks, comments or the rest of a regexp
// literal can follow the keyword, which is what the parser reads between the
// await and the token it stops at. lastBreak is the index of the last line break
// in rest, or below 0 when there is none.
func awaitTailOK(rest string, lastBreak int) bool {
	for i := 0; i < len(rest); {
		switch c := rest[i]; {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f':
			i++
		case c >= utf8.RuneSelf:
			r, size := utf8.DecodeRuneInString(rest[i:])
			if !unicode.IsSpace(r) && r != '\ufeff' {
				return false
			}
			i += size
		case strings.HasPrefix(rest[i:], "//"):
			j := strings.IndexAny(rest[i+2:], "\n\r\u2028\u2029")
			if j < 0 {
				return true
			}
			i += 2 + j
			_, size := utf8.DecodeRuneInString(rest[i:])
			i += size
		case strings.HasPrefix(rest[i:], "/*"):
			j := strings.Index(rest[i+2:], "*/")
			if j < 0 {
				return false
			}
			i += 2 + j + 2
		case c == '/':
			return i > lastBreak
		default:
			return false
		}
	}
	return true
}

// jsAwait is an await keyword the scanner read as code.
type jsAwait struct {
	start, end int
	property   bool
}

// jsScan walks JavaScript source once and records the await keywords it reads as
// code. It tracks the last code characters, so a keyword after a dot is known to
// name a property, and it reads regexp literals apart from divisions.
type jsScan struct {
	src    string
	awaits []jsAwait
	prev   []byte
	// word is the identifier read last, when it is the last code read and does
	// not name a property.
	word string
}

func (s *jsScan) push(c byte) {
	s.word = ""
	s.prev = append(s.prev, c)
	if len(s.prev) > 3 {
		s.prev = s.prev[len(s.prev)-3:]
	}
}

// propertyName reports whether the last code character is a dot that is not a
// spread, so the name after it is a property.
func (s *jsScan) propertyName() bool {
	n := len(s.prev)
	if n == 0 || s.prev[n-1] != '.' {
		return false
	}
	return n < 3 || s.prev[n-2] != '.' || s.prev[n-3] != '.'
}

// regexpAllowed reports whether a slash at this point opens a regexp literal
// rather than dividing, from the last code character read.
func (s *jsScan) regexpAllowed() bool {
	if len(s.prev) == 0 {
		return true
	}
	c := s.prev[len(s.prev)-1]
	if isJSIdentByte(c) {
		// after these keywords an expression starts, as in return/re/.test(s)
		switch s.word {
		case "return", "typeof", "instanceof", "in", "case", "void", "delete", "throw", "else", "do":
			return true
		}
		return false
	}
	return c != ')' && c != ']'
}

// code reads source from i and returns the index after what it could read. With
// stopAtBrace it reads one template expression and returns the index after its
// closing brace. A construct it cannot read in full ends the scan: what was read
// before it is kept, and the caller falls back to it.
func (s *jsScan) code(i int, stopAtBrace bool) int {
	src := s.src
	depth := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			j := strings.IndexAny(src[i+2:], "\n\r\u2028\u2029")
			if j < 0 {
				return len(src)
			}
			i += 2 + j
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			j := strings.Index(src[i+2:], "*/")
			if j < 0 {
				return len(src)
			}
			i += 2 + j + 2
		case c == '"' || c == '\'':
			i = skipJSString(src, i, c)
			s.push(')')
		case c == '`':
			i = s.template(i)
			s.push(')')
		case c == '/' && s.regexpAllowed():
			i = skipJSRegexp(src, i)
			s.push(')')
		case isJSIdentStart(c):
			start := i
			for i < len(src) && isJSIdentByte(src[i]) {
				i++
			}
			property := s.propertyName()
			if src[start:i] == "await" {
				s.awaits = append(s.awaits, jsAwait{start: start, end: i, property: property})
			}
			s.push(src[i-1])
			if !property {
				s.word = src[start:i]
			}
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f':
			i++
		case c >= utf8.RuneSelf:
			r, size := utf8.DecodeRuneInString(src[i:])
			if !unicode.IsSpace(r) && r != '\ufeff' {
				// a non-ASCII identifier character, as in é / 2
				s.push('a')
			}
			i += size
		default:
			if stopAtBrace {
				switch c {
				case '}':
					if depth == 0 {
						return i + 1
					}
					depth--
				case '{':
					depth++
				}
			}
			s.push(c)
			i++
		}
	}
	return i
}

// template reads the template literal that starts at the backtick at i and
// returns the index after it, reading the expressions between "${" and "}" as
// code so an await inside one is seen.
func (s *jsScan) template(i int) int {
	src := s.src
	i++
	for i < len(src) {
		switch src[i] {
		case '\\':
			i += 2
		case '`':
			return i + 1
		case '$':
			if i+1 < len(src) && src[i+1] == '{' {
				i = s.code(i+2, true)
				continue
			}
			i++
		default:
			i++
		}
	}
	return len(src)
}

// skipJSString returns the index just past the string literal that starts at
// start, where quote is the quote it opens with. An unterminated string ends at
// the line break.
func skipJSString(s string, start int, quote byte) int {
	for i := start + 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case quote:
			return i + 1
		case '\n', '\r':
			return i
		}
	}
	return len(s)
}

// skipJSRegexp returns the index just past the regexp literal that starts at
// start, past its flags. An unterminated literal ends at the line break.
func skipJSRegexp(s string, start int) int {
	inClass := false
	for i := start + 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '/':
			if !inClass {
				i++
				for i < len(s) && isJSIdentByte(s[i]) {
					i++
				}
				return i
			}
		case '\n', '\r':
			return i
		}
	}
	return len(s)
}

func isJSIdentStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isJSIdentByte(c byte) bool {
	return isJSIdentStart(c) || (c >= '0' && c <= '9')
}

// isPropertyName reports whether the name after before is a property, as in
// obj.await. After a spread, as in [...await x], it is not.
func isPropertyName(before string) bool {
	before = reTrailingBlanks.ReplaceAllString(before, "")
	return strings.HasSuffix(before, ".") && !strings.HasSuffix(before, "...")
}

// firstErrorOffset returns the position in script of the first error in err.
func firstErrorOffset(script string, err error) (int, bool) {
	var list parser.ErrorList
	if !errors.As(err, &list) || len(list) == 0 {
		return 0, false
	}
	offset := list[0].Offset
	return offset, offset >= 0 && offset <= len(script)
}

// extractDomainsFromRegex applies the original regex-based extraction on raw response text.
func extractDomainsFromRegex(raw string, domains, fqdns map[string]struct{}, input string) {
	for _, tmp := range potentialDomainsCompiled.FindAllStringSubmatch(raw, -1) {
		if len(tmp) < 2 {
			continue
		}
		addDomainCandidate(tmp[1], domains, fqdns, input)
	}
}

// addDomainCandidate validates a candidate domain string and adds it to the
// fqdns/domains maps if it passes all checks.
func addDomainCandidate(d string, domains, fqdns map[string]struct{}, input string) {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimRight(d, ".")
	if d == "" {
		return
	}
	if !isValidDomain(d) {
		return
	}
	if !isValidTLD(d) {
		return
	}
	val, err := publicsuffix.Domain(d)
	if err != nil {
		return
	}
	inputHost := inputHostname(input)
	if inputHost != val {
		domains[val] = struct{}{}
	}
	if d != val && d != inputHost {
		fqdns[d] = struct{}{}
	}
}

// metaRefreshURL returns the URL of a <meta http-equiv="refresh"> content
// value. It follows the HTML standard parse: an optional delay, an optional
// ";" or "," (or just whitespace), an optional "url =" and an optionally quoted
// URL. Forms that browsers reject but earlier versions accepted, such as a
// missing delay ("url=https://example.com/a,b") or junk before "url=", still
// resolve through a case-insensitive "url=" search.
func metaRefreshURL(content string) string {
	s := strings.TrimSpace(content)
	i := 0
	for i < len(s) && (s[i] >= '0' && s[i] <= '9' || s[i] == '.') {
		i++
	}
	hadDelay := i > 0
	if hadDelay && i < len(s) && s[i] != ';' && s[i] != ',' && !isRefreshSpace(s[i]) {
		return metaRefreshURLSearch(s)
	}
	rest := strings.TrimLeftFunc(s[i:], isRefreshSpaceRune)
	if rest != "" && (rest[0] == ';' || rest[0] == ',') {
		rest = strings.TrimLeftFunc(rest[1:], isRefreshSpaceRune)
	}
	if after, ok := cutRefreshURLKey(rest); ok {
		return unquoteRefreshURL(after)
	}
	if !hadDelay {
		return metaRefreshURLSearch(s)
	}
	bare := unquoteRefreshURL(rest)
	if hostnameFromURL(bare) != "" {
		return bare
	}
	if found := metaRefreshURLSearch(s); found != "" {
		return found
	}
	return bare
}

// metaRefreshURLSearch returns what follows the first case-insensitive "url="
// anywhere in content.
func metaRefreshURLSearch(content string) string {
	for i := 0; i+4 <= len(content); i++ {
		if (content[i] == 'u' || content[i] == 'U') &&
			(content[i+1] == 'r' || content[i+1] == 'R') &&
			(content[i+2] == 'l' || content[i+2] == 'L') &&
			content[i+3] == '=' {
			return unquoteRefreshURL(content[i+4:])
		}
	}
	return ""
}

// cutRefreshURLKey strips a leading `url =` (any case, optional whitespace
// around "=") and returns the remainder.
func cutRefreshURLKey(s string) (string, bool) {
	if len(s) < 3 || !strings.EqualFold(s[:3], "url") {
		return s, false
	}
	after := strings.TrimLeftFunc(s[3:], isRefreshSpaceRune)
	if !strings.HasPrefix(after, "=") {
		return s, false
	}
	return after[1:], true
}

// unquoteRefreshURL trims whitespace and one pair of surrounding quotes. An
// unterminated quote keeps the rest of the value.
func unquoteRefreshURL(s string) string {
	s = strings.TrimSpace(s)
	if s != "" && (s[0] == '\'' || s[0] == '"') {
		quote := s[0]
		s = s[1:]
		if end := strings.IndexByte(s, quote); end >= 0 {
			s = s[:end]
		}
	}
	return strings.TrimSpace(s)
}

func isRefreshSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\f' || b == '\r'
}

func isRefreshSpaceRune(r rune) bool {
	return r < 0x80 && isRefreshSpace(byte(r))
}

func hostnameFromURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	lowered := strings.ToLower(raw)
	for _, skip := range []string{"#", "javascript:", "data:", "mailto:", "tel:", "blob:", "about:"} {
		if strings.HasPrefix(lowered, skip) {
			return ""
		}
	}
	if !strings.Contains(raw, "://") && !strings.HasPrefix(raw, "//") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	host := u.Hostname()
	if host == "" || !strings.Contains(host, ".") {
		return ""
	}
	return host
}

// walkProgram traverses a goja AST program and calls visit for each string
// literal and template literal element value found.
func walkProgram(program *ast.Program, visit func(string)) {
	for _, stmt := range program.Body {
		walkNode(stmt, visit)
	}
}

func walkNode(node ast.Node, visit func(string)) {
	if node == nil {
		return
	}

	switch n := node.(type) {
	case *ast.StringLiteral:
		visit(n.Value.String())

	case *ast.TemplateLiteral:
		for _, elem := range n.Elements {
			if elem.Parsed.String() != "" {
				visit(elem.Parsed.String())
			}
		}
		for _, expr := range n.Expressions {
			walkNode(expr, visit)
		}

	case *ast.Program:
		for _, s := range n.Body {
			walkNode(s, visit)
		}

	// Statements
	case *ast.BlockStatement:
		for _, s := range n.List {
			walkNode(s, visit)
		}
	case *ast.ExpressionStatement:
		walkNode(n.Expression, visit)
	case *ast.ReturnStatement:
		walkNode(n.Argument, visit)
	case *ast.IfStatement:
		walkNode(n.Test, visit)
		walkNode(n.Consequent, visit)
		walkNode(n.Alternate, visit)
	case *ast.ForStatement:
		walkForLoopInitializer(n.Initializer, visit)
		walkNode(n.Test, visit)
		walkNode(n.Update, visit)
		walkNode(n.Body, visit)
	case *ast.ForInStatement:
		walkForInto(n.Into, visit)
		walkNode(n.Source, visit)
		walkNode(n.Body, visit)
	case *ast.ForOfStatement:
		walkForInto(n.Into, visit)
		walkNode(n.Source, visit)
		walkNode(n.Body, visit)
	case *ast.WhileStatement:
		walkNode(n.Test, visit)
		walkNode(n.Body, visit)
	case *ast.DoWhileStatement:
		walkNode(n.Test, visit)
		walkNode(n.Body, visit)
	case *ast.SwitchStatement:
		walkNode(n.Discriminant, visit)
		for i := range n.Body {
			walkNode(n.Body[i].Test, visit)
			for _, s := range n.Body[i].Consequent {
				walkNode(s, visit)
			}
		}
	case *ast.TryStatement:
		walkNode(n.Body, visit)
		if n.Catch != nil {
			walkNode(n.Catch.Body, visit)
		}
		walkNode(n.Finally, visit)
	case *ast.ThrowStatement:
		walkNode(n.Argument, visit)
	case *ast.WithStatement:
		walkNode(n.Object, visit)
		walkNode(n.Body, visit)
	case *ast.LabelledStatement:
		walkNode(n.Statement, visit)
	case *ast.VariableStatement:
		for _, d := range n.List {
			walkBinding(d, visit)
		}
	case *ast.LexicalDeclaration:
		for _, d := range n.List {
			walkBinding(d, visit)
		}
	case *ast.FunctionDeclaration:
		walkFunctionLiteral(n.Function, visit)
	case *ast.ClassDeclaration:
		walkClassLiteral(n.Class, visit)

	// Expressions
	case *ast.AssignExpression:
		walkNode(n.Left, visit)
		walkNode(n.Right, visit)
	case *ast.BinaryExpression:
		walkNode(n.Left, visit)
		walkNode(n.Right, visit)
	case *ast.UnaryExpression:
		walkNode(n.Operand, visit)
	case *ast.ConditionalExpression:
		walkNode(n.Test, visit)
		walkNode(n.Consequent, visit)
		walkNode(n.Alternate, visit)
	case *ast.CallExpression:
		walkNode(n.Callee, visit)
		for _, arg := range n.ArgumentList {
			walkNode(arg, visit)
		}
	case *ast.NewExpression:
		walkNode(n.Callee, visit)
		for _, arg := range n.ArgumentList {
			walkNode(arg, visit)
		}
	case *ast.DotExpression:
		walkNode(n.Left, visit)
	case *ast.BracketExpression:
		walkNode(n.Left, visit)
		walkNode(n.Member, visit)
	case *ast.ArrayLiteral:
		for _, v := range n.Value {
			walkNode(v, visit)
		}
	case *ast.ObjectLiteral:
		for _, prop := range n.Value {
			walkPropertyNode(prop, visit)
		}
	case *ast.FunctionLiteral:
		walkFunctionLiteral(n, visit)
	case *ast.ExpressionBody:
		walkNode(n.Expression, visit)
	case *ast.ArrowFunctionLiteral:
		switch body := n.Body.(type) {
		case *ast.BlockStatement:
			walkNode(body, visit)
		case *ast.ExpressionBody:
			walkNode(body.Expression, visit)
		}
	case *ast.ClassLiteral:
		walkClassLiteral(n, visit)
	case *ast.SequenceExpression:
		for _, expr := range n.Sequence {
			walkNode(expr, visit)
		}
	case *ast.SpreadElement:
		walkNode(n.Expression, visit)
	case *ast.YieldExpression:
		walkNode(n.Argument, visit)
	case *ast.AwaitExpression:
		walkNode(n.Argument, visit)
	case *ast.OptionalChain:
		walkNode(n.Expression, visit)
	case *ast.Optional:
		walkNode(n.Expression, visit)
	}
}

func walkForLoopInitializer(init ast.ForLoopInitializer, visit func(string)) {
	if init == nil {
		return
	}
	switch i := init.(type) {
	case *ast.ForLoopInitializerExpression:
		walkNode(i.Expression, visit)
	case *ast.ForLoopInitializerVarDeclList:
		for _, b := range i.List {
			walkBinding(b, visit)
		}
	case *ast.ForLoopInitializerLexicalDecl:
		for _, b := range i.LexicalDeclaration.List {
			walkBinding(b, visit)
		}
	}
}

func walkForInto(into ast.ForInto, visit func(string)) {
	if into == nil {
		return
	}
	switch i := into.(type) {
	case *ast.ForIntoVar:
		walkBinding(i.Binding, visit)
	case *ast.ForIntoExpression:
		walkNode(i.Expression, visit)
	case *ast.ForDeclaration:
		walkNode(i.Target, visit)
	}
}

func walkBinding(b *ast.Binding, visit func(string)) {
	walkNode(b.Target, visit)
	walkNode(b.Initializer, visit)
}

func walkFunctionLiteral(fn *ast.FunctionLiteral, visit func(string)) {
	if fn == nil {
		return
	}
	if fn.Body != nil {
		walkNode(fn.Body, visit)
	}
}

func walkClassLiteral(cls *ast.ClassLiteral, visit func(string)) {
	if cls == nil {
		return
	}
	walkNode(cls.SuperClass, visit)
	for _, elem := range cls.Body {
		switch e := elem.(type) {
		case *ast.FieldDefinition:
			walkNode(e.Key, visit)
			walkNode(e.Initializer, visit)
		case *ast.MethodDefinition:
			walkNode(e.Key, visit)
			walkFunctionLiteral(e.Body, visit)
		case *ast.ClassStaticBlock:
			walkNode(e.Block, visit)
		}
	}
}

func walkPropertyNode(prop ast.Property, visit func(string)) {
	switch p := prop.(type) {
	case *ast.PropertyKeyed:
		walkNode(p.Key, visit)
		walkNode(p.Value, visit)
	case *ast.PropertyShort:
		walkNode(p.Initializer, visit)
	case *ast.SpreadElement:
		walkNode(p.Expression, visit)
	}
}

func isValidDomain(d string) bool {
	parts := strings.Split(d, ".")
	if len(parts) < 2 {
		return false
	}
	// this is try when all parts are numeric
	// in which this is not a valid domain (could be a ip or something else)
	allnumeric := true
	// traverse in reverse
	for i := len(parts) - 1; i >= 0; i-- {
		if _, ok := suffixBlacklist["."+parts[i]]; ok {
			return false
		}
		// check for numeric
	local:
		for _, c := range parts[i] {
			if !unicode.IsDigit(c) {
				allnumeric = false
				break local
			}
		}
	}

	if allnumeric {
		// not a domain could be ip or something else
		return false
	}

	// simple hack for android/ios package name
	if stringsutil.HasPrefixAny(d, "com.", "net.", "io.", "org.") && !stringsutil.HasSuffixAny(d, "com", "net", "io", "org") {
		return false
	}
	return true
}

func isValidTLD(domain string) bool {
	rule := publicsuffix.DefaultList.Find(domain, publicsuffix.DefaultFindOptions)
	if rule == nil || rule.Type != publicsuffix.NormalType {
		return false
	}

	_, err := publicsuffix.ParseFromListWithOptions(publicsuffix.DefaultList, domain, &publicsuffix.FindOptions{DefaultRule: rule})
	return err == nil
}

func init() {
	for _, s := range defaultDenylist {
		suffixBlacklist[s] = struct{}{}
	}
}
