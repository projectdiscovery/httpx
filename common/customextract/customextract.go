package customextract

import "regexp"

var ExtractPresets = map[string]*regexp.Regexp{
	"url":  regexp.MustCompile("(http(s)?:\\/\\/)[a-zA-Z0-9][-a-zA-Z0-9]{0,62}(\\.[a-zA-Z0-9][-a-zA-Z0-9]{0,62})+(:[0-9]{1,5})?(?:[-a-zA-Z0-9@:%_\\\\\\+~#?&//=]|\\([-a-zA-Z0-9@:%_\\\\\\+.~#?&//=]*\\)|\\.+[-a-zA-Z0-9@:%_\\\\\\+~#?&//=])*"), //nolint
	"ipv4": regexp.MustCompile("((2(5[0-5]|[0-4]\\d))|[0-1]?\\d{1,2})(\\.((2(5[0-5]|[0-4]\\d))|[0-1]?\\d{1,2})){3}"),                                                                                                                           //nolint
	"mail": regexp.MustCompile("([A-Za-z0-9_+'\\-\\.\u4e00-\u9fa5])+\\@([A-Za-z0-9_\\-\\.])+\\.([A-Za-z]{2,63})\\b"),                                                                                                                           //nolint
}

// FindAll returns the matches of re in s. For the ipv4 preset it drops matches
// that are only part of a longer run of digits and dots, such as 56.1.1.1 in
// 256.1.1.1 or 1.2.3.4 in 1.2.3.4.5. RE2 has no lookbehind, so this is checked
// on the bytes around each match; letters, underscores and other characters
// next to an address do not block it.
func FindAll(re *regexp.Regexp, s string) []string {
	if re != ExtractPresets["ipv4"] {
		return re.FindAllString(s, -1)
	}
	var matches []string
	for _, loc := range re.FindAllStringIndex(s, -1) {
		if continuesNumber(s, loc[0], loc[1]) {
			continue
		}
		matches = append(matches, s[loc[0]:loc[1]])
	}
	return matches
}

// continuesNumber reports whether a digit, or a dot joined to another digit,
// sits right before start or right after end. A dot that ends a sentence
// ("host 10.1.2.3.") does not count.
func continuesNumber(s string, start, end int) bool {
	if start > 0 && (isDigit(s[start-1]) || s[start-1] == '.' && start > 1 && isDigit(s[start-2])) {
		return true
	}
	return end < len(s) && (isDigit(s[end]) || s[end] == '.' && end+1 < len(s) && isDigit(s[end+1]))
}

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}
