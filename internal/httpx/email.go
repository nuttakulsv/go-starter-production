package httpx

import (
	"net/netip"
	"regexp"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

const emailAtom = "[a-zA-Z0-9!#$%&'*+/=?^_\\x60{|}~\\x{0080}-\\x{FFFF}-]+"
const quotedEmailAtom = `"(?:[a-zA-Z0-9!#$%&'*.(),<>\[\]:; @+/=?^_\x60{|}~\x{0080}-\x{FFFF}-]|\\[\\"])+"`
const emailPart = "(?:" + emailAtom + "|" + quotedEmailAtom + ")"

var (
	localPartPattern = regexp.MustCompile("^" + emailPart + "(?:\\." + emailPart + ")*$")
	domainPattern    = regexp.MustCompile(`^[a-zA-Z0-9!#$%&'*+/=?^_\x60{|}~\x{0080}-\x{FFFF}]+(?:-+[a-zA-Z0-9!#$%&'*+/=?^_\x60{|}~\x{0080}-\x{FFFF}]+)*$`)
)

// NormalizeEmail applies Java-style stripping and locale-independent lowercase.
func NormalizeEmail(email string) string {
	return cases.Lower(language.Und).String(Strip(email))
}

// Email checks a nonempty, non-null string against the email constraint.
func (v *Validation) Email(path string, value *string) {
	if value != nil && *value != "" && !validEmail(*value) {
		v.Add(path, "must be a well-formed email address")
	}
}

func validEmail(value string) bool {
	at := strings.LastIndexByte(value, '@')
	if at < 1 || UTF16Length(value[:at]) > 64 || !localPartPattern.MatchString(value[:at]) {
		return false
	}
	domain := value[at+1:]
	if strings.HasPrefix(domain, "[") && strings.HasSuffix(domain, "]") {
		literal := domain[1 : len(domain)-1]
		if strings.HasPrefix(strings.ToLower(literal), "ipv6:") {
			ip, err := netip.ParseAddr(literal[5:])
			return err == nil && ip.Is6()
		}
		ip, err := netip.ParseAddr(literal)
		return err == nil && ip.Is4()
	}
	ascii, err := idna.Punycode.ToASCII(domain)
	if err != nil || len(ascii) > 255 {
		return false
	}
	labels := strings.Split(domain, ".")
	asciiLabels := strings.Split(ascii, ".")
	if len(labels) != len(asciiLabels) {
		return false
	}
	for i, label := range labels {
		if !domainPattern.MatchString(label) || len(asciiLabels[i]) > 63 {
			return false
		}
	}
	return true
}
