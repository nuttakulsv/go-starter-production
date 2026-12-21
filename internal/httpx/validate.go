package httpx

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"unicode"
)

// Validation collects field issues using the Spring constraint messages.
// String fields are pointers so callers can distinguish null from empty.
type Validation []FieldIssue

// Name strips and validates a profile or registration name.
func (v *Validation) Name(value *string) {
	if value != nil {
		*value = Strip(*value)
	}
	v.NotBlank("name", value)
	v.Size("name", value, 0, 100)
	v.NoControls("name", value)
}

// Add records a constraint violation without including the rejected value.
func (v *Validation) Add(path, message string) {
	*v = append(*v, FieldIssue{Path: path, Message: message})
}

// NotNull checks that a required value is present.
func (v *Validation) NotNull(path string, value *string) {
	if value == nil {
		v.Add(path, "must not be null")
	}
}

// NotBlank checks for at least one non-whitespace character.
func (v *Validation) NotBlank(path string, value *string) {
	if value == nil || Strip(*value) == "" {
		v.Add(path, "must not be blank")
	}
}

// Size checks the length of a non-null string in UTF-16 code units.
func (v *Validation) Size(path string, value *string, min, max int) {
	if value != nil {
		length := UTF16Length(*value)
		if length < min || length > max {
			v.Add(path, fmt.Sprintf("size must be between %d and %d", min, max))
		}
	}
}

// NoControls rejects Unicode category Cc in a non-null string.
func (v *Validation) NoControls(path string, value *string) {
	if value != nil && strings.ContainsFunc(*value, unicode.IsControl) {
		v.Add(path, "must not contain control characters")
	}
}

// Range checks an integer against inclusive minimum and maximum constraints.
func (v *Validation) Range(path string, value, min, max int) {
	if value < min {
		v.Add(path, fmt.Sprintf("must be greater than or equal to %d", min))
	}
	if value > max {
		v.Add(path, fmt.Sprintf("must be less than or equal to %d", max))
	}
}

// WriteIfInvalid writes a validation problem with issues sorted by field path.
func (v Validation) WriteIfInvalid(w http.ResponseWriter, r *http.Request) bool {
	if len(v) == 0 {
		return false
	}
	sort.SliceStable(v, func(i, j int) bool { return v[i].Path < v[j].Path })
	WriteProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Request validation failed", v...)
	return true
}

// UTF16Length counts Java String length, including surrogate pairs.
func UTF16Length(s string) int {
	length := 0
	for _, r := range s {
		length++
		if r > 0xffff {
			length++
		}
	}
	return length
}

// Strip uses the whitespace definition of Java String.strip.
func Strip(s string) string {
	return strings.TrimFunc(s, func(r rune) bool {
		switch r {
		case '\u0085', '\u00a0', '\u2007', '\u202f':
			return false
		}
		return unicode.IsSpace(r) || r >= '\u001c' && r <= '\u001f'
	})
}
