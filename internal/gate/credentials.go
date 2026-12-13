package gate

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

// Credential extraction for the value-level gate. The pad tokenizes a
// candidate only when the Jev model, seeing the FULL context, agrees the
// value is sensitive in it. Two components:
//
//   - credentialCandidates finds label-adjacent values: a credential
//     label ("password", "token", "api key", …) followed by a relation
//     ("is", ":", "=", "→") and a short single-line value.
//   - ValueQuestion builds the choice question asked about ONE value
//     in context, so the model never scores the sentence — only the
//     value's role in it.

// credentialLabels are words that, when directly preceding a value,
// make the value a credential candidate.
var credentialLabels = map[string]bool{
	"password": true, "passphrase": true, "passwd": true, "pwd": true,
	"secret": true, "token": true, "api": true, "apikey": true,
	"credential": true, "credentials": true, "key": true, "pin": true,
	"pass": true, "login": true,
}

// credentialLabelRe matches a credential label plus a relation and a
// value span to end-of-line (Go RE2 has no lookahead; the value is
// trimmed by the caller). The value group deliberately extends to the
// line end so mid-line candidates are not truncated; trailing words
// are pruned by the punctuation/dedup trimming below.
var credentialLabelRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_-])([a-z]+(?:[ _-][a-z]+)?)\s*(?:is|are|was|were|:|=|→|->)\s*([^\n]{1,200})`)

// skipValueHeuristics reject candidate values that are obviously not
// credentials: bare URLs, IPs, hosts, emails, pure numbers, file
// paths — things the shape patterns already own or that carry no
// secret meaning. A value that looks like a shape-token is skipped;
// the pad probes only the shapeless.
func skipValue(v string) bool {
	t := strings.TrimSpace(v)
	if t == "" || len(t) < 3 || len(t) > 128 {
		return true
	}
	if strings.Contains(t, "[TG:") { // already a token
		return true
	}
	if ip := net.ParseIP(strings.TrimPrefix(strings.TrimPrefix(t, "https://"), "http://")); ip != nil {
		return true
	}
	if strings.Contains(t, "@") && strings.Contains(t, ".") { // email-ish
		return true
	}
	if u, err := url.Parse(t); err == nil && u.Scheme != "" && u.Host != "" {
		return true
	}
	if strings.HasPrefix(t, "/") && strings.Contains(t[1:], "/") { // path-ish
		return true
	}
	if isAllDigits(t) { // pure number (ports, ids)
		return true
	}
	return false
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// CredentialCandidate is one value with its claimed label.
type CredentialCandidate struct {
	Label string // "password", "api key", …
	Value string // the candidate value text
	Start int    // byte offset of Value in the source
	End   int    // byte offset of Value end
}

// ExtractCredentialCandidates scans text for label-adjacent values,
// returning at most maxCandidates, deduplicated by value. The value
// span runs to end-of-line; the first whitespace-separated token of it
// is the candidate (with trailing punctuation trimmed).
func ExtractCredentialCandidates(text string, maxCandidates int) []CredentialCandidate {
	var out []CredentialCandidate
	seen := map[string]bool{}
	for _, m := range credentialLabelRe.FindAllStringSubmatchIndex(text, -1) {
		// The label group may carry an article or possessive
		// ("my password", "the api key"): keep the last word as the
		// label to check against the credential-label set.
		label := strings.ToLower(text[m[2]:m[3]])
		if i := strings.LastIndexAny(label, " _-"); i >= 0 {
			label = label[i+1:]
		}
		if !credentialLabels[label] {
			continue
		}
		valStart := m[4]
		valEnd := valStart
		// First token of the span.
		for valEnd < m[5] && text[valEnd] != ' ' && text[valEnd] != '	' {
			valEnd++
		}
		// Trim trailing punctuation.
		for valEnd > valStart && strings.ContainsRune(".,;:!?'\"“”)", rune(text[valEnd-1])) {
			valEnd--
		}
		val := strings.TrimSpace(text[valStart:valEnd])
		if skipValue(val) || seen[val] {
			continue
		}
		seen[val] = true
		out = append(out, CredentialCandidate{Label: label, Value: val, Start: valStart, End: valEnd})
		if len(out) >= maxCandidates {
			break
		}
	}
	return out
}

// ValueQuestion is the choice question asked about one candidate
// value, embedded in the full sentence context.
func ValueQuestion(label, value string) (instructions string, criteria map[string]any) {
	instructions = fmt.Sprintf("Is the value \"%s\" (labeled as a %s) a real secret, credential, or piece of sensitive information in this text?", value, label)
	criteria = map[string]any{
		"sensitive": fmt.Sprintf("The value \"%s\" is an actual password, key, token, PIN, or other credential or sensitive value being disclosed in the text.", value),
		"public":    fmt.Sprintf("The value \"%s\" is ordinary technical content — a command, code identifier, file name, package name, quoted example, or public reference — not a disclosed credential.", value),
	}
	return instructions, criteria
}
