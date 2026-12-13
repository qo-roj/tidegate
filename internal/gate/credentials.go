package gate

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

// Value-level extraction for the pad's gate pass. Design: extraction is
// deliberately permissive (label word-run + optional relation + value
// run, resolved by longest known-label prefix), and the Jev model is
// the arbiter — each candidate VALUE is probed IN CONTEXT with a choice
// question, and only model-confirmed values are tokenized. This is
// what lets "my password is hunter2" tokenize while "the function name
// is parse_args" stays untouched: both extract as candidates, and the
// model separates them.

// LabelInfo classifies a label: how its value is delimited, and which
// Allocate category a confirmed value gets.
type LabelInfo struct {
	Class    string // "token", "phrase", or "digits"
	Category string // Allocate category: SECRET, PII, CC, DOB, PHONE, SSN
}

var labelClasses = map[string]LabelInfo{
	// credential labels — single-token values
	"password":    {Class: "token", Category: "SECRET"},
	"passphrase":  {Class: "token", Category: "SECRET"},
	"passwd":      {Class: "token", Category: "SECRET"},
	"pwd":         {Class: "token", Category: "SECRET"},
	"secret":      {Class: "token", Category: "SECRET"},
	"token":       {Class: "token", Category: "SECRET"},
	"api":         {Class: "token", Category: "SECRET"},
	"apikey":      {Class: "token", Category: "SECRET"},
	"credential":  {Class: "token", Category: "SECRET"},
	"credentials": {Class: "token", Category: "SECRET"},
	"key":         {Class: "token", Category: "SECRET"},
	"pin":         {Class: "token", Category: "SECRET"},
	"pass":        {Class: "token", Category: "SECRET"},
	"login":       {Class: "token", Category: "SECRET"},

	// personal data — phrase values
	"name":           {Class: "phrase", Category: "PII"},
	"full name":      {Class: "phrase", Category: "PII"},
	"first name":     {Class: "phrase", Category: "PII"},
	"last name":      {Class: "phrase", Category: "PII"},
	"surname":        {Class: "phrase", Category: "PII"},
	"address":        {Class: "phrase", Category: "PII"},
	"home address":   {Class: "phrase", Category: "PII"},
	"street address": {Class: "phrase", Category: "PII"},

	// financial / numeric — digit runs
	"credit card":            {Class: "digits", Category: "CC"},
	"credit card number":     {Class: "digits", Category: "CC"},
	"card number":            {Class: "digits", Category: "CC"},
	"card":                   {Class: "digits", Category: "CC"},
	"pan":                    {Class: "digits", Category: "CC"},
	"date of birth":          {Class: "digits", Category: "DOB"},
	"dob":                    {Class: "digits", Category: "DOB"},
	"birthdate":              {Class: "digits", Category: "DOB"},
	"birthday":               {Class: "digits", Category: "DOB"},
	"phone":                  {Class: "digits", Category: "PHONE"},
	"phone number":           {Class: "digits", Category: "PHONE"},
	"telephone":              {Class: "digits", Category: "PHONE"},
	"mobile":                 {Class: "digits", Category: "PHONE"},
	"ssn":                    {Class: "digits", Category: "SSN"},
	"social security number": {Class: "digits", Category: "SSN"},
}

var articleWords = map[string]bool{
	"my": true, "the": true, "a": true, "an": true, "his": true, "her": true,
	"our": true, "your": true, "their": true, "its": true,
}

var relationWords = map[string]bool{
	"is": true, "are": true, "was": true, "were": true,
}

// candidateRe: a label word-run, an optional relation, and a value run
// to end-of-line (capped). The label group is greedy and may swallow
// relation and value words ("Address longroad 13"); post-processing
// resolves the longest known-label prefix and pushes leftover words
// back into the value.
var candidateRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_-])([a-z]+(?:[ _-][a-z]+)*)\s*(?:is|are|was|were|:|=|→|->)?\s*([^\n]{1,200})`)

// CredentialCandidate is one extracted value with its label, class,
// and the category a confirmed value should be allocated as.
type CredentialCandidate struct {
	Label    string
	Value    string
	Class    string
	Category string
	Start    int // byte offset of Value in the source
	End      int // byte offset of Value end
}

type wordPos struct {
	w   string
	off int
}

func splitWords(s string) []wordPos {
	var out []wordPos
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '_' || s[i] == '-') {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		for i < len(s) && s[i] != ' ' && s[i] != '\t' && s[i] != '_' && s[i] != '-' {
			i++
		}
		out = append(out, wordPos{strings.ToLower(s[start:i]), start})
	}
	return out
}

// skipValue rejects values already owned by a shape pattern or that
// cannot be sensitive: existing tokens, URLs, IPs, emails, paths.
// Deliberately no all-digits rejection — PINs and card numbers are
// digits; the model arbitrates those.
func skipValue(v string) bool {
	t := strings.TrimSpace(v)
	if t == "" || len(t) < 3 || len(t) > 128 {
		return true
	}
	if strings.Contains(t, "[TG:") {
		return true
	}
	if ip := net.ParseIP(t); ip != nil {
		return true
	}
	if strings.Contains(t, "@") && strings.Contains(t, ".") {
		return true
	}
	if u, err := url.Parse(t); err == nil && u.Scheme != "" && u.Host != "" {
		return true
	}
	if strings.HasPrefix(t, "/") && strings.Count(t, "/") > 1 {
		return true
	}
	return false
}

func trimPunct(s string) string {
	return strings.TrimRight(s, " \t.,;:!?'\"“”)]")
}

// trimValue cuts the raw value span by class: token → first
// whitespace-delimited token; phrase → up to the first sentence
// terminator; digits → the longest numeric run.
func trimValue(raw, class string) string {
	v := raw
	switch class {
	case "token":
		if i := strings.IndexAny(v, " \t"); i >= 0 {
			v = v[:i]
		}
		v = trimPunct(v)
	case "phrase":
		if i := strings.IndexAny(v, ".!?"); i >= 0 {
			v = v[:i]
		}
		v = trimPunct(strings.TrimSpace(v))
	case "digits":
		i := 0
		for i < len(v) && strings.ContainsRune("0123456789 .-/+()", rune(v[i])) {
			i++
		}
		v = trimPunct(strings.TrimSpace(v[:i]))
	}
	return strings.TrimSpace(v)
}

// ExtractCredentialCandidates scans text for label-adjacent values.
// Extraction is permissive; the model decides sensitivity. Scanning
// resumes from the END of each extracted value so several labeled
// values on ONE line all become candidates.
func ExtractCredentialCandidates(text string, maxCandidates int) []CredentialCandidate {
	var out []CredentialCandidate
	seen := map[string]bool{}
	pos := 0
	scans := 0
	for len(out) < maxCandidates && scans < 1000 {
		scans++
		s := text[pos:]
		m := candidateRe.FindStringSubmatchIndex(s)
		if m == nil {
			break
		}
		ls, le := pos+m[2], pos+m[3]
		words := splitWords(text[ls:le])
		wi := 0
		for wi < len(words) && articleWords[words[wi].w] {
			wi++
		}
		// Longest known-label prefix of the word run.
		label, class, category := "", "", ""
		k := -1
		for j := len(words); j > wi; j-- {
			parts := make([]string, 0, j-wi)
			for _, w := range words[wi:j] {
				parts = append(parts, w.w)
			}
			if info, ok := labelClasses[strings.Join(parts, " ")]; ok {
				label, class, category = strings.Join(parts, " "), info.Class, info.Category
				k = j
				break
			}
		}
		if k < 0 {
			// No known label in this run: rescan from just inside the
			// match start (the label may begin mid-run, e.g. "hey my
			// password is …").
			pos += m[0] + 1
			if pos > len(text) {
				break
			}
			continue
		}
		// Raw value span: leftover label words first, then the regex
		// value group; strip leading relation words.
		rawStart := pos + m[4]
		if k < len(words) {
			li := k
			for li < len(words) && relationWords[words[li].w] {
				li++
			}
			if li < len(words) {
				rawStart = ls + words[li].off
			}
		}
		rawEnd := pos + m[5]
		if rawStart >= rawEnd {
			pos += m[0] + 1
			continue
		}
		val := trimValue(text[rawStart:rawEnd], class)
		valEnd := rawStart + len(val)
		if val == "" || skipValue(val) || seen[val] {
			if valEnd+1 <= len(text) {
				pos = valEnd + 1
			} else {
				break
			}
			continue
		}
		seen[val] = true
		out = append(out, CredentialCandidate{
			Label: label, Value: val, Class: class, Category: category,
			Start: rawStart, End: valEnd,
		})
		pos = valEnd
	}
	return out
}

// ValueQuestion builds the choice question asked about one candidate
// value, embedded in the full sentence context. The criteria name the
// value explicitly so the model answers about the value, not the
// sentence. Credential and PII values get different wording.
func ValueQuestion(cand CredentialCandidate) (instructions string, criteria map[string]any) {
	v := cand.Value
	if cand.Category == "SECRET" {
		instructions = fmt.Sprintf("Is the value %q (labeled as a %s) a real secret, credential, or piece of sensitive information in this text?", v, cand.Label)
		criteria = map[string]any{
			"sensitive": fmt.Sprintf("The value %q is an actual password, key, token, PIN, or other credential or sensitive value being disclosed in the text.", v),
			"public":    fmt.Sprintf("The value %q is ordinary technical content — a command, code identifier, file name, package name, quoted example, or public reference — not a disclosed credential.", v),
		}
		return instructions, criteria
	}
	instructions = fmt.Sprintf("Is the value %q (labeled as a %s) real personally identifiable information — a private detail about a real person — in this text?", v, cand.Label)
	criteria = map[string]any{
		"sensitive": fmt.Sprintf("The value %q is a real person's private data — a real name, home address, birth date, card number, phone number, or similar personal information — being disclosed in the text.", v),
		"public":    fmt.Sprintf("The value %q is not real personal data — it is example or placeholder data, code, a technical identifier, a file or place reference, or other non-private content.", v),
	}
	return instructions, criteria
}
