package redact

// BlockMessage replaces the content of a message whose classification
// tier is blocked. Defined here so route (which writes it into forwarded
// bodies) and the dashboard digest (which recognizes it in captured
// stages) share one spelling.
const BlockMessage = "[Tidegate: access denied — content blocked]"

// FindTokens returns every distinct Tidegate token in content, in order
// of first appearance. The engine itself never calls it — it exists for
// the dashboard digest, which needs the tokens a captured stage carries
// without re-implementing the shape.
func FindTokens(content string) []string {
	matches := tokenRe.FindAllString(content, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(matches))
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}
