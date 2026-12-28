package dnsbind

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// NamedZoneDecl represents a single `zone "..." { ... };` block parsed from a BIND9 config file.
type NamedZoneDecl struct {
	Name          string
	Class         string
	Type          string
	File          string // resolved absolute path (if declared)
	RawFile       string // raw string inside `file "..."`
	ConfigFile    string // config file where this zone block lives
	ConfigOptions string // extra directives inside the block
	StartOffset   int    // byte offset of `zone` keyword in ConfigFile
	EndOffset     int    // byte offset immediately after trailing `;`
}

type confToken struct {
	kind   string // ident, string, symbol
	val    string
	start  int
	end    int
}

func tokenizeNamedConf(src string) []confToken {
	var tokens []confToken
	n := len(src)
	i := 0
	for i < n {
		c := src[i]
		// Whitespace
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		// C++ line comment //
		if c == '/' && i+1 < n && src[i+1] == '/' {
			i += 2
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		// Shell line comment #
		if c == '#' {
			i++
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		// Block comment /* ... */
		if c == '/' && i+1 < n && src[i+1] == '*' {
			i += 2
			for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			if i+1 < n {
				i += 2
			} else {
				i = n
			}
			continue
		}
		// Quoted string
		if c == '"' {
			start := i
			i++
			var sb strings.Builder
			for i < n {
				if src[i] == '\\' && i+1 < n {
					sb.WriteByte(src[i+1])
					i += 2
					continue
				}
				if src[i] == '"' {
					i++
					break
				}
				sb.WriteByte(src[i])
				i++
			}
			tokens = append(tokens, confToken{kind: "string", val: sb.String(), start: start, end: i})
			continue
		}
		// Single-char symbols
		if c == '{' || c == '}' || c == ';' {
			tokens = append(tokens, confToken{kind: "symbol", val: string(c), start: i, end: i + 1})
			i++
			continue
		}
		// Identifier / unquoted word
		start := i
		for i < n {
			ch := src[i]
			if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '{' || ch == '}' || ch == ';' || ch == '"' || ch == '#' {
				break
			}
			if ch == '/' && i+1 < n && (src[i+1] == '/' || src[i+1] == '*') {
				break
			}
			i++
		}
		tokens = append(tokens, confToken{kind: "ident", val: src[start:i], start: start, end: i})
	}
	return tokens
}

// ParseNamedConf parses a BIND9 configuration file (and any included files) to extract zone declarations.
func ParseNamedConf(confPath string) ([]NamedZoneDecl, error) {
	visited := make(map[string]bool)
	return parseNamedConfRecursive(confPath, visited)
}

func parseNamedConfRecursive(confPath string, visited map[string]bool) ([]NamedZoneDecl, error) {
	absPath, err := filepath.Abs(confPath)
	if err != nil {
		absPath = confPath
	}
	if visited[absPath] {
		return nil, nil
	}
	visited[absPath] = true

	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil, err
	}
	src := string(data)
	tokens := tokenizeNamedConf(src)
	baseDir := filepath.Dir(absPath)

	var zones []NamedZoneDecl
	i := 0
	for i < len(tokens) {
		tok := tokens[i]
		// Follow `include "path";`
		if tok.kind == "ident" && strings.EqualFold(tok.val, "include") && i+1 < len(tokens) {
			incPath := tokens[i+1].val
			if !filepath.IsAbs(incPath) {
				incPath = filepath.Join(baseDir, incPath)
			}
			if subZones, err := parseNamedConfRecursive(incPath, visited); err == nil {
				zones = append(zones, subZones...)
			}
			i += 2
			if i < len(tokens) && tokens[i].val == ";" {
				i++
			}
			continue
		}

		// Handle `view "name" [class] { ... };` by descending inside its braces
		if tok.kind == "ident" && strings.EqualFold(tok.val, "view") {
			// Skip until opening '{' and continue parsing inner tokens normally
			for i < len(tokens) && tokens[i].val != "{" {
				i++
			}
			if i < len(tokens) && tokens[i].val == "{" {
				i++
			}
			continue
		}

		// Handle `zone "name" [class] { ... };`
		if tok.kind == "ident" && strings.EqualFold(tok.val, "zone") && i+1 < len(tokens) {
			zoneStart := tok.start
			nameTok := tokens[i+1]
			zoneName := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(nameTok.val)), ".")
			class := "IN"
			j := i + 2
			if j < len(tokens) && tokens[j].kind == "ident" && tokens[j].val != "{" {
				class = strings.ToUpper(tokens[j].val)
				j++
			}
			if j < len(tokens) && tokens[j].val == "{" {
				blockOpenIdx := j
				depth := 0
				k := j
				for k < len(tokens) {
					if tokens[k].val == "{" {
						depth++
					} else if tokens[k].val == "}" {
						depth--
						if depth == 0 {
							break
						}
					}
					k++
				}
				if k < len(tokens) && tokens[k].val == "}" {
					endOffset := tokens[k].end
					nextIdx := k + 1
					if nextIdx < len(tokens) && tokens[nextIdx].val == ";" {
						endOffset = tokens[nextIdx].end
						nextIdx++
					}
					decl := parseZoneBody(zoneName, class, absPath, baseDir, src, tokens[blockOpenIdx+1:k])
					decl.StartOffset = zoneStart
					decl.EndOffset = endOffset
					zones = append(zones, decl)
					i = nextIdx
					continue
				}
			}
		}

		i++
	}
	return zones, nil
}

func parseZoneBody(zoneName, class, confFile, baseDir, src string, body []confToken) NamedZoneDecl {
	decl := NamedZoneDecl{
		Name:       zoneName,
		Class:      class,
		Type:       "primary",
		ConfigFile: confFile,
	}
	var extraStmts []string

	i := 0
	for i < len(body) {
		t := body[i]
		if t.kind == "ident" && strings.EqualFold(t.val, "type") && i+1 < len(body) {
			decl.Type = strings.ToLower(body[i+1].val)
			i += 2
			if i < len(body) && body[i].val == ";" {
				i++
			}
			continue
		}
		if t.kind == "ident" && strings.EqualFold(t.val, "file") && i+1 < len(body) {
			rawFile := body[i+1].val
			decl.RawFile = rawFile
			if filepath.IsAbs(rawFile) {
				decl.File = filepath.Clean(rawFile)
			} else {
				// Debian BIND default directory is /var/cache/bind, fallback to conf baseDir
				cand := filepath.Join("/var/cache/bind", rawFile)
				if _, err := os.Stat(cand); err == nil {
					decl.File = cand
				} else {
					decl.File = filepath.Join(baseDir, rawFile)
				}
			}
			i += 2
			if i < len(body) && body[i].val == ";" {
				i++
			}
			continue
		}

		// Capture remaining directive statement until top-level ';'
		stmtStart := t.start
		depth := 0
		j := i
		for j < len(body) {
			if body[j].val == "{" {
				depth++
			} else if body[j].val == "}" {
				if depth > 0 {
					depth--
				}
			} else if body[j].val == ";" && depth == 0 {
				break
			}
			j++
		}
		stmtEnd := body[len(body)-1].end
		if j < len(body) {
			stmtEnd = body[j].end
		}
		stmt := strings.TrimSpace(src[stmtStart:stmtEnd])
		if stmt != "" {
			extraStmts = append(extraStmts, stmt)
		}
		i = j + 1
	}

	decl.ConfigOptions = strings.Join(extraStmts, "\n")
	return decl
}

// RenderZoneBlock produces a clean BIND9 zone block for named.conf.local.
func RenderZoneBlock(zoneName, zoneFile, allowTransfer string) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("zone %q {\n", zoneName))
	sb.WriteString("    type primary;\n")
	sb.WriteString(fmt.Sprintf("    file %q;\n", zoneFile))
	at := strings.TrimSpace(allowTransfer)
	if at != "" {
		// Format comma/semicolon-separated ACL items cleanly
		var items []string
		for _, part := range strings.FieldsFunc(at, func(r rune) bool {
			return r == ',' || r == ';'
		}) {
			if p := strings.TrimSpace(part); p != "" {
				items = append(items, p+";")
			}
		}
		if len(items) > 0 {
			sb.WriteString(fmt.Sprintf("    allow-transfer { %s };\n", strings.Join(items, " ")))
		}
	}
	sb.WriteString("};\n")
	return sb.String()
}

// AppendZoneBlock appends a zone block cleanly to existing named.conf content.
func AppendZoneBlock(existing, block string) string {
	trimmed := strings.TrimRight(existing, " \t\r\n")
	if trimmed == "" {
		return "// Managed by Truster DNS\n\n" + block
	}
	return trimmed + "\n\n" + block
}

// RemoveZoneSpan removes the byte range [start:end] from named.conf content, collapsing excess blank lines.
func RemoveZoneSpan(existing string, start, end int) string {
	if start < 0 || end > len(existing) || start > end {
		return existing
	}
	before := strings.TrimRight(existing[:start], " \t")
	after := strings.TrimLeft(existing[end:], " \t")
	// Remove leading newline right after removed block
	after = strings.TrimPrefix(after, "\r\n")
	after = strings.TrimPrefix(after, "\n")
	// Avoid triple blank lines
	for strings.HasSuffix(before, "\n\n\n") {
		before = strings.TrimSuffix(before, "\n")
	}
	if before == "" {
		return strings.TrimLeft(after, "\r\n")
	}
	if after == "" {
		return strings.TrimRight(before, "\r\n") + "\n"
	}
	if !strings.HasSuffix(before, "\n") {
		before += "\n"
	}
	return before + after
}
