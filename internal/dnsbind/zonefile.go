package dnsbind

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"truster/internal/model"
)

// ParsedZone is the structured in-memory representation of a BIND9 master zone file.
type ParsedZone struct {
	Origin     string
	DefaultTTL int
	SOA        *model.DNSSOA
	Records    []model.DNSRecord
}

var (
	validZoneNameRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,251}[a-z0-9])?$`)
	validOwnerNameRe = regexp.MustCompile(`^(@|\*|\*\.[A-Za-z0-9._-]+|[A-Za-z0-9_]([A-Za-z0-9._-]*[A-Za-z0-9_])?\.?)$`)
	validHostnameRe  = regexp.MustCompile(`^(@|[A-Za-z0-9_]([A-Za-z0-9._-]*[A-Za-z0-9_])?\.?)$`)
	knownClasses     = map[string]bool{"IN": true, "CH": true, "HS": true, "CS": true}
	knownRRTypes     = map[string]bool{
		"A": true, "AAAA": true, "CNAME": true, "TXT": true, "MX": true,
		"NS": true, "PTR": true, "SRV": true, "CAA": true, "SOA": true,
		"SPF": true, "NAPTR": true, "SSHFP": true, "TLSA": true, "DS": true,
		"DNSKEY": true, "HINFO": true, "LOC": true, "HTTPS": true, "SVCB": true,
	}
)

// ValidateZoneName validates and normalizes a DNS zone name (no trailing dot).
func ValidateZoneName(name string) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(name))
	clean = strings.TrimSuffix(clean, ".")
	if clean == "" {
		return "", errors.New("zone name is required")
	}
	if strings.Contains(clean, "..") || strings.ContainsAny(clean, `/\ `) {
		return "", errors.New("invalid zone name")
	}
	if !validZoneNameRe.MatchString(clean) {
		return "", fmt.Errorf("invalid DNS zone name %q", name)
	}
	for _, lbl := range strings.Split(clean, ".") {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", fmt.Errorf("invalid DNS label %q in zone name", lbl)
		}
	}
	return clean, nil
}

// IsReverseZone reports whether a zone is an IPv4/IPv6 reverse zone.
func IsReverseZone(zoneName string) bool {
	z := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zoneName), "."))
	return strings.HasSuffix(z, ".in-addr.arpa") || strings.HasSuffix(z, ".ip6.arpa")
}

// ParseBINDDuration parses integer seconds or BIND time units (e.g. 1h, 1d, 2w3d, 30m).
func ParseBINDDuration(raw string) (int, error) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return 0, errors.New("empty duration")
	}
	if n, err := strconv.Atoi(s); err == nil {
		if n < 0 {
			return 0, errors.New("negative duration")
		}
		return n, nil
	}
	total := 0
	numStart := -1
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch >= '0' && ch <= '9' {
			if numStart == -1 {
				numStart = i
			}
			continue
		}
		if numStart == -1 {
			return 0, fmt.Errorf("invalid BIND duration %q", raw)
		}
		val, err := strconv.Atoi(s[numStart:i])
		if err != nil {
			return 0, fmt.Errorf("invalid BIND duration %q", raw)
		}
		numStart = -1
		switch ch {
		case 's':
			total += val
		case 'm':
			total += val * 60
		case 'h':
			total += val * 3600
		case 'd':
			total += val * 86400
		case 'w':
			total += val * 604800
		default:
			return 0, fmt.Errorf("unknown duration unit %q in %q", string(ch), raw)
		}
	}
	if numStart != -1 {
		val, err := strconv.Atoi(s[numStart:])
		if err != nil {
			return 0, fmt.Errorf("invalid BIND duration %q", raw)
		}
		total += val
	}
	return total, nil
}

type logicalEntry struct {
	leadingWS bool
	tokens    []string
	comment   string
}

// splitZoneEntries folds multi-line parenthesized records into single logical entries.
func splitZoneEntries(raw string) ([]logicalEntry, error) {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var entries []logicalEntry

	var curTokens []string
	var curComments []string
	curLeadingWS := false
	inParens := false
	parenDepth := 0

	for lineNum, line := range lines {
		if !inParens {
			curTokens = nil
			curComments = nil
			curLeadingWS = len(line) > 0 && (line[0] == ' ' || line[0] == '\t')
		}

		lineTokens, lineComment, deltaParen, err := lexZoneLine(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNum+1, err)
		}
		curTokens = append(curTokens, lineTokens...)
		if lineComment != "" && !inParens {
			curComments = append(curComments, lineComment)
		}
		parenDepth += deltaParen
		if parenDepth < 0 {
			return nil, fmt.Errorf("line %d: unexpected closing parenthesis", lineNum+1)
		}
		inParens = parenDepth > 0

		if !inParens && len(curTokens) > 0 {
			entries = append(entries, logicalEntry{
				leadingWS: curLeadingWS,
				tokens:    curTokens,
				comment:   strings.TrimSpace(strings.Join(curComments, " ")),
			})
		}
	}

	if parenDepth != 0 {
		return nil, errors.New("unclosed parenthesis in zone file")
	}
	return entries, nil
}

func lexZoneLine(line string) (tokens []string, comment string, parenDelta int, err error) {
	n := len(line)
	i := 0
	for i < n {
		c := line[i]
		if c == ' ' || c == '\t' {
			i++
			continue
		}
		if c == ';' {
			comment = strings.TrimSpace(line[i+1:])
			break
		}
		if c == '(' {
			parenDelta++
			i++
			continue
		}
		if c == ')' {
			parenDelta--
			i++
			continue
		}
		if c == '"' {
			start := i
			i++
			closed := false
			for i < n {
				if line[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if line[i] == '"' {
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, "", 0, errors.New("unterminated quoted string")
			}
			tokens = append(tokens, line[start:i])
			continue
		}
		start := i
		for i < n {
			ch := line[i]
			if ch == ' ' || ch == '\t' || ch == ';' || ch == '(' || ch == ')' {
				break
			}
			if ch == '\\' && i+1 < n {
				i += 2
				continue
			}
			i++
		}
		tokens = append(tokens, line[start:i])
	}
	return tokens, comment, parenDelta, nil
}

// ParseZoneFile parses an RFC 1035 BIND9 master zone file into structured SOA and records.
func ParseZoneFile(zoneName, raw string) (*ParsedZone, error) {
	origin := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zoneName)), ".") + "."
	pz := &ParsedZone{
		Origin:     origin,
		DefaultTTL: 3600,
		Records:    []model.DNSRecord{},
	}

	entries, err := splitZoneEntries(raw)
	if err != nil {
		return nil, err
	}

	lastOwner := "@"
	sawTTL := false
	for _, entry := range entries {
		toks := entry.tokens
		if len(toks) == 0 {
			continue
		}

		// Handle directives ($TTL, $ORIGIN, $INCLUDE)
		if strings.HasPrefix(toks[0], "$") {
			dir := strings.ToUpper(toks[0])
			switch dir {
			case "$TTL":
				if len(toks) >= 2 {
					if ttl, err := ParseBINDDuration(toks[1]); err == nil && ttl > 0 {
						pz.DefaultTTL = ttl
						sawTTL = true
					}
				}
			case "$ORIGIN":
				if len(toks) >= 2 {
					orig := strings.TrimSpace(toks[1])
					if !strings.HasSuffix(orig, ".") {
						orig += "."
					}
					pz.Origin = strings.ToLower(orig)
				}
			}
			continue
		}

		idx := 0
		owner := lastOwner
		if !entry.leadingWS {
			owner = toks[0]
			lastOwner = owner
			idx = 1
		}

		ttl := 0
		class := "IN"

		// Parse optional TTL and Class in either order before RR type.
		for step := 0; step < 2 && idx < len(toks); step++ {
			upper := strings.ToUpper(toks[idx])
			if knownClasses[upper] {
				class = upper
				idx++
				continue
			}
			if !knownRRTypes[upper] {
				if parsedTTL, err := ParseBINDDuration(toks[idx]); err == nil {
					ttl = parsedTTL
					idx++
					continue
				}
			}
			break
		}

		if idx >= len(toks) {
			continue
		}
		rrType := strings.ToUpper(toks[idx])
		idx++
		rdata := toks[idx:]
		if len(rdata) == 0 {
			continue
		}

		if rrType == "SOA" {
			if len(rdata) < 7 {
				return nil, fmt.Errorf("invalid SOA record: expected 7 fields, got %d", len(rdata))
			}
			serial, err1 := strconv.ParseUint(rdata[2], 10, 32)
			refresh, err2 := ParseBINDDuration(rdata[3])
			retry, err3 := ParseBINDDuration(rdata[4])
			expire, err4 := ParseBINDDuration(rdata[5])
			minimum, err5 := ParseBINDDuration(rdata[6])
			if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil {
				return nil, fmt.Errorf("invalid SOA numeric fields")
			}
			pz.SOA = &model.DNSSOA{
				PrimaryNS:  rdata[0],
				AdminEmail: rdata[1],
				Serial:     uint32(serial),
				Refresh:    uint32(refresh),
				Retry:      uint32(retry),
				Expire:     uint32(expire),
				Minimum:    uint32(minimum),
			}
			if !sawTTL && ttl > 0 {
				pz.DefaultTTL = ttl
			}
			continue
		}

		rec := model.DNSRecord{
			Name:    owner,
			TTL:     ttl,
			Class:   class,
			Type:    rrType,
			Comment: entry.comment,
		}

		switch rrType {
		case "MX":
			if len(rdata) >= 2 {
				if prio, err := strconv.Atoi(rdata[0]); err == nil {
					rec.Priority = &prio
					rec.Value = rdata[1]
				} else {
					rec.Value = strings.Join(rdata, " ")
				}
			} else {
				rec.Value = strings.Join(rdata, " ")
			}
		case "SRV":
			if len(rdata) >= 4 {
				p, e1 := strconv.Atoi(rdata[0])
				w, e2 := strconv.Atoi(rdata[1])
				port, e3 := strconv.Atoi(rdata[2])
				if e1 == nil && e2 == nil && e3 == nil {
					rec.Priority = &p
					rec.Weight = &w
					rec.Port = &port
					rec.Value = rdata[3]
				} else {
					rec.Value = strings.Join(rdata, " ")
				}
			} else {
				rec.Value = strings.Join(rdata, " ")
			}
		case "CAA":
			if len(rdata) >= 3 {
				if fl, err := strconv.Atoi(rdata[0]); err == nil {
					rec.Flags = &fl
					rec.Tag = strings.ToLower(rdata[1])
					rec.Value = unquoteTXT(rdata[2:])
				} else {
					rec.Value = strings.Join(rdata, " ")
				}
			} else {
				rec.Value = strings.Join(rdata, " ")
			}
		case "TXT", "SPF":
			rec.Value = unquoteTXT(rdata)
		default:
			rec.Value = strings.Join(rdata, " ")
		}

		pz.Records = append(pz.Records, rec)
	}

	AssignRecordIDs(pz.Records)
	return pz, nil
}

func unquoteTXT(parts []string) string {
	var sb strings.Builder
	for _, p := range parts {
		if len(p) >= 2 && p[0] == '"' && p[len(p)-1] == '"' {
			inner := p[1 : len(p)-1]
			for i := 0; i < len(inner); i++ {
				if inner[i] == '\\' && i+1 < len(inner) {
					sb.WriteByte(inner[i+1])
					i++
					continue
				}
				sb.WriteByte(inner[i])
			}
		} else {
			if sb.Len() > 0 {
				sb.WriteByte(' ')
			}
			sb.WriteString(p)
		}
	}
	return sb.String()
}

func formatTXTValue(val string) string {
	// Escape quotes and backslashes, then split into <=255-byte chunks per RFC 1035.
	var chunks []string
	var cur strings.Builder
	for i := 0; i < len(val); i++ {
		ch := val[i]
		var piece string
		if ch == '\\' || ch == '"' {
			piece = `\` + string(ch)
		} else if ch == '\n' || ch == '\r' {
			piece = " "
		} else {
			piece = string(ch)
		}
		if cur.Len()+len(piece) > 250 {
			chunks = append(chunks, `"`+cur.String()+`"`)
			cur.Reset()
		}
		cur.WriteString(piece)
	}
	chunks = append(chunks, `"`+cur.String()+`"`)
	return strings.Join(chunks, " ")
}

// AssignRecordIDs computes deterministic IDs for all records in a zone (disambiguating identical duplicates).
func AssignRecordIDs(records []model.DNSRecord) {
	seen := make(map[string]int, len(records))
	for i := range records {
		base := recordSignature(records[i])
		occ := seen[base]
		seen[base] = occ + 1
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s#%d", base, occ)))
		records[i].ID = hex.EncodeToString(sum[:8])
	}
}

func recordSignature(r model.DNSRecord) string {
	p, w, port, fl := -1, -1, -1, -1
	if r.Priority != nil {
		p = *r.Priority
	}
	if r.Weight != nil {
		w = *r.Weight
	}
	if r.Port != nil {
		port = *r.Port
	}
	if r.Flags != nil {
		fl = *r.Flags
	}
	return fmt.Sprintf("%s|%d|%s|%s|%d|%d|%d|%d|%s|%s",
		strings.ToLower(r.Name), r.TTL, strings.ToUpper(r.Class), strings.ToUpper(r.Type),
		p, w, port, fl, strings.ToLower(r.Tag), r.Value)
}

// BumpSerial increments a BIND9 SOA serial monotonically using YYYYMMDDnn convention.
func BumpSerial(current uint32, now time.Time) uint32 {
	utc := now.UTC()
	base := uint32(utc.Year()*1000000 + int(utc.Month())*10000 + utc.Day()*100)
	if current < base {
		return base + 1
	}
	return current + 1
}

// BumpRawZoneSerial increments the SOA serial inside raw zone text in place.
func BumpRawZoneSerial(raw string, now time.Time) (string, uint32, bool) {
	re := regexp.MustCompile(`(?is)(\bSOA\s+\S+\s+\S+\s*\(?\s*)(\d+)`)
	loc := re.FindStringSubmatchIndex(raw)
	if loc == nil {
		return raw, 0, false
	}
	oldStr := raw[loc[4]:loc[5]]
	oldVal, err := strconv.ParseUint(oldStr, 10, 32)
	if err != nil {
		return raw, 0, false
	}
	nextVal := BumpSerial(uint32(oldVal), now)
	updated := raw[:loc[4]] + strconv.FormatUint(uint64(nextVal), 10) + raw[loc[5]:]
	return updated, nextVal, true
}

// RenderZoneFile renders a ParsedZone into a clean, canonical BIND9 master zone file.
func RenderZoneFile(zoneName string, pz *ParsedZone) string {
	ttl := pz.DefaultTTL
	if ttl <= 0 {
		ttl = 3600
	}
	origin := pz.Origin
	if origin == "" {
		origin = strings.TrimSuffix(zoneName, ".") + "."
	}

	soa := pz.SOA
	if soa == nil {
		soa = &model.DNSSOA{
			PrimaryNS:  "ns1." + origin,
			AdminEmail: "hostmaster." + origin,
			Serial:     BumpSerial(0, time.Now()),
			Refresh:    3600,
			Retry:      900,
			Expire:     1209600,
			Minimum:    300,
		}
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("; Zone file for %s — managed by Truster\n", zoneName))
	sb.WriteString(fmt.Sprintf("$TTL %d\n", ttl))
	sb.WriteString(fmt.Sprintf("$ORIGIN %s\n\n", origin))
	sb.WriteString(fmt.Sprintf("@\tIN\tSOA\t%s %s (\n", soa.PrimaryNS, soa.AdminEmail))
	sb.WriteString(fmt.Sprintf("\t\t\t%-12d ; Serial\n", soa.Serial))
	sb.WriteString(fmt.Sprintf("\t\t\t%-12d ; Refresh\n", soa.Refresh))
	sb.WriteString(fmt.Sprintf("\t\t\t%-12d ; Retry\n", soa.Retry))
	sb.WriteString(fmt.Sprintf("\t\t\t%-12d ; Expire\n", soa.Expire))
	sb.WriteString(fmt.Sprintf("\t\t\t%-12d ) ; Negative Cache TTL\n\n", soa.Minimum))

	for _, r := range pz.Records {
		name := r.Name
		if name == "" {
			name = "@"
		}
		class := r.Class
		if class == "" {
			class = "IN"
		}
		ttlCol := ""
		if r.TTL > 0 {
			ttlCol = strconv.Itoa(r.TTL)
		}

		var rdata string
		switch strings.ToUpper(r.Type) {
		case "MX":
			prio := 10
			if r.Priority != nil {
				prio = *r.Priority
			}
			rdata = fmt.Sprintf("%d %s", prio, r.Value)
		case "SRV":
			prio, weight, port := 0, 0, 0
			if r.Priority != nil {
				prio = *r.Priority
			}
			if r.Weight != nil {
				weight = *r.Weight
			}
			if r.Port != nil {
				port = *r.Port
			}
			rdata = fmt.Sprintf("%d %d %d %s", prio, weight, port, r.Value)
		case "CAA":
			fl := 0
			if r.Flags != nil {
				fl = *r.Flags
			}
			tag := r.Tag
			if tag == "" {
				tag = "issue"
			}
			rdata = fmt.Sprintf("%d %s %s", fl, tag, formatTXTValue(r.Value))
		case "TXT", "SPF":
			rdata = formatTXTValue(r.Value)
		default:
			rdata = r.Value
		}

		line := fmt.Sprintf("%-24s %-8s %-4s %-7s %s", name, ttlCol, class, strings.ToUpper(r.Type), rdata)
		if c := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(r.Comment, "\n", " "), "\r", " ")); c != "" {
			line += " ; " + c
		}
		sb.WriteString(strings.TrimRight(line, " ") + "\n")
	}

	return sb.String()
}

// ValidateRecordInput validates and normalizes user-submitted record fields.
func ValidateRecordInput(zoneName string, in model.DNSRecordInput) (model.DNSRecord, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = "@"
	}
	if strings.Contains(name, "..") || strings.ContainsAny(name, " \t\r\n;(){}\"") {
		return model.DNSRecord{}, errors.New("record name contains invalid characters")
	}
	if !validOwnerNameRe.MatchString(name) {
		return model.DNSRecord{}, fmt.Errorf("invalid record name %q", name)
	}

	if in.TTL < 0 || in.TTL > 604800 {
		return model.DNSRecord{}, errors.New("TTL must be 0 (inherit $TTL) or between 1 and 604800 seconds")
	}

	rrType := strings.ToUpper(strings.TrimSpace(in.Type))
	if rrType == "" {
		return model.DNSRecord{}, errors.New("record type is required")
	}
	if rrType == "SOA" {
		return model.DNSRecord{}, errors.New("edit SOA via zone settings instead of adding an SOA record")
	}
	if !knownRRTypes[rrType] {
		return model.DNSRecord{}, fmt.Errorf("unsupported record type %q", rrType)
	}

	val := strings.TrimSpace(in.Value)
	if val == "" {
		return model.DNSRecord{}, errors.New("record value is required")
	}

	comment := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(in.Comment, "\r", ""), "\n", " "))

	rec := model.DNSRecord{
		Name:    name,
		TTL:     in.TTL,
		Class:   "IN",
		Type:    rrType,
		Value:   val,
		Comment: comment,
	}

	switch rrType {
	case "A":
		ip := net.ParseIP(val)
		if ip == nil || ip.To4() == nil {
			return model.DNSRecord{}, fmt.Errorf("invalid IPv4 address %q for A record", val)
		}
		rec.Value = ip.To4().String()

	case "AAAA":
		ip := net.ParseIP(val)
		if ip == nil || ip.To4() != nil {
			return model.DNSRecord{}, fmt.Errorf("invalid IPv6 address %q for AAAA record", val)
		}
		rec.Value = ip.String()

	case "CNAME":
		if name == "@" || strings.EqualFold(strings.TrimSuffix(name, "."), strings.TrimSuffix(zoneName, ".")) {
			return model.DNSRecord{}, errors.New("CNAME record cannot be placed at zone apex (@)")
		}
		if !validHostnameRe.MatchString(val) {
			return model.DNSRecord{}, fmt.Errorf("invalid CNAME target %q", val)
		}

	case "NS", "PTR":
		if !validHostnameRe.MatchString(val) {
			return model.DNSRecord{}, fmt.Errorf("invalid target hostname %q for %s record", val, rrType)
		}

	case "MX":
		prio := 10
		if in.Priority != nil {
			prio = *in.Priority
		}
		if prio < 0 || prio > 65535 {
			return model.DNSRecord{}, errors.New("MX priority must be between 0 and 65535")
		}
		if !validHostnameRe.MatchString(val) {
			return model.DNSRecord{}, fmt.Errorf("invalid MX target hostname %q", val)
		}
		rec.Priority = &prio

	case "SRV":
		prio, weight, port := 10, 0, 0
		if in.Priority != nil {
			prio = *in.Priority
		}
		if in.Weight != nil {
			weight = *in.Weight
		}
		if in.Port != nil {
			port = *in.Port
		}
		if prio < 0 || prio > 65535 || weight < 0 || weight > 65535 || port < 0 || port > 65535 {
			return model.DNSRecord{}, errors.New("SRV priority, weight, and port must be between 0 and 65535")
		}
		if val != "." && !validHostnameRe.MatchString(val) {
			return model.DNSRecord{}, fmt.Errorf("invalid SRV target hostname %q", val)
		}
		rec.Priority = &prio
		rec.Weight = &weight
		rec.Port = &port

	case "CAA":
		flags := 0
		if in.Flags != nil {
			flags = *in.Flags
		}
		if flags < 0 || flags > 255 {
			return model.DNSRecord{}, errors.New("CAA flags must be between 0 and 255")
		}
		tag := strings.ToLower(strings.TrimSpace(in.Tag))
		if tag == "" {
			tag = "issue"
		}
		if tag != "issue" && tag != "issuewild" && tag != "iodef" {
			return model.DNSRecord{}, fmt.Errorf("invalid CAA tag %q (expected issue, issuewild, or iodef)", tag)
		}
		rec.Flags = &flags
		rec.Tag = tag

	case "TXT", "SPF":
		if strings.ContainsAny(val, "\r\n") {
			return model.DNSRecord{}, errors.New("TXT record value cannot contain newlines")
		}

	default:
		if strings.ContainsAny(val, "\r\n;") {
			return model.DNSRecord{}, errors.New("record value contains disallowed newline or semicolon")
		}
	}

	return rec, nil
}
