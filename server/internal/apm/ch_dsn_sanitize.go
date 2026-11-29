package apm

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ClickHouse/clickhouse-go/v2"
)

var (
	reURLScheme       = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://`)
	reURLSchemePrefix = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://`)
	reQueryPassword   = regexp.MustCompile(`(?i)(password=)([^&\s"']+)`)
)

type dsnHostListMeta struct {
	hostsLen       int
	hasNumericPort bool
	hasAnyPort     bool
	hasIPv6        bool
}

func isDSNHostChar(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '.' || b == '_' || b == '-'
}

func isDSNPortChar(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '_' || b == '-'
}

func isValidIPv6Zone(zone string) bool {
	if zone == "" {
		return false
	}
	for i := 0; i < len(zone); i++ {
		c := zone[i]
		if c < 0x20 || c == 0x7f {
			return false
		}
		switch c {
		case '/', '?', '#', '@', '[', ']', '"', '\'', ' ', '\t', '\r', '\n':
			return false
		}
	}
	return true
}

func isValidProxyUserinfo(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return false
		}
		if r != ' ' && unicode.IsSpace(r) {
			return false
		}
		switch r {
		case '@', ':', '/', '?', '#', '[', ']', '"', '\'':
			return false
		}
	}
	return true
}

func isUnquotedURLTerminator(s string) bool {
	if s == "" {
		return true
	}
	if s[0] == '"' || s[0] == '\'' || s[0] == ')' || s[0] == ';' {
		return true
	}
	if s[0] == ':' {
		if len(s) == 1 {
			return true
		}
		nr, _ := utf8.DecodeRuneInString(s[1:])
		return unicode.IsSpace(nr)
	}
	r, _ := utf8.DecodeRuneInString(s)
	return unicode.IsSpace(r)
}

// parseDSNHostListPrefix validates one or more comma-separated ClickHouse host[:port]
// items at the start of s, terminated by EOS, '/', '?', '#' (or quote/whitespace when
// stopAtSpaceQuote is true for unquoted embedded URLs).
func parseDSNHostListPrefix(s string, stopAtSpaceQuote bool) (hostsLen int, ok bool) {
	meta, ok := parseDSNHostListPrefixMeta(s, stopAtSpaceQuote)
	return meta.hostsLen, ok
}

func parseDSNHostListPrefixMeta(s string, stopAtSpaceQuote bool) (dsnHostListMeta, bool) {
	var meta dsnHostListMeta
	pos := 0
	for {
		if pos >= len(s) {
			return meta, false
		}
		if s[pos] == '[' {
			closeRel := strings.IndexByte(s[pos+1:], ']')
			if closeRel <= 0 {
				return meta, false
			}
			inside := s[pos+1 : pos+1+closeRel]
			ipStr := inside
			if pct := strings.IndexByte(inside, '%'); pct >= 0 {
				ipStr = inside[:pct]
				if !isValidIPv6Zone(inside[pct+1:]) {
					return meta, false
				}
			}
			addr, err := netip.ParseAddr(ipStr)
			if err != nil || addr.Is4() {
				return meta, false
			}
			meta.hasIPv6 = true
			pos += 1 + closeRel + 1
		} else {
			hostStart := pos
			for pos < len(s) && isDSNHostChar(s[pos]) {
				pos++
			}
			if pos == hostStart {
				return meta, false
			}
		}

		if pos < len(s) && s[pos] == ':' {
			if pos+1 < len(s) && isDSNPortChar(s[pos+1]) {
				pos++
				portStart := pos
				allDigits := true
				for pos < len(s) && isDSNPortChar(s[pos]) {
					if s[pos] < '0' || s[pos] > '9' {
						allDigits = false
					}
					pos++
				}
				meta.hasAnyPort = true
				if allDigits && pos > portStart {
					meta.hasNumericPort = true
				}
			} else if stopAtSpaceQuote && isUnquotedURLTerminator(s[pos:]) {
				break
			} else {
				return meta, false
			}
		}

		if pos < len(s) && s[pos] == ',' {
			pos++
			continue
		}
		break
	}

	if pos < len(s) {
		c := s[pos]
		if c != '/' && c != '?' && c != '#' && !(stopAtSpaceQuote && isUnquotedURLTerminator(s[pos:])) {
			return meta, false
		}
	}

	meta.hostsLen = pos
	return meta, true
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isSingleIPHost(host string) bool {
	if host == "" {
		return false
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		inside := host[1 : len(host)-1]
		if pct := strings.IndexByte(inside, '%'); pct >= 0 {
			inside = inside[:pct]
		}
		addr, err := netip.ParseAddr(inside)
		return err == nil && !addr.Is4()
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Is4()
}

func isIPHostList(hostList string) bool {
	if hostList == "" {
		return false
	}
	for _, item := range strings.Split(hostList, ",") {
		if item == "" {
			return false
		}
		hostPart := item
		if strings.HasPrefix(item, "[") {
			closeIdx := strings.IndexByte(item, ']')
			if closeIdx <= 0 {
				return false
			}
			hostPart = item[:closeIdx+1]
		} else if colon := strings.IndexByte(item, ':'); colon >= 0 {
			hostPart = item[:colon]
		}
		if !isSingleIPHost(hostPart) {
			return false
		}
	}
	return true
}

func parseTruncatedUserColonPw(dsn string) (pwStart, pwEnd int, ok bool) {
	return parseTruncatedUserColonPwWithOpts(dsn, false)
}

func parseTruncatedUserColonPwWithOpts(dsn string, allowIPHost bool) (pwStart, pwEnd int, ok bool) {
	schemeEnd := 0
	if loc := reURLSchemePrefix.FindStringIndex(dsn); loc != nil {
		schemeEnd = loc[1]
	} else if strings.HasPrefix(dsn, "//") {
		schemeEnd = 2
	} else {
		return 0, 0, false
	}
	afterScheme := dsn[schemeEnd:]
	if afterScheme == "" {
		return 0, 0, false
	}
	authority := afterScheme
	if allowIPHost {
		if cut := strings.IndexAny(afterScheme, "/?#"); cut >= 0 {
			authority = afterScheme[:cut]
		}
	} else if strings.ContainsAny(afterScheme, "/?#") {
		return 0, 0, false
	}
	if authority == "" || strings.IndexByte(authority, '@') >= 0 {
		return 0, 0, false
	}
	colon := strings.IndexByte(authority, ':')
	if colon <= 0 || colon+1 >= len(authority) {
		return 0, 0, false
	}
	host := authority[:colon]
	port := authority[colon+1:]
	if port == "***" || (!allowIPHost && isSingleIPHost(host)) {
		return 0, 0, false
	}
	if allowIPHost {
		if !isValidProxyUserinfo(host) {
			return 0, 0, false
		}
	} else {
		for i := 0; i < len(host); i++ {
			if !isDSNHostChar(host[i]) {
				return 0, 0, false
			}
		}
	}
	if isAllDigits(port) {
		return 0, 0, false
	}
	return schemeEnd + colon + 1, len(dsn), true
}

type dsnAuthorityMatch struct {
	pwStart      int
	pwEnd        int
	hostStart    int
	hostEnd      int
	hasAuthority bool
}

// findDSNUserinfoPasswordSpan locates the password span inside a DSN's userinfo
// by anchoring on valid @<hostlist>([/?#]|$) boundaries on the known input DSN.
func findDSNUserinfoPasswordSpan(dsn string) (pwStart, pwEnd int, hasAuthority bool) {
	m := findDSNAuthority(dsn, false)
	return m.pwStart, m.pwEnd, m.hasAuthority
}

func findDSNAuthority(dsn string, stopAtSpaceQuote bool) dsnAuthorityMatch {
	return findDSNAuthorityWithOpts(dsn, stopAtSpaceQuote, false)
}

func isProxyUserColonAllDigitsPort(authority string) bool {
	colon := strings.IndexByte(authority, ':')
	if colon <= 0 || colon+1 >= len(authority) {
		return false
	}
	return isValidProxyUserinfo(authority[:colon]) && isAllDigits(authority[colon+1:])
}

func shouldSkipWeakPathQueryAt(dsn, rest string, atIdx int, afterAt string, meta dsnHostListMeta, tail string, isProxy bool) bool {
	userInfo := rest[:atIdx]
	sepIdx := strings.IndexAny(userInfo, "/?#")
	if sepIdx < 0 {
		return false
	}

	authority := userInfo[:sepIdx]
	if strings.IndexByte(authority, '@') >= 0 {
		if qOrH := strings.IndexAny(userInfo, "?#"); qOrH >= 0 {
			beforeQH := userInfo[:qOrH]
			if firstAt := strings.IndexByte(beforeQH, '@'); firstAt >= 0 && !strings.Contains(beforeQH[:firstAt], ":") {
				if _, bOK := parseDSNHostListPrefixMeta(beforeQH[firstAt+1:], false); bOK {
					return true
				}
			}
		}
		return false
	}

	if meta.hasAnyPort || meta.hasIPv6 || strings.HasPrefix(tail, "/") || isIPHostList(afterAt[:meta.hostsLen]) {
		return false
	}
	if strings.Contains(userInfo, "#") {
		return false
	}

	bMeta, bOK := parseDSNHostListPrefixMeta(authority, false)
	authorityHasNumericPort := (bOK && (bMeta.hasNumericPort || bMeta.hasIPv6)) || (isProxy && isProxyUserColonAllDigitsPort(authority))
	if authorityHasNumericPort {
		if qIdx := strings.IndexByte(userInfo, '?'); qIdx >= 0 {
			return strings.Contains(userInfo[qIdx+1:], "=") && strings.Contains(afterAt[:meta.hostsLen], ".")
		}
		return rest[sepIdx] == '/'
	}

	if isProxy {
		if _, _, isTruncProxy := parseTruncatedUserColonPwWithOpts(dsn, true); isTruncProxy {
			return true
		}
		if colon := strings.IndexByte(authority, ':'); colon > 0 && authority[colon+1:] == "***" && isValidProxyUserinfo(authority[:colon]) {
			return true
		}
	}
	return false
}

func findDSNAuthorityWithOpts(dsn string, stopAtSpaceQuote bool, isProxy bool) dsnAuthorityMatch {
	schemeEnd := 0
	if loc := reURLSchemePrefix.FindStringIndex(dsn); loc != nil {
		schemeEnd = loc[1]
	} else if strings.HasPrefix(dsn, "//") {
		schemeEnd = 2
	} else {
		return dsnAuthorityMatch{}
	}

	rest := dsn[schemeEnd:]
	type candidate struct {
		atIdx                int
		colonIdx             int
		meta                 dsnHostListMeta
		tail                 string
		hasQOrHashInUserInfo bool
	}
	var candidates []candidate

	for i := 0; i < len(rest); i++ {
		if rest[i] != '@' {
			continue
		}
		userInfo := rest[:i]
		colonIdx := strings.IndexByte(userInfo, ':')
		if colonIdx < 0 {
			continue
		}
		qOrH := strings.IndexAny(userInfo, "?#")
		if lastSchemeSep := strings.LastIndex(userInfo, "://"); lastSchemeSep >= 0 {
			if qOrH >= 0 && qOrH < lastSchemeSep && (!isProxy || !strings.Contains(userInfo[qOrH:lastSchemeSep], "#")) {
				continue
			}
		}
		afterAt := rest[i+1:]
		meta, ok := parseDSNHostListPrefixMeta(afterAt, stopAtSpaceQuote)
		if !ok {
			continue
		}
		tail := afterAt[meta.hostsLen:]

		// Guard against matching '@' inside /path or ?query on a passwordless URL
		// (e.g. clickhouse://127.0.0.1:9000/default?email=a@b.com,
		// http://proxy.local:8080?email=a@b.com, http://proxy.local:8080/a@b)
		// or a #-truncated http_proxy error URL (e.g. http://user 1:ab?email=a@b).
		if shouldSkipWeakPathQueryAt(dsn, rest, i, afterAt, meta, tail, isProxy) {
			continue
		}

		candidates = append(candidates, candidate{
			atIdx:                i,
			colonIdx:             colonIdx,
			meta:                 meta,
			tail:                 tail,
			hasQOrHashInUserInfo: qOrH >= 0,
		})
	}

	if len(candidates) == 0 {
		return dsnAuthorityMatch{}
	}

	chosen := -1

	// 1. Prefer candidate whose tail starts with '/' and has no subsequent matching '@'
	// candidate before '?' or '#'.
	for idx := len(candidates) - 1; idx >= 0; idx-- {
		c := candidates[idx]
		if !strings.HasPrefix(c.tail, "/") {
			continue
		}
		pathEnd := len(rest)
		if qh := strings.IndexAny(c.tail, "?#"); qh >= 0 {
			pathEnd = c.atIdx + 1 + c.meta.hostsLen + qh
		}
		hasLaterBeforeQH := false
		for j := idx + 1; j < len(candidates); j++ {
			if candidates[j].atIdx < pathEnd {
				hasLaterBeforeQH = true
				break
			}
		}
		if !hasLaterBeforeQH {
			chosen = idx
			break
		}
	}

	// 2. Otherwise prefer candidate with :port, IPv6 [...], or /path (favoring clean userinfo without ?/#).
	if chosen < 0 {
		for idx := len(candidates) - 1; idx >= 0; idx-- {
			c := candidates[idx]
			if !c.hasQOrHashInUserInfo && (c.meta.hasNumericPort || c.meta.hasIPv6 || strings.HasPrefix(c.tail, "/")) {
				chosen = idx
				break
			}
		}
	}
	if chosen < 0 {
		for idx := len(candidates) - 1; idx >= 0; idx-- {
			c := candidates[idx]
			if c.meta.hasNumericPort || c.meta.hasIPv6 || c.meta.hasAnyPort || strings.HasPrefix(c.tail, "/") {
				chosen = idx
				break
			}
		}
	}

	// 3. Fallback: prefer last candidate without ?/# in userinfo, else last candidate.
	if chosen < 0 {
		for idx := len(candidates) - 1; idx >= 0; idx-- {
			if !candidates[idx].hasQOrHashInUserInfo {
				chosen = idx
				break
			}
		}
	}
	if chosen < 0 {
		chosen = len(candidates) - 1
	}

	c := candidates[chosen]
	return dsnAuthorityMatch{
		pwStart:      schemeEnd + c.colonIdx + 1,
		pwEnd:        schemeEnd + c.atIdx,
		hostStart:    schemeEnd + c.atIdx + 1,
		hostEnd:      schemeEnd + c.atIdx + 1 + c.meta.hostsLen,
		hasAuthority: true,
	}
}

func quoteInner(s string) string {
	q := strconv.Quote(s)
	if len(q) < 2 {
		return s
	}
	return q[1 : len(q)-1]
}

func addSecretVariants(secrets *[]string, raw string) {
	if raw == "" {
		return
	}
	candidates := []string{
		raw,
		quoteInner(raw),
		url.QueryEscape(raw),
		url.PathEscape(raw),
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		exists := false
		for _, existing := range *secrets {
			if existing == c {
				exists = true
				break
			}
		}
		if !exists {
			*secrets = append(*secrets, c)
		}
	}
}

func addSplitPasswordSecrets(secrets *[]string, rawPw string) {
	if rawPw == "" {
		return
	}
	cutIdx := strings.IndexAny(rawPw, "/#?&")
	if cutIdx < 0 {
		return
	}
	if cutIdx > 0 {
		addSecretVariants(secrets, rawPw[:cutIdx])
	}
	tail := rawPw[cutIdx+1:]
	for _, seg := range strings.FieldsFunc(tail, func(r rune) bool {
		return r == '&' || r == '#' || r == '?'
	}) {
		if seg == "" {
			continue
		}
		tok := seg
		if eq := strings.IndexByte(seg, '='); eq >= 0 {
			tok = seg[eq+1:]
		}
		if tok != "" && !isAllDigits(tok) {
			addSecretVariants(secrets, tok)
		}
	}
}

func tolerantUnescapeProxyDelimiters(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			switch strings.ToUpper(s[i+1 : i+3]) {
			case "3A":
				b.WriteByte(':')
				i += 2
				continue
			case "2F":
				b.WriteByte('/')
				i += 2
				continue
			case "40":
				b.WriteByte('@')
				i += 2
				continue
			case "3F":
				b.WriteByte('?')
				i += 2
				continue
			case "23":
				b.WriteByte('#')
				i += 2
				continue
			case "26":
				b.WriteByte('&')
				i += 2
				continue
			case "3D":
				b.WriteByte('=')
				i += 2
				continue
			case "20":
				b.WriteByte(' ')
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func extractRawEscapedProxyPassword(rawVal string) string {
	lower := strings.ToLower(rawVal)
	restStart := -1
	if idx := strings.Index(lower, "%3a%2f%2f"); idx >= 0 {
		restStart = idx + len("%3a%2f%2f")
	} else if idx := strings.Index(lower, "://"); idx >= 0 {
		restStart = idx + 3
	} else if strings.HasPrefix(lower, "%2f%2f") {
		restStart = 6
	} else if strings.HasPrefix(lower, "//") {
		restStart = 2
	}
	if restStart < 0 || restStart >= len(rawVal) {
		return ""
	}
	rest := rawVal[restStart:]
	restLower := lower[restStart:]

	// Find first ':' or '%3a'
	colonEnd := -1
	for i := 0; i < len(rest); i++ {
		if rest[i] == ':' {
			colonEnd = i + 1
			break
		}
		if strings.HasPrefix(restLower[i:], "%3a") {
			colonEnd = i + 3
			break
		}
	}
	if colonEnd < 0 || colonEnd >= len(rest) {
		return ""
	}

	// Find last '@' or '%40' (before any query delimiter if one already follows a host)
	atStart := -1
	for i := len(rest) - 1; i >= colonEnd; i-- {
		if rest[i] == '@' {
			atStart = i
			break
		}
		if i >= colonEnd+2 && strings.HasPrefix(restLower[i-2:], "%40") {
			atStart = i - 2
			break
		}
	}
	if atStart <= colonEnd {
		return ""
	}
	return rest[colonEnd:atStart]
}

type queryParamSpan struct {
	start  int
	end    int
	eqIdx  int
	rawKey string
	key    string
	rawVal string
}

func proxySchemePrefixLen(s string) int {
	if loc := reURLSchemePrefix.FindStringIndex(s); loc != nil {
		return loc[1]
	}
	if strings.HasPrefix(s, "//") {
		return 2
	}
	if len(s) >= 6 && strings.EqualFold(s[:6], "%2f%2f") {
		return 6
	}
	if len(s) > 0 && ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) {
		i := 1
		for i < len(s) {
			c := s[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '.' || c == '-' {
				i++
				continue
			}
			break
		}
		if i < len(s) {
			if s[i] == ':' {
				i++
			} else if i+3 <= len(s) && strings.EqualFold(s[i:i+3], "%3a") {
				i += 3
			} else {
				return 0
			}
			for k := 0; k < 2; k++ {
				if i < len(s) && s[i] == '/' {
					i++
				} else if i+3 <= len(s) && strings.EqualFold(s[i:i+3], "%2f") {
					i += 3
				} else {
					return 0
				}
			}
			return i
		}
	}
	return 0
}

func decodeProxyValue(rawVal string) (decoded string, wasEscaped bool) {
	if pUnesc, err := url.QueryUnescape(rawVal); err == nil && pUnesc != "" {
		return pUnesc, pUnesc != rawVal
	}
	d := tolerantUnescapeProxyDelimiters(rawVal)
	return d, d != rawVal
}

func isHostSegClosed(segDec string) (closed bool, strong bool) {
	if segDec == "" {
		return false, false
	}
	if meta, ok := parseDSNHostListPrefixMeta(segDec, false); ok {
		tail := segDec[meta.hostsLen:]
		strong = meta.hasNumericPort || meta.hasIPv6 || strings.HasPrefix(tail, "/")
		return true, strong
	}
	if colon := strings.LastIndexByte(segDec, ':'); colon >= 0 {
		portPart := segDec[colon+1:]
		if slash := strings.IndexAny(portPart, "/?"); slash >= 0 {
			portPart = portPart[:slash]
		}
		allDigits := len(portPart) > 0
		for i := 0; i < len(portPart); i++ {
			if portPart[i] < '0' || portPart[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits && (colon == 0 || !strings.ContainsAny(segDec[:colon], "=&?")) {
			return true, true
		}
	}
	return false, false
}

func isUnclosedCredentialedProxy(s string) bool {
	schemeLen := 0
	if loc := reURLSchemePrefix.FindStringIndex(s); loc != nil {
		schemeLen = loc[1]
	} else if strings.HasPrefix(s, "//") {
		schemeLen = 2
	} else {
		return false
	}
	rest := s[schemeLen:]
	if strings.Contains(rest, "@") {
		return false
	}
	if strings.HasPrefix(rest, "[") {
		closeIdx := strings.IndexByte(rest, ']')
		if closeIdx <= 0 {
			return false
		}
		after := rest[closeIdx+1:]
		if !strings.HasPrefix(after, ":") {
			return false
		}
		portTok := after[1:]
		if stop := strings.IndexAny(portTok, "/?#&"); stop >= 0 {
			portTok = portTok[:stop]
		}
		if portTok == "" {
			return false
		}
		for i := 0; i < len(portTok); i++ {
			if portTok[i] < '0' || portTok[i] > '9' {
				return true
			}
		}
		return false
	}
	colon := strings.IndexByte(rest, ':')
	if colon <= 0 {
		return false
	}
	portTok := rest[colon+1:]
	if stop := strings.IndexAny(portTok, "/?#&"); stop >= 0 {
		portTok = portTok[:stop]
	}
	if portTok == "" {
		return false
	}
	for i := 0; i < len(portTok); i++ {
		if portTok[i] < '0' || portTok[i] > '9' {
			return true
		}
	}
	return false
}

func findHTTPProxyValueEnd(afterQ string, valStart int) int {
	rem := afterQ[valStart:]
	firstSep := strings.IndexAny(rem, "&#")
	if firstSep < 0 {
		return len(afterQ)
	}
	schemeLen := proxySchemePrefixLen(rem)
	if schemeLen == 0 {
		return valStart + firstSep
	}

	prefix := rem[:firstSep]
	prefixDec, _ := decodeProxyValue(prefix)
	if pAuth := findDSNAuthority(prefixDec, false); pAuth.hasAuthority {
		if _, strong := isHostSegClosed(prefixDec[pAuth.hostStart:]); strong {
			return valStart + firstSep
		}
	}

	prefixHadHostPort := false
	prefixHasQOrHash := false
	if pScheme := proxySchemePrefixLen(prefixDec); pScheme > 0 && !strings.Contains(prefixDec[pScheme:], "@") {
		afterPScheme := prefixDec[pScheme:]
		prefixHasQOrHash = strings.ContainsAny(afterPScheme, "?#")
		if meta, ok := parseDSNHostListPrefixMeta(afterPScheme, false); ok {
			if !meta.hasAnyPort {
				return valStart + firstSep
			}
			if (meta.hasNumericPort || meta.hasIPv6) && !prefixHasQOrHash {
				prefixHadHostPort = true
			}
		}
	}

	weakEnd := -1
	for i := schemeLen; i < len(rem); i++ {
		atEnd := -1
		if rem[i] == '@' {
			atEnd = i + 1
		} else if i+3 <= len(rem) && strings.EqualFold(rem[i:i+3], "%40") {
			atEnd = i + 3
		}
		if atEnd < 0 {
			continue
		}
		segEndRel := strings.IndexAny(rem[atEnd:], "&#")
		if segEndRel < 0 {
			segEndRel = len(rem) - atEnd
		}
		segDec, _ := decodeProxyValue(rem[atEnd : atEnd+segEndRel])
		closed, strong := isHostSegClosed(segDec)
		if !closed {
			continue
		}
		if i > firstSep {
			between := rem[firstSep+1 : i]
			betweenBeforeHash := between
			if hashIdx := strings.IndexByte(betweenBeforeHash, '#'); hashIdx >= 0 {
				betweenBeforeHash = betweenBeforeHash[:hashIdx]
			}
			if rem[firstSep] != '#' && (strings.Contains(betweenBeforeHash, "://") || (prefixHadHostPort && (strings.Contains(between, "&") || !strong))) {
				continue
			}
			if !strong && rem[firstSep] == '&' && prefixHasQOrHash {
				if sMeta, sOK := parseDSNHostListPrefixMeta(segDec, false); sOK {
					sHosts := segDec[:sMeta.hostsLen]
					lastAmpSeg := between
					if amp := strings.LastIndexByte(lastAmpSeg, '&'); amp >= 0 {
						lastAmpSeg = lastAmpSeg[amp+1:]
					}
					if strings.Contains(lastAmpSeg, "=") && !isIPHostList(sHosts) && strings.Contains(sHosts, ".") {
						continue
					}
				}
			}
		}
		if strong {
			return valStart + atEnd + segEndRel
		}
		if weakEnd < 0 && (!prefixHadHostPort || rem[firstSep] == '#') && (i <= firstSep || rem[firstSep] == '#' || !strings.Contains(rem[firstSep+1:i], "&") || prefixHasQOrHash) {
			weakEnd = valStart + atEnd + segEndRel
		}
	}
	if weakEnd >= 0 {
		return weakEnd
	}

	if rem[firstSep] == '#' && isUnclosedCredentialedProxy(prefixDec) {
		if nextAmp := strings.IndexByte(rem[firstSep+1:], '&'); nextAmp >= 0 {
			return valStart + firstSep + 1 + nextAmp
		}
		return len(afterQ)
	}
	return valStart + firstSep
}

func parseQueryParamsRaw(afterQ string) []queryParamSpan {
	var params []queryParamSpan
	pos := 0
	for pos < len(afterQ) {
		if afterQ[pos] == '#' {
			break
		}
		nextSep := len(afterQ)
		if rel := strings.IndexAny(afterQ[pos:], "&#"); rel >= 0 {
			nextSep = pos + rel
		}
		eqRel := strings.IndexByte(afterQ[pos:nextSep], '=')
		if eqRel <= 0 {
			pos = nextSep
			if pos < len(afterQ) && afterQ[pos] == '&' {
				pos++
			}
			continue
		}
		rawKey := afterQ[pos : pos+eqRel]
		key := rawKey
		if kUnesc, err := url.QueryUnescape(rawKey); err == nil && kUnesc != "" {
			key = kUnesc
		}
		valStart := pos + eqRel + 1
		valEnd := nextSep
		if strings.EqualFold(key, "http_proxy") {
			valEnd = findHTTPProxyValueEnd(afterQ, valStart)
		}
		params = append(params, queryParamSpan{
			start:  pos,
			end:    valEnd,
			eqIdx:  pos + eqRel,
			rawKey: rawKey,
			key:    key,
			rawVal: afterQ[valStart:valEnd],
		})
		pos = valEnd
		if pos < len(afterQ) && afterQ[pos] == '&' {
			pos++
		}
	}
	return params
}

func hasUnsafeUserinfoSlashOrHash(dsn string) bool {
	if dsn == "" {
		return false
	}
	auth := findDSNAuthority(dsn, false)
	if auth.hasAuthority && auth.pwStart < auth.pwEnd {
		if strings.ContainsAny(dsn[auth.pwStart:auth.pwEnd], "/#?") {
			return true
		}
	} else if s, e, ok := findFallbackAuthoritySpan(dsn); ok && s < e {
		if strings.ContainsAny(dsn[s:e], "/#?") {
			return true
		}
	}

	querySearchStart := 0
	if auth.hasAuthority {
		querySearchStart = auth.hostEnd
	} else if loc := reURLSchemePrefix.FindStringIndex(dsn); loc != nil {
		querySearchStart = loc[1]
	} else if strings.HasPrefix(dsn, "//") {
		querySearchStart = 2
	}

	if querySearchStart <= len(dsn) {
		tail := dsn[querySearchStart:]
		hashRel := strings.IndexByte(tail, '#')
		qRel := strings.IndexByte(tail, '?')
		if qRel >= 0 && (hashRel < 0 || qRel < hashRel) {
			afterQ := dsn[querySearchStart+qRel+1:]
			for _, p := range parseQueryParamsRaw(afterQ) {
				if !strings.EqualFold(p.key, "http_proxy") || p.rawVal == "" {
					continue
				}
				proxyCandidate, _ := decodeProxyValue(p.rawVal)
				if pAuth := findDSNAuthorityWithOpts(proxyCandidate, false, true); pAuth.hasAuthority && pAuth.pwStart < pAuth.pwEnd {
					if strings.ContainsAny(proxyCandidate[pAuth.pwStart:pAuth.pwEnd], "/#?&") {
						return true
					}
				} else if s, e, ok := findFallbackAuthoritySpanWithOpts(proxyCandidate, true); ok && s < e {
					if strings.ContainsAny(proxyCandidate[s:e], "/#?&") {
						return true
					}
				} else if isUnclosedCredentialedProxy(proxyCandidate) {
					if sLen := proxySchemePrefixLen(proxyCandidate); sLen > 0 &&
						strings.ContainsAny(proxyCandidate[sLen:], "/#?&") {
						return true
					}
				}
			}
		}
	}
	return false
}

// findFallbackAuthoritySpan locates a userinfo password span for double-malformed DSNs
// where the hostlist fails strict validation (e.g., "@bad host:9000", "@:9000", "@127.0.0.1:/"),
// while preserving passwordless "?email=a@b.com" and "user@host?k=v:1@evil.com".
func findFallbackAuthoritySpan(dsn string) (pwStart, pwEnd int, ok bool) {
	return findFallbackAuthoritySpanWithOpts(dsn, false)
}

func findFallbackAuthoritySpanWithOpts(dsn string, isProxy bool) (pwStart, pwEnd int, ok bool) {
	schemeEnd := 0
	if loc := reURLSchemePrefix.FindStringIndex(dsn); loc != nil {
		schemeEnd = loc[1]
	} else if strings.HasPrefix(dsn, "//") {
		schemeEnd = 2
	} else {
		return 0, 0, false
	}

	rest := dsn[schemeEnd:]
	searchLimit := len(rest)
	if sepIdx := strings.IndexAny(rest, "/?#"); sepIdx >= 0 {
		beforeSep := rest[:sepIdx]
		if strings.IndexByte(beforeSep, '@') < 0 {
			afterSep := rest[sepIdx:]
			lastAt := strings.LastIndexByte(afterSep, '@')
			if lastAt < 0 {
				searchLimit = sepIdx
			} else {
				between := afterSep[:lastAt]
				lowerBetween := strings.ToLower(between)
				afterAt := afterSep[lastAt+1:]
				isWeakAfterAt := func(requireDot bool) bool {
					if hMeta, hOK := parseDSNHostListPrefixMeta(afterAt, false); hOK {
						tail := afterAt[hMeta.hostsLen:]
						return !strings.HasPrefix(tail, "/") &&
							!hMeta.hasAnyPort && !hMeta.hasIPv6 &&
							!isIPHostList(afterAt[:hMeta.hostsLen]) &&
							(!requireDot || strings.Contains(afterAt[:hMeta.hostsLen], "."))
					}
					if !strings.ContainsAny(afterAt, ":/") {
						hostSeg := afterAt
						if amp := strings.IndexByte(hostSeg, '&'); amp >= 0 {
							hostSeg = hostSeg[:amp]
						}
						return !isIPHostList(hostSeg) && (!requireDot || strings.Contains(hostSeg, "."))
					}
					return false
				}

				bMeta, bOK := parseDSNHostListPrefixMeta(beforeSep, false)
				authorityHasNumericPort := (bOK && (bMeta.hasNumericPort || bMeta.hasIPv6)) || (isProxy && isProxyUserColonAllDigitsPort(beforeSep))
				if !isProxy && (strings.HasPrefix(lowerBetween, "http_proxy=") ||
					strings.HasPrefix(lowerBetween, "?http_proxy=") ||
					strings.Contains(lowerBetween, "?http_proxy=") ||
					strings.Contains(lowerBetween, "&http_proxy=") ||
					strings.Contains(lowerBetween, "#http_proxy=")) {
					searchLimit = sepIdx
				} else if authorityHasNumericPort && !strings.Contains(between, "#") {
					if rest[sepIdx] == '/' && !strings.Contains(between, "?") {
						if isWeakAfterAt(false) {
							searchLimit = sepIdx
						}
					} else if qIdx := strings.IndexByte(between, '?'); qIdx >= 0 && strings.Contains(between[qIdx+1:], "=") {
						if isWeakAfterAt(true) {
							searchLimit = sepIdx
						}
					}
				} else if isProxy && !strings.Contains(between, "#") {
					if _, _, isTruncProxy := parseTruncatedUserColonPwWithOpts(dsn, true); isTruncProxy && isWeakAfterAt(false) {
						searchLimit = sepIdx
					} else if colon := strings.IndexByte(beforeSep, ':'); colon > 0 && beforeSep[colon+1:] == "***" && isValidProxyUserinfo(beforeSep[:colon]) && isWeakAfterAt(false) {
						searchLimit = sepIdx
					}
				}
			}
		} else if qOrH := strings.IndexAny(rest, "?#"); qOrH >= 0 {
			beforeQH := rest[:qOrH]
			if firstAt := strings.IndexByte(beforeQH, '@'); firstAt >= 0 {
				if !strings.Contains(beforeQH[:firstAt], ":") {
					searchLimit = qOrH
				} else if _, hostOK := parseDSNHostListPrefixMeta(beforeQH[firstAt+1:], false); hostOK || strings.ContainsAny(beforeQH[firstAt+1:], "/:") {
					searchLimit = qOrH
				}
			}
		}
	}

	at := strings.LastIndexByte(rest[:searchLimit], '@')
	if at < 0 {
		return 0, 0, false
	}
	userInfo := rest[:at]
	colon := strings.IndexByte(userInfo, ':')
	if colon < 0 {
		return 0, 0, false
	}
	return schemeEnd + colon + 1, schemeEnd + at, true
}

func hasUnredactedFallbackAuth(dsn string) bool {
	return hasUnredactedFallbackAuthWithOpts(dsn, false)
}

func hasUnredactedFallbackAuthWithOpts(dsn string, isProxy bool) bool {
	pwStart, pwEnd, ok := findFallbackAuthoritySpanWithOpts(dsn, isProxy)
	return ok && pwStart < pwEnd && dsn[pwStart:pwEnd] != "***"
}

func redactCredentialedDSNFallbackDetails(dsn string) (redacted string, secrets []string, redactedAny bool, pwStart, pwEnd int) {
	return redactCredentialedDSNFallbackDetailsWithOpts(dsn, false)
}

func redactCredentialedDSNFallbackDetailsWithOpts(dsn string, isProxy bool) (redacted string, secrets []string, redactedAny bool, pwStart, pwEnd int) {
	if dsn == "" {
		return "", nil, false, 0, 0
	}
	cur := dsn
	if s, e, ok := findFallbackAuthoritySpanWithOpts(dsn, isProxy); ok {
		pwStart, pwEnd = s, e
		if s < e && dsn[s:e] != "***" {
			rawPw := dsn[s:e]
			cur = dsn[:s] + "***" + dsn[e:]
			addSecretVariants(&secrets, rawPw)
			addSplitPasswordSecrets(&secrets, rawPw)
			if unesc, err := url.PathUnescape(rawPw); err == nil && unesc != "" && unesc != rawPw {
				addSecretVariants(&secrets, unesc)
				addSplitPasswordSecrets(&secrets, unesc)
			}
			redactedAny = true
		}
	} else if s, e, ok := parseTruncatedUserColonPwWithOpts(dsn, isProxy); ok && s < e {
		pwStart, pwEnd = s, e
		rawPw := dsn[s:e]
		cur = dsn[:s] + "***"
		addSecretVariants(&secrets, rawPw)
		addSplitPasswordSecrets(&secrets, rawPw)
		if unesc, err := url.PathUnescape(rawPw); err == nil && unesc != "" && unesc != rawPw {
			addSecretVariants(&secrets, unesc)
			addSplitPasswordSecrets(&secrets, unesc)
		}
		redactedAny = true
	}
	// Also apply query parameter masking (?password= / ?http_proxy=) on cur.
	if qRedacted, qSecrets, qChanged, _, _ := redactClickHouseDSNDetailsWithOpts(cur, isProxy); qChanged {
		cur = qRedacted
		redactedAny = true
		for _, qs := range qSecrets {
			addSecretVariants(&secrets, qs)
		}
	}
	return cur, secrets, redactedAny, pwStart, pwEnd
}

// redactClickHouseDSN structurally masks credentials in userinfo, ?password=...,
// and ?http_proxy=... on a known DSN string.
func redactClickHouseDSN(dsn string) (redacted string, secrets []string, redactedAny bool) {
	redacted, secrets, redactedAny, _, _ = redactClickHouseDSNDetails(dsn)
	return redacted, secrets, redactedAny
}

func redactClickHouseDSNDetails(dsn string) (redacted string, secrets []string, redactedAny bool, pwStart, pwEnd int) {
	return redactClickHouseDSNDetailsWithOpts(dsn, false)
}

func redactClickHouseDSNDetailsWithOpts(dsn string, isProxy bool) (redacted string, secrets []string, redactedAny bool, pwStart, pwEnd int) {
	if dsn == "" {
		return "", nil, false, 0, 0
	}

	auth := findDSNAuthorityWithOpts(dsn, false, isProxy)
	cur := dsn
	querySearchStart := 0

	if auth.hasAuthority {
		pwStart, pwEnd = auth.pwStart, auth.pwEnd
		querySearchStart = auth.hostEnd
		if auth.pwStart < auth.pwEnd {
			rawPw := dsn[auth.pwStart:auth.pwEnd]
			cur = dsn[:auth.pwStart] + "***" + dsn[auth.pwEnd:]
			delta := 3 - (auth.pwEnd - auth.pwStart)
			querySearchStart = auth.hostEnd + delta
			addSecretVariants(&secrets, rawPw)
			addSplitPasswordSecrets(&secrets, rawPw)
			if unesc, err := url.PathUnescape(rawPw); err == nil && unesc != "" && unesc != rawPw {
				addSecretVariants(&secrets, unesc)
				addSplitPasswordSecrets(&secrets, unesc)
			}
			redactedAny = true
		}
	} else {
		if loc := reURLSchemePrefix.FindStringIndex(dsn); loc != nil {
			querySearchStart = loc[1]
		} else if strings.HasPrefix(dsn, "//") {
			querySearchStart = 2
		}
	}

	if querySearchStart <= len(cur) {
		tail := cur[querySearchStart:]
		hashRel := strings.IndexByte(tail, '#')
		qRel := strings.IndexByte(tail, '?')
		if qRel >= 0 && (hashRel < 0 || qRel < hashRel) {
			qStart := querySearchStart + qRel + 1
			afterQ := cur[qStart:]
			params := parseQueryParamsRaw(afterQ)
			var qb strings.Builder
			lastCopied := 0
			queryModified := false
			for _, p := range params {
				if strings.EqualFold(p.key, "password") && p.rawVal != "" {
					qb.WriteString(afterQ[lastCopied : p.eqIdx+1])
					qb.WriteString("***")
					lastCopied = p.end
					queryModified = true
					redactedAny = true
					addSecretVariants(&secrets, p.rawVal)
					if vUnesc, err := url.QueryUnescape(p.rawVal); err == nil && vUnesc != "" && vUnesc != p.rawVal {
						addSecretVariants(&secrets, vUnesc)
					}
				} else if strings.EqualFold(p.key, "http_proxy") && p.rawVal != "" {
					proxyCandidate, wasEscaped := decodeProxyValue(p.rawVal)
					redactedProxy, proxySecrets, proxyChanged, pPWStart, pPWEnd := redactClickHouseDSNDetailsWithOpts(proxyCandidate, true)
					if proxyChanged && !hasUnredactedFallbackAuthWithOpts(redactedProxy, true) {
						newVal := redactedProxy
						if wasEscaped {
							newVal = url.QueryEscape(redactedProxy)
						}
						qb.WriteString(afterQ[lastCopied : p.eqIdx+1])
						qb.WriteString(newVal)
						lastCopied = p.end
						queryModified = true
						redactedAny = true
						for _, ps := range proxySecrets {
							addSecretVariants(&secrets, ps)
						}
						if pPWStart < pPWEnd {
							rawProxyPw := proxyCandidate[pPWStart:pPWEnd]
							addSplitPasswordSecrets(&secrets, rawProxyPw)
							if cutIdx := strings.IndexAny(rawProxyPw, "/#?&"); cutIdx > 0 {
								addSecretVariants(&secrets, rawProxyPw[:cutIdx])
							}
						}
						if wasEscaped {
							if rawEscPw := extractRawEscapedProxyPassword(p.rawVal); rawEscPw != "" {
								addSecretVariants(&secrets, rawEscPw)
								if cutIdx := strings.IndexAny(rawEscPw, "/#?&"); cutIdx > 0 {
									addSecretVariants(&secrets, rawEscPw[:cutIdx])
								}
							}
						}
					} else if dsnLooksCredentialedWithOpts(proxyCandidate, true) || dsnLooksCredentialedWithOpts(p.rawVal, true) || isUnclosedCredentialedProxy(proxyCandidate) {
						qb.WriteString(afterQ[lastCopied : p.eqIdx+1])
						qb.WriteString("***")
						lastCopied = p.end
						queryModified = true
						redactedAny = true
						if _, fbSecrets, fbChanged, fbPWStart, fbPWEnd := redactCredentialedDSNFallbackDetailsWithOpts(proxyCandidate, true); fbChanged {
							for _, ps := range fbSecrets {
								addSecretVariants(&secrets, ps)
							}
							if fbPWStart < fbPWEnd {
								rawProxyPw := proxyCandidate[fbPWStart:fbPWEnd]
								addSplitPasswordSecrets(&secrets, rawProxyPw)
								if cutIdx := strings.IndexAny(rawProxyPw, "/#?&"); cutIdx > 0 {
									addSecretVariants(&secrets, rawProxyPw[:cutIdx])
								}
							}
						} else if isUnclosedCredentialedProxy(proxyCandidate) {
							if sLen := proxySchemePrefixLen(proxyCandidate); sLen > 0 {
								rest := proxyCandidate[sLen:]
								if colon := strings.IndexByte(rest, ':'); colon >= 0 {
									pwPart := rest[colon+1:]
									addSecretVariants(&secrets, pwPart)
									addSplitPasswordSecrets(&secrets, pwPart)
									if cutIdx := strings.IndexAny(pwPart, "/#?&"); cutIdx > 0 {
										addSecretVariants(&secrets, pwPart[:cutIdx])
									}
								}
							}
						}
						if wasEscaped {
							if rawEscPw := extractRawEscapedProxyPassword(p.rawVal); rawEscPw != "" {
								addSecretVariants(&secrets, rawEscPw)
								if cutIdx := strings.IndexAny(rawEscPw, "/#?&"); cutIdx > 0 {
									addSecretVariants(&secrets, rawEscPw[:cutIdx])
								}
							}
						}
					}
				}
			}
			if queryModified {
				qb.WriteString(afterQ[lastCopied:])
				cur = cur[:qStart] + qb.String()
			}
		}
	}

	return cur, secrets, redactedAny, pwStart, pwEnd
}

func dsnLooksCredentialed(dsn string) bool {
	return dsnLooksCredentialedWithOpts(dsn, false)
}

func dsnLooksCredentialedWithOpts(dsn string, isProxy bool) bool {
	if strings.Contains(dsn, "@") {
		schemeEnd := 0
		if loc := reURLSchemePrefix.FindStringIndex(dsn); loc != nil {
			schemeEnd = loc[1]
		} else if strings.HasPrefix(dsn, "//") {
			schemeEnd = 2
		} else {
			return true
		}
		rest := dsn[schemeEnd:]
		beforeSep := rest
		if sep := strings.IndexAny(rest, "/?#"); sep >= 0 {
			beforeSep = rest[:sep]
		}
		if strings.Contains(beforeSep, "@") ||
			findDSNAuthorityWithOpts(dsn, false, isProxy).hasAuthority ||
			isUnclosedCredentialedProxy(dsn) {
			return true
		}
		if _, _, ok := findFallbackAuthoritySpanWithOpts(dsn, isProxy); ok {
			return true
		}
		if _, _, ok := parseTruncatedUserColonPwWithOpts(dsn, isProxy); ok {
			return true
		}
		return false
	}
	lower := strings.ToLower(dsn)
	if strings.Contains(lower, "password=") || strings.Contains(lower, "http_proxy=") {
		return true
	}
	if reQueryPassword.MatchString(dsn) {
		return true
	}
	if _, _, ok := parseTruncatedUserColonPw(dsn); ok {
		return true
	}
	if idx := strings.Index(dsn, "://"); idx >= 0 {
		afterScheme := dsn[idx+3:]
		if colon := strings.IndexByte(afterScheme, ':'); colon > 0 {
			if _, ok := parseDSNHostListPrefix(afterScheme, false); !ok {
				return true
			}
		}
	}
	return false
}

// sanitizeCHParseError pre-sanitizes clickhouse.ParseDSN errors at the source
// by re-parsing the structurally redacted DSN, preventing url.Error.URL,
// '#'-truncation, and url.Error.Err (invalid port ":p", EscapeError) leaks.
func sanitizeCHParseError(err error, dsn string) error {
	if err == nil {
		return nil
	}
	redactedDSN, _, redacted := redactClickHouseDSN(dsn)
	if redacted && redactedDSN != dsn && !hasUnredactedFallbackAuth(redactedDSN) {
		_, safeErr := clickhouse.ParseDSN(redactedDSN)
		if safeErr == nil {
			return fmt.Errorf("parse ClickHouse DSN: %w", &url.Error{
				Op:  "parse",
				URL: redactedDSN,
				Err: errors.New("net/url: invalid userinfo"),
			})
		}
		return fmt.Errorf("parse ClickHouse DSN: %w", safeErr)
	}
	if dsnLooksCredentialed(dsn) {
		return errors.New("parse ClickHouse DSN: invalid DSN syntax")
	}
	return sanitizeCHErrorWithExtra(fmt.Errorf("parse ClickHouse DSN: %w", err), dsn)
}

type exactRepl struct {
	needle string
	repl   string
}

func applyExactReplacements(msg string, repls []exactRepl) string {
	if len(repls) == 0 {
		return msg
	}
	dedup := make([]exactRepl, 0, len(repls))
	seen := make(map[string]struct{}, len(repls))
	for _, r := range repls {
		if r.needle == "" || r.needle == r.repl {
			continue
		}
		if _, ok := seen[r.needle]; ok {
			continue
		}
		seen[r.needle] = struct{}{}
		dedup = append(dedup, r)
	}
	sort.Slice(dedup, func(i, j int) bool {
		if len(dedup[i].needle) != len(dedup[j].needle) {
			return len(dedup[i].needle) > len(dedup[j].needle)
		}
		return dedup[i].needle < dedup[j].needle
	})
	for _, r := range dedup {
		msg = strings.ReplaceAll(msg, r.needle, r.repl)
	}
	return msg
}

func scrubSecrets(msg string, secrets []string) string {
	var filtered []string
	seen := make(map[string]struct{}, len(secrets))
	for _, s := range secrets {
		if len(s) < 3 {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		filtered = append(filtered, s)
	}
	sort.Slice(filtered, func(i, j int) bool {
		if len(filtered[i]) != len(filtered[j]) {
			return len(filtered[i]) > len(filtered[j])
		}
		return filtered[i] < filtered[j]
	})
	for _, s := range filtered {
		msg = strings.ReplaceAll(msg, s, "***")
	}
	return msg
}

func isUnescapedAt(s string, idx int) bool {
	bs := 0
	for i := idx - 1; i >= 0 && s[i] == '\\'; i-- {
		bs++
	}
	return bs%2 == 0
}

func findClosingGoQuote(s string, start int) (int, bool) {
	for i := start; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '"' {
			return i, true
		}
	}
	return 0, false
}

func scanUnquotedURLTail(msg string, start int) int {
	i := start
	inQuery := false
	inPasswordValue := false
	for i < len(msg) {
		if inPasswordValue {
			if msg[i] == '&' {
				inPasswordValue = false
				continue
			}
			if msg[i] == '#' {
				inPasswordValue = false
				inQuery = false
				i++
				continue
			}
			if msg[i] == '\r' || msg[i] == '\n' {
				break
			}
			if msg[i] == ':' {
				if i+1 == len(msg) {
					break
				}
				nr, _ := utf8.DecodeRuneInString(msg[i+1:])
				if unicode.IsSpace(nr) {
					break
				}
			}
			_, w := utf8.DecodeRuneInString(msg[i:])
			i += w
			continue
		}

		r, w := utf8.DecodeRuneInString(msg[i:])
		if r == '"' || r == '\'' || unicode.IsSpace(r) {
			break
		}
		if r == ')' && i == start {
			break
		}
		if r == ':' {
			if i+1 == len(msg) {
				break
			}
			nr, _ := utf8.DecodeRuneInString(msg[i+1:])
			if unicode.IsSpace(nr) {
				break
			}
		}
		if r == '?' {
			inQuery = true
		} else if r == '#' {
			inQuery = false
		}
		if (r == '?' || (inQuery && r == '&')) && len(msg) >= i+1+len("password=") &&
			strings.EqualFold(msg[i+1:i+1+len("password=")], "password=") {
			i += 1 + len("password=")
			inPasswordValue = true
			continue
		}
		i += w
	}
	return i
}

func isSchemelessURLBoundary(prev byte) bool {
	switch prev {
	case ' ', '\t', '\n', '\r', '"', '\'', '(', '=', ',', ';':
		return true
	default:
		return false
	}
}

func findNextEmbeddedURLStart(msg string, pos int) (start, end int, isSchemeless bool, ok bool) {
	schemeStart := -1
	schemeEnd := -1
	if loc := reURLScheme.FindStringIndex(msg[pos:]); loc != nil {
		schemeStart = pos + loc[0]
		schemeEnd = pos + loc[1]
	}

	schemelessStart := -1
	limit := schemeStart
	if limit < 0 {
		limit = len(msg)
	}
	for i := pos; i+1 < limit; i++ {
		if msg[i] == '/' && msg[i+1] == '/' {
			if i == 0 || isSchemelessURLBoundary(msg[i-1]) {
				schemelessStart = i
				break
			}
		}
	}

	if schemelessStart >= 0 {
		return schemelessStart, schemelessStart + 2, true, true
	}
	if schemeStart >= 0 {
		return schemeStart, schemeEnd, false, true
	}
	return 0, 0, false, false
}

func appendInvalidPortRepls(repls *[]exactRepl, pw string) {
	if pw == "" || pw == "***" {
		return
	}
	addTok := func(tok string) {
		if tok == "" || tok == "***" {
			return
		}
		*repls = append(*repls,
			exactRepl{
				needle: fmt.Sprintf("invalid port %q after host", ":"+tok),
				repl:   `invalid port "***" after host`,
			},
			exactRepl{
				needle: fmt.Sprintf("invalid port %q after host", ":"+quoteInner(tok)),
				repl:   `invalid port "***" after host`,
			},
		)
	}
	addTok(pw)
	authority := pw
	if cut := strings.IndexAny(pw, "/?#"); cut >= 0 {
		authority = pw[:cut]
		addTok(authority)
	}
	if lastColon := strings.LastIndexByte(authority, ':'); lastColon >= 0 {
		addTok(authority[lastColon+1:])
	}
}

func extractTruncatedProxyPWs(dsn string) []string {
	querySearchStart := 0
	if auth := findDSNAuthority(dsn, false); auth.hasAuthority {
		querySearchStart = auth.hostEnd
	} else if loc := reURLSchemePrefix.FindStringIndex(dsn); loc != nil {
		querySearchStart = loc[1]
	} else if strings.HasPrefix(dsn, "//") {
		querySearchStart = 2
	}
	if querySearchStart > len(dsn) {
		return nil
	}
	tail := dsn[querySearchStart:]
	hashRel := strings.IndexByte(tail, '#')
	qRel := strings.IndexByte(tail, '?')
	if qRel < 0 || (hashRel >= 0 && qRel > hashRel) {
		return nil
	}
	var out []string
	afterQ := dsn[querySearchStart+qRel+1:]
	for _, p := range parseQueryParamsRaw(afterQ) {
		if !strings.EqualFold(p.key, "http_proxy") || p.rawVal == "" {
			continue
		}
		proxyCandidate, _ := decodeProxyValue(p.rawVal)
		if pAuth := findDSNAuthorityWithOpts(proxyCandidate, false, true); pAuth.hasAuthority && pAuth.pwStart < pAuth.pwEnd {
			rawProxyPw := proxyCandidate[pAuth.pwStart:pAuth.pwEnd]
			if cutIdx := strings.IndexAny(rawProxyPw, "/#?&"); cutIdx > 0 {
				out = append(out, rawProxyPw[:cutIdx])
			}
		} else if pStart, pEnd, ok := findFallbackAuthoritySpanWithOpts(proxyCandidate, true); ok && pStart < pEnd {
			rawProxyPw := proxyCandidate[pStart:pEnd]
			if cutIdx := strings.IndexAny(rawProxyPw, "/#?&"); cutIdx > 0 {
				out = append(out, rawProxyPw[:cutIdx])
			}
		} else if isUnclosedCredentialedProxy(proxyCandidate) {
			if sLen := proxySchemePrefixLen(proxyCandidate); sLen > 0 {
				rest := proxyCandidate[sLen:]
				if colon := strings.IndexByte(rest, ':'); colon >= 0 {
					pwPart := rest[colon+1:]
					out = append(out, pwPart)
					if cutIdx := strings.IndexAny(pwPart, "/#?&"); cutIdx > 0 {
						out = append(out, pwPart[:cutIdx])
					}
				}
			}
		}
	}
	return out
}

func isHTTPProxyParseContext(prefix string) bool {
	trimmed := strings.TrimRight(prefix, "\"' \t")
	lower := strings.ToLower(trimmed)
	return strings.HasSuffix(lower, "http_proxy: parse") ||
		strings.HasSuffix(lower, "http_proxy=")
}

func redactEmbeddedCandidateWithOpts(candidate string, isProxyCtx bool) (string, []string, []string, bool) {
	redacted, secrets, changed, _, _ := redactClickHouseDSNDetailsWithOpts(candidate, isProxyCtx)
	cur := candidate
	if changed {
		cur = redacted
	}
	truncatedPWs := extractTruncatedProxyPWs(candidate)
	if isProxyCtx {
		if s, e, isTrunc := parseTruncatedUserColonPwWithOpts(candidate, true); isTrunc && s < e {
			truncatedPWs = append(truncatedPWs, candidate[s:e])
		}
	}
	if (dsnLooksCredentialed(cur) || isProxyCtx) && (!changed || hasUnredactedFallbackAuthWithOpts(cur, isProxyCtx)) {
		if fb, fbSecrets, fbChanged, fbPWStart, fbPWEnd := redactCredentialedDSNFallbackDetailsWithOpts(cur, isProxyCtx); fbChanged && fb != cur {
			if fbPWStart < fbPWEnd {
				rawFbPw := cur[fbPWStart:fbPWEnd]
				if _, _, isTrunc := parseTruncatedUserColonPwWithOpts(cur, isProxyCtx); isTrunc {
					truncatedPWs = append(truncatedPWs, rawFbPw)
				} else if cutIdx := strings.IndexAny(rawFbPw, "/#?&"); cutIdx > 0 {
					truncatedPWs = append(truncatedPWs, rawFbPw[:cutIdx])
				}
			}
			cur = fb
			changed = true
			for _, fs := range fbSecrets {
				addSecretVariants(&secrets, fs)
			}
		}
	}
	return cur, secrets, truncatedPWs, changed
}

func redactEmbeddedCandidateWithDetails(candidate string) (string, []string, bool) {
	cur, secrets, _, changed := redactEmbeddedCandidateWithOpts(candidate, false)
	return cur, secrets, changed
}

func redactEmbeddedCandidate(candidate string) (string, bool) {
	cur, _, changed := redactEmbeddedCandidateWithDetails(candidate)
	return cur, changed
}

func hasNestedURLOrCredParam(u string, outerSchemeEnd int) bool {
	if outerSchemeEnd < 0 || outerSchemeEnd > len(u) {
		outerSchemeEnd = 0
	}
	tail := u[outerSchemeEnd:]
	if _, _, _, ok := findNextEmbeddedURLStart(tail, 0); ok {
		return true
	}
	lowerTail := strings.ToLower(tail)
	return strings.Contains(lowerTail, "http_proxy=") ||
		strings.Contains(lowerTail, "password=") ||
		strings.Contains(lowerTail, "%3a%2f%2f")
}

func scrubNestedInQuotedURL(u string, outerSchemeEnd int) (string, []string) {
	if outerSchemeEnd < 0 || outerSchemeEnd > len(u) {
		outerSchemeEnd = 0
	}
	head := u[:outerSchemeEnd]
	tail := u[outerSchemeEnd:]
	tail, secrets := maskEmbeddedURLsSafeWithSecrets(tail)
	tail = maskInlineQueryPasswords(tail)
	return head + tail, secrets
}

// maskEmbeddedURLsSafe masks embedded URLs in error messages without breaking on
// delimiter characters inside passwords ('/', '#', '?', '"', space).
func maskEmbeddedURLsSafe(msg string) string {
	out, _ := maskEmbeddedURLsSafeWithSecrets(msg)
	return out
}

func maskEmbeddedURLsSafeWithSecrets(msg string) (string, []string) {
	var out strings.Builder
	var secrets []string
	var truncatedPWs []string
	appendSecrets := func(extra []string) {
		for _, s := range extra {
			addSecretVariants(&secrets, s)
		}
	}
	pos := 0
	for pos < len(msg) {
		schemeStart, schemeEnd, isSchemeless, found := findNextEmbeddedURLStart(msg, pos)
		if !found {
			out.WriteString(msg[pos:])
			break
		}

		isProxyCtx := isHTTPProxyParseContext(msg[:schemeStart])

		if schemeStart > 0 && msg[schemeStart-1] == '"' && isUnescapedAt(msg, schemeStart-1) {
			if closeQuote, ok := findClosingGoQuote(msg, schemeStart); ok {
				inner := msg[schemeStart:closeQuote]
				if unquoted, err := strconv.Unquote(`"` + inner + `"`); err == nil {
					outerSchemeEnd := schemeEnd - schemeStart
					if redactedURL, candSecrets, candTruncPWs, changed := redactEmbeddedCandidateWithOpts(unquoted, isProxyCtx); changed {
						appendSecrets(candSecrets)
						truncatedPWs = append(truncatedPWs, candTruncPWs...)
						if hasNestedURLOrCredParam(redactedURL, outerSchemeEnd) {
							var nestedSecrets []string
							redactedURL, nestedSecrets = scrubNestedInQuotedURL(redactedURL, outerSchemeEnd)
							appendSecrets(nestedSecrets)
						}
						out.WriteString(msg[pos:schemeStart])
						out.WriteString(quoteInner(redactedURL))
						pos = closeQuote
						continue
					}
					if hasNestedURLOrCredParam(unquoted, outerSchemeEnd) {
						scrubbed, nestedSecrets := scrubNestedInQuotedURL(unquoted, outerSchemeEnd)
						appendSecrets(nestedSecrets)
						out.WriteString(msg[pos:schemeStart])
						out.WriteString(quoteInner(scrubbed))
						pos = closeQuote
						continue
					}
					if !isSchemeless {
						out.WriteString(msg[pos:closeQuote])
						pos = closeQuote
						continue
					}
				}
			}
		}

		if schemeStart >= len("http_proxy=") && strings.EqualFold(msg[schemeStart-len("http_proxy="):schemeStart], "http_proxy=") {
			rawTailEnd := scanUnquotedURLTail(msg, schemeEnd)
			proxyValEnd := findHTTPProxyValueEnd(msg[:rawTailEnd], schemeStart)
			rawToken := msg[schemeStart:proxyValEnd]
			if redactedToken, candSecrets, candTruncPWs, changed := redactEmbeddedCandidateWithOpts(rawToken, true); changed {
				appendSecrets(candSecrets)
				truncatedPWs = append(truncatedPWs, candTruncPWs...)
				out.WriteString(msg[pos:schemeStart])
				out.WriteString(redactedToken)
				pos = proxyValEnd
				continue
			}
			out.WriteString(msg[pos:proxyValEnd])
			pos = proxyValEnd
			continue
		}

		if auth := findDSNAuthorityWithOpts(msg[schemeStart:], true, isProxyCtx); auth.hasAuthority {
			tokenEnd := scanUnquotedURLTail(msg, schemeStart+auth.hostEnd)
			rawToken := msg[schemeStart:tokenEnd]
			if redactedToken, candSecrets, candTruncPWs, changed := redactEmbeddedCandidateWithOpts(rawToken, isProxyCtx); changed {
				appendSecrets(candSecrets)
				truncatedPWs = append(truncatedPWs, candTruncPWs...)
				out.WriteString(msg[pos:schemeStart])
				out.WriteString(redactedToken)
				pos = tokenEnd
				continue
			}
		}

		tokenEnd := scanUnquotedURLTail(msg, schemeEnd)
		rawToken := msg[schemeStart:tokenEnd]
		if redactedToken, candSecrets, candTruncPWs, changed := redactEmbeddedCandidateWithOpts(rawToken, isProxyCtx); changed {
			appendSecrets(candSecrets)
			truncatedPWs = append(truncatedPWs, candTruncPWs...)
			out.WriteString(msg[pos:schemeStart])
			out.WriteString(redactedToken)
			pos = tokenEnd
			continue
		}

		out.WriteString(msg[pos:schemeEnd])
		pos = schemeEnd
	}
	res := out.String()
	if len(truncatedPWs) > 0 {
		var portRepls []exactRepl
		for _, pw := range truncatedPWs {
			appendInvalidPortRepls(&portRepls, pw)
		}
		res = applyExactReplacements(res, portRepls)
	}
	return res, secrets
}

func maskInlineQueryPasswords(msg string) string {
	locs := reQueryPassword.FindAllStringSubmatchIndex(msg, -1)
	if len(locs) == 0 {
		return msg
	}
	var out strings.Builder
	pos := 0
	for _, loc := range locs {
		valStart, valEnd := loc[4], loc[5]
		if valEnd > valStart && msg[valEnd-1] == ':' {
			if valEnd == len(msg) {
				valEnd--
			} else if nr, _ := utf8.DecodeRuneInString(msg[valEnd:]); unicode.IsSpace(nr) {
				valEnd--
			}
		}
		if valEnd <= valStart {
			continue
		}
		out.WriteString(msg[pos:valStart])
		out.WriteString("***")
		pos = valEnd
	}
	out.WriteString(msg[pos:])
	return out.String()
}

func appendProxyTruncatedRepls(repls *[]exactRepl, dsn string) {
	querySearchStart := 0
	if auth := findDSNAuthority(dsn, false); auth.hasAuthority {
		querySearchStart = auth.hostEnd
	} else if loc := reURLSchemePrefix.FindStringIndex(dsn); loc != nil {
		querySearchStart = loc[1]
	} else if strings.HasPrefix(dsn, "//") {
		querySearchStart = 2
	}
	if querySearchStart > len(dsn) {
		return
	}
	tail := dsn[querySearchStart:]
	hashRel := strings.IndexByte(tail, '#')
	qRel := strings.IndexByte(tail, '?')
	if qRel < 0 || (hashRel >= 0 && qRel > hashRel) {
		return
	}
	afterQ := dsn[querySearchStart+qRel+1:]
	for _, p := range parseQueryParamsRaw(afterQ) {
		if !strings.EqualFold(p.key, "http_proxy") || p.rawVal == "" {
			continue
		}
		proxyCandidate, _ := decodeProxyValue(p.rawVal)
		var pStart, pEnd int
		var ok bool
		if pAuth := findDSNAuthorityWithOpts(proxyCandidate, false, true); pAuth.hasAuthority {
			pStart, pEnd, ok = pAuth.pwStart, pAuth.pwEnd, true
		} else {
			pStart, pEnd, ok = findFallbackAuthoritySpanWithOpts(proxyCandidate, true)
		}
		if !ok || pStart >= pEnd {
			continue
		}
		rawProxyPw := proxyCandidate[pStart:pEnd]
		if cutIdx := strings.IndexAny(rawProxyPw, "/#?&"); cutIdx > 0 {
			pwPrefix := rawProxyPw[:cutIdx]
			appendInvalidPortRepls(repls, pwPrefix)
			proxyPrefix := proxyCandidate[:pStart+cutIdx]
			redactedPrefix := proxyCandidate[:pStart] + "***"
			*repls = append(*repls,
				exactRepl{needle: strconv.Quote(proxyPrefix), repl: strconv.Quote(redactedPrefix)},
				exactRepl{needle: quoteInner(proxyPrefix), repl: quoteInner(redactedPrefix)},
				exactRepl{needle: proxyPrefix, repl: redactedPrefix},
			)
			if hashCut := strings.IndexByte(rawProxyPw, '#'); hashCut > cutIdx {
				proxyHashPrefix := proxyCandidate[:pStart+hashCut]
				*repls = append(*repls,
					exactRepl{needle: strconv.Quote(proxyHashPrefix), repl: strconv.Quote(redactedPrefix)},
				)
			}
		}
	}
}

// sanitizeCHErrorWithExtra removes credentials from ClickHouse parse/open/ping/query errors
// using structural *url.Error handling, exact input DSN / %q / #-prefix replacement,
// safe embedded-URL masking, and len>=3 secret scrubbing (never mangling short words).
func sanitizeCHErrorWithExtra(err error, dsn string, extraSecrets ...string) error {
	if err == nil {
		return nil
	}

	var secrets []string
	var redactedDSN string
	var redacted bool
	var pwStart, pwEnd int
	if dsn != "" {
		redactedDSN, secrets, redacted, pwStart, pwEnd = redactClickHouseDSNDetails(dsn)
		if dsnLooksCredentialed(dsn) {
			cur := dsn
			if redacted {
				cur = redactedDSN
			}
			if !redacted || hasUnredactedFallbackAuth(cur) {
				if fbDSN, fbSecrets, fbChanged, fbPWStart, fbPWEnd := redactCredentialedDSNFallbackDetails(cur); fbChanged {
					redactedDSN = fbDSN
					redacted = true
					for _, s := range fbSecrets {
						addSecretVariants(&secrets, s)
					}
					if pwStart == 0 && pwEnd == 0 && fbPWEnd > fbPWStart {
						// Compute pwStart/pwEnd against original dsn when fallback ran on dsn
						if origS, origE, ok := findFallbackAuthoritySpan(dsn); ok {
							pwStart, pwEnd = origS, origE
						} else if origS, origE, ok := parseTruncatedUserColonPw(dsn); ok {
							pwStart, pwEnd = origS, origE
						}
					}
				}
			}
		}
	}
	for _, s := range extraSecrets {
		if s != "" {
			addSecretVariants(&secrets, s)
		}
	}

	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr != nil {
		if dsn != "" && urlErr.Op == "parse" && urlErr.URL != "" && urlErr.URL != redactedDSN &&
			(urlErr.URL == dsn || strings.HasPrefix(dsn, urlErr.URL+"#")) {
			return sanitizeCHParseError(urlErr, dsn)
		}
	}

	msg := err.Error()

	if urlErr != nil && urlErr.URL != "" && urlErr.URL != redactedDSN {
		urlIsProxy := false
		if idx := strings.Index(msg, strconv.Quote(urlErr.URL)); idx >= 0 {
			urlIsProxy = isHTTPProxyParseContext(msg[:idx])
		}
		rURL, rSecrets, changed, _, _ := redactClickHouseDSNDetailsWithOpts(urlErr.URL, urlIsProxy)
		curURL := urlErr.URL
		if changed {
			curURL = rURL
			for _, rs := range rSecrets {
				addSecretVariants(&secrets, rs)
			}
		}
		var urlRepls []exactRepl
		for _, tpw := range extractTruncatedProxyPWs(urlErr.URL) {
			appendInvalidPortRepls(&urlRepls, tpw)
		}
		if urlIsProxy {
			if s, e, isTrunc := parseTruncatedUserColonPwWithOpts(urlErr.URL, true); isTrunc && s < e {
				appendInvalidPortRepls(&urlRepls, urlErr.URL[s:e])
			}
		}
		if (dsnLooksCredentialed(curURL) || urlIsProxy) && (!changed || hasUnredactedFallbackAuthWithOpts(curURL, urlIsProxy)) {
			if fbURL, fbSecrets, fbChanged, fbPWStart, fbPWEnd := redactCredentialedDSNFallbackDetailsWithOpts(curURL, urlIsProxy); fbChanged {
				if fbPWStart < fbPWEnd {
					rawFbPw := curURL[fbPWStart:fbPWEnd]
					if _, _, isTrunc := parseTruncatedUserColonPwWithOpts(curURL, urlIsProxy); isTrunc {
						appendInvalidPortRepls(&urlRepls, rawFbPw)
					} else if cutIdx := strings.IndexAny(rawFbPw, "/#?&"); cutIdx > 0 {
						appendInvalidPortRepls(&urlRepls, rawFbPw[:cutIdx])
					}
				}
				curURL = fbURL
				changed = true
				for _, fs := range fbSecrets {
					addSecretVariants(&secrets, fs)
				}
			}
		}
		if changed && curURL != urlErr.URL {
			urlRepls = append(urlRepls,
				exactRepl{needle: strconv.Quote(urlErr.URL), repl: strconv.Quote(curURL)},
				exactRepl{needle: quoteInner(urlErr.URL), repl: quoteInner(curURL)},
				exactRepl{needle: urlErr.URL, repl: curURL},
			)
			msg = applyExactReplacements(msg, urlRepls)
		} else if len(urlRepls) > 0 {
			msg = applyExactReplacements(msg, urlRepls)
		}
	}

	if dsn != "" && redacted && redactedDSN != dsn {
		var repls []exactRepl
		repls = append(repls,
			exactRepl{needle: strconv.Quote(dsn), repl: strconv.Quote(redactedDSN)},
			exactRepl{needle: quoteInner(dsn), repl: quoteInner(redactedDSN)},
			exactRepl{needle: dsn, repl: redactedDSN},
		)
		if hashPrefix, _, hasHash := strings.Cut(dsn, "#"); hasHash && hashPrefix != "" {
			var redactedPrefix string
			if pwStart > 0 && len(hashPrefix) >= pwStart && len(hashPrefix) <= pwEnd {
				redactedPrefix = dsn[:pwStart] + "***"
			} else {
				redactedPrefix, _ = redactEmbeddedCandidate(hashPrefix)
			}
			if redactedPrefix != "" && redactedPrefix != hashPrefix {
				repls = append(repls,
					exactRepl{needle: strconv.Quote(hashPrefix), repl: strconv.Quote(redactedPrefix)},
					exactRepl{needle: quoteInner(hashPrefix), repl: quoteInner(redactedPrefix)},
					exactRepl{needle: hashPrefix, repl: redactedPrefix},
				)
			}
		}
		if pwStart < pwEnd {
			rawPw := dsn[pwStart:pwEnd]
			if cutIdx := strings.IndexAny(rawPw, "/#?&"); cutIdx >= 0 {
				appendInvalidPortRepls(&repls, rawPw[:cutIdx])
			} else if _, _, ok := parseTruncatedUserColonPw(dsn); ok {
				appendInvalidPortRepls(&repls, rawPw)
			}
		}
		appendProxyTruncatedRepls(&repls, dsn)
		msg = applyExactReplacements(msg, repls)
	}

	var embSecrets []string
	msg, embSecrets = maskEmbeddedURLsSafeWithSecrets(msg)
	for _, s := range embSecrets {
		addSecretVariants(&secrets, s)
	}
	msg = maskInlineQueryPasswords(msg)
	msg = scrubSecrets(msg, secrets)

	return errors.New(msg)
}
