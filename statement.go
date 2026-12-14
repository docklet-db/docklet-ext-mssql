// T-SQL statement classification, transaction-control detection, and EXPLAIN wrapper parsing.
package main

import "strings"

var (
	readKeywords = map[string]bool{
		"SELECT": true, "WITH": true, "EXPLAIN": true, "VALUES": true,
	}
	ddlKeywords = map[string]bool{
		"CREATE": true, "ALTER": true, "DROP": true, "TRUNCATE": true,
		"GRANT": true, "REVOKE": true, "DENY": true, "DBCC": true, "USE": true,
	}
	writeKeywords = map[string]bool{
		"INSERT": true, "UPDATE": true, "DELETE": true, "MERGE": true, "BULK": true,
		"CREATE": true, "ALTER": true, "DROP": true, "TRUNCATE": true, "GRANT": true,
		"REVOKE": true, "DENY": true, "EXEC": true, "EXECUTE": true, "SET": true,
		"BACKUP": true, "RESTORE": true, "DBCC": true, "KILL": true, "SHUTDOWN": true,
		"RECONFIGURE": true, "WRITETEXT": true, "UPDATETEXT": true, "ENABLE": true, "DISABLE": true,
	}
)

func isWordByte(b byte) bool {
	return b == '_' || b == '@' || b == '#' || b == '$' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// scanSQL strips comments (including nested /* ... */), string literals, and quoted/bracketed
// identifiers, returning uppercased keyword/word tokens plus multi-statement flag.
func scanSQL(sql string) (tokens []string, multi bool, lastSemi int) {
	lastSemi = -1
	i, n, seenSemi := 0, len(sql), false
	if strings.HasPrefix(sql, "\xef\xbb\xbf") {
		i = 3
	}
	for i < n {
		b := sql[i]
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '\f' || b == '\v' {
			i++
		} else if b == '-' && i+1 < n && sql[i+1] == '-' {
			for i += 2; i < n && sql[i] != '\n'; i++ {
			}
		} else if b == '/' && i+1 < n && sql[i+1] == '*' {
			// T-SQL supports nested /* /* ... */ */ block comments.
			depth := 1
			i += 2
			for i < n && depth > 0 {
				if b2 := sql[i]; b2 == '/' && i+1 < n && sql[i+1] == '*' {
					depth++
					i += 2
				} else if b2 == '*' && i+1 < n && sql[i+1] == '/' {
					depth--
					i += 2
				} else {
					i++
				}
			}
		} else if (b == 'N' || b == 'n') && i+1 < n && sql[i+1] == '\'' {
			multi = multi || seenSemi
			i += 2
			for i < n {
				if sql[i] == '\'' {
					if i+1 < n && sql[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
		} else if b == '\'' || b == '"' {
			multi = multi || seenSemi
			start := i
			for i++; i < n; i++ {
				if sql[i] == b {
					if i+1 < n && sql[i+1] == b {
						i++
						continue
					}
					i++
					break
				}
			}
			if b == '"' {
				tokens = append(tokens, sql[start:i])
			}
		} else if b == '[' {
			multi = multi || seenSemi
			start := i
			for i++; i < n; i++ {
				if sql[i] == ']' {
					if i+1 < n && sql[i+1] == ']' {
						i++
						continue
					}
					i++
					break
				}
			}
			tokens = append(tokens, sql[start:i])
		} else if b == ';' {
			seenSemi, lastSemi = true, i
			i++
		} else {
			multi = multi || seenSemi
			if b == '(' || b == ')' {
				tokens = append(tokens, sql[i:i+1])
				i++
			} else if isWordByte(b) {
				start := i
				for i < n && isWordByte(sql[i]) {
					i++
				}
				tokens = append(tokens, strings.ToUpper(sql[start:i]))
			} else {
				i++
			}
		}
	}
	return tokens, multi, lastSemi
}

func firstKeyword(sql string) string {
	tokens, _, _ := scanSQL(sql)
	for _, t := range tokens {
		if t != "(" {
			return t
		}
	}
	return ""
}

// isMutation returns true unless sql is provably a single read-only statement.
func isMutation(sql string) bool {
	tokens, multi, _ := scanSQL(sql)
	if multi || len(tokens) == 0 {
		return true
	}
	firstIdx, baseDepth := 0, 0
	for firstIdx < len(tokens) && tokens[firstIdx] == "(" {
		firstIdx++
		baseDepth++
	}
	if firstIdx >= len(tokens) || !readKeywords[tokens[firstIdx]] {
		return true
	}
	first := tokens[firstIdx]
	for i := firstIdx; i < len(tokens); i++ {
		w := tokens[i]
		if writeKeywords[w] {
			return true
		}
		if w == "FOR" && i+1 < len(tokens) && (tokens[i+1] == "UPDATE" || tokens[i+1] == "SHARE") {
			return true
		}
	}
	switch first {
	case "SELECT":
		// Block SELECT ... INTO new_table (creates a table in SQL Server).
		depth := baseDepth
		for _, w := range tokens[firstIdx+1:] {
			if w == "(" {
				depth++
			} else if w == ")" && depth > 0 {
				depth--
			} else if depth == baseDepth {
				if w == "FROM" {
					break
				}
				if w == "INTO" {
					return true
				}
			}
		}
	case "EXPLAIN":
		// EXPLAIN ANALYZE executes the query so it requires mutation confirmation.
		for _, w := range tokens[firstIdx+1:] {
			if w == "ANALYZE" || w == "ANALYSE" || w == "INTO" {
				return true
			}
		}
	}
	return false
}

func returnsRows(sql string) bool {
	switch firstKeyword(sql) {
	case "SELECT", "WITH", "EXPLAIN", "VALUES", "EXEC", "EXECUTE", "DBCC":
		return true
	}
	// DML with OUTPUT clause returns a result set in T-SQL.
	tokens, _, _ := scanSQL(sql)
	for _, t := range tokens {
		if t == "OUTPUT" {
			return true
		}
	}
	return false
}

func isDDL(sql string) bool { return ddlKeywords[firstKeyword(sql)] }

// transactionControl recognizes standalone COMMIT / ROLLBACK (including T-SQL TRAN).
func transactionControl(sql string) string {
	tokens, multi, _ := scanSQL(sql)
	if multi || len(tokens) == 0 {
		return ""
	}
	kind := ""
	switch tokens[0] {
	case "COMMIT":
		kind = "commit"
	case "ROLLBACK":
		kind = "rollback"
	default:
		return ""
	}
	for _, t := range tokens[1:] {
		if t != "WORK" && t != "TRANSACTION" && t != "TRAN" {
			return ""
		}
	}
	return kind
}

func isSQLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '\f' || b == '\v'
}

func startsSQLComment(s string) bool {
	return len(s) >= 2 && ((s[0] == '-' && s[1] == '-') || (s[0] == '/' && s[1] == '*'))
}

// skipLeadingTrivia skips a leading UTF-8 BOM, ASCII whitespace, -- line comments,
// and /* ... */ (including nested) block comments.
func skipLeadingTrivia(s string) string {
	i, n := 0, len(s)
	if strings.HasPrefix(s, "\xef\xbb\xbf") {
		i = 3
	}
	for i < n {
		b := s[i]
		if isSQLSpace(b) {
			i++
		} else if b == '-' && i+1 < n && s[i+1] == '-' {
			for i += 2; i < n && s[i] != '\n'; i++ {
			}
		} else if b == '/' && i+1 < n && s[i+1] == '*' {
			depth := 1
			i += 2
			for i < n && depth > 0 {
				if s[i] == '/' && i+1 < n && s[i+1] == '*' {
					depth++
					i += 2
				} else if s[i] == '*' && i+1 < n && s[i+1] == '/' {
					depth--
					i += 2
				} else {
					i++
				}
			}
		} else {
			break
		}
	}
	return s[i:]
}

// stripExplain strips a Docklet synthetic `EXPLAIN [ANALYZE|ANALYSE]` prefix so the driver can run
// T-SQL `SET SHOWPLAN_TEXT ON` (estimate) or `SET STATISTICS PROFILE ON` (actual) safely.
func stripExplain(sql string) (mode string, inner string) {
	trimmed := skipLeadingTrivia(sql)
	if len(trimmed) < len("EXPLAIN") || !strings.EqualFold(trimmed[:len("EXPLAIN")], "EXPLAIN") {
		return "", sql
	}
	rest := trimmed[len("EXPLAIN"):]
	if rest == "" || (!isSQLSpace(rest[0]) && !startsSQLComment(rest)) {
		return "", sql
	}
	rest = skipLeadingTrivia(rest)
	if rest == "" {
		return "", sql
	}
	if len(rest) >= len("ANALYZE") && (strings.EqualFold(rest[:len("ANALYZE")], "ANALYZE") || strings.EqualFold(rest[:len("ANALYSE")], "ANALYSE")) {
		after := rest[len("ANALYZE"):]
		if after != "" && (isSQLSpace(after[0]) || startsSQLComment(after)) {
			if innerSQL := strings.TrimSpace(skipLeadingTrivia(after)); innerSQL != "" {
				return "analyze", innerSQL
			}
			return "", sql
		}
	}
	return "estimate", strings.TrimSpace(rest)
}

func quoteIdent(name string) string {
	return "[" + strings.ReplaceAll(name, "]", "]]") + "]"
}
