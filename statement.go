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
	k := firstKeyword(sql)
	if k == "SELECT" || k == "WITH" || k == "EXPLAIN" || k == "VALUES" {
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

// stripExplain strips a Docklet synthetic `EXPLAIN [ANALYZE]` prefix so the driver can run
// T-SQL `SET SHOWPLAN_TEXT ON` (estimate) or `SET STATISTICS PROFILE ON` (actual) safely.
func stripExplain(sql string) (mode string, inner string) {
	trimmed := strings.TrimSpace(sql)
	upper := strings.ToUpper(trimmed)
	if !strings.HasPrefix(upper, "EXPLAIN") {
		return "", sql
	}
	rest := trimmed[len("EXPLAIN"):]
	if rest == "" || (rest[0] != ' ' && rest[0] != '\t' && rest[0] != '\n' && rest[0] != '\r') {
		return "", sql
	}
	rest = strings.TrimSpace(rest)
	upperRest := strings.ToUpper(rest)
	if strings.HasPrefix(upperRest, "ANALYZE") {
		after := rest[len("ANALYZE"):]
		if after != "" && (after[0] == ' ' || after[0] == '\t' || after[0] == '\n' || after[0] == '\r') {
			return "analyze", strings.TrimSpace(after)
		}
	}
	return "estimate", rest
}

func quoteIdent(name string) string {
	return "[" + strings.ReplaceAll(name, "]", "]]") + "]"
}
