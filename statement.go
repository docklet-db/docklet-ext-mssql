// T-SQL statement classification, transaction-control detection, and EXPLAIN wrapper parsing.
package main

import "strings"

type tokenKind uint8

const (
	tokWord tokenKind = iota
	tokIdent
	tokLiteral
	tokPunct
)

type sqlToken struct {
	kind tokenKind
	text string
}

var (
	readKeywords = map[string]bool{
		"SELECT": true, "WITH": true, "EXPLAIN": true, "VALUES": true,
	}
	ddlKeywords = map[string]bool{
		"CREATE": true, "ALTER": true, "DROP": true, "TRUNCATE": true,
		"GRANT": true, "REVOKE": true, "DENY": true, "DBCC": true, "USE": true,
	}
	nonTransactionalKeywords = map[string]bool{
		"BACKUP": true, "RESTORE": true, "RECONFIGURE": true, "KILL": true, "SHUTDOWN": true,
	}
	writeKeywords = map[string]bool{
		"INSERT": true, "UPDATE": true, "DELETE": true, "MERGE": true, "BULK": true,
		"CREATE": true, "ALTER": true, "DROP": true, "TRUNCATE": true, "GRANT": true,
		"REVOKE": true, "DENY": true, "EXEC": true, "EXECUTE": true, "USE": true,
		"RESTORE": true, "DBCC": true, "KILL": true, "SHUTDOWN": true,
		"RECONFIGURE": true, "WRITETEXT": true, "UPDATETEXT": true,
		// Semicolon-less T-SQL write/control batch statements:
		"COMMIT": true, "ROLLBACK": true, "BEGIN": true, "SAVE": true,
		"CHECKPOINT": true, "RECEIVE": true, "SEND": true, "WAITFOR": true,
		"OPEN": true, "CLOSE": true, "DEALLOCATE": true, "MOVE": true,
	}
	exprIntroducerKeywords = map[string]bool{
		"SELECT": true, "DISTINCT": true, "ALL": true, "FROM": true, "JOIN": true,
		"AS": true, "WHERE": true, "ON": true, "AND": true, "OR": true, "NOT": true,
		"BY": true, "HAVING": true, "WHEN": true, "THEN": true, "ELSE": true,
		"CASE": true, "IN": true, "IS": true, "LIKE": true, "BETWEEN": true,
		"INTO": true, "OVER": true, "PARTITION": true, "TOP": true, "WITH": true,
		"UNION": true, "EXCEPT": true, "INTERSECT": true,
	}
	clauseContinuationKeywords = map[string]bool{
		"FROM": true, "WHERE": true, "GROUP": true, "ORDER": true, "HAVING": true,
		"UNION": true, "EXCEPT": true, "INTERSECT": true, "JOIN": true,
		"INNER": true, "LEFT": true, "RIGHT": true, "FULL": true, "CROSS": true,
		"OUTER": true, "ON": true, "AS": true, "AND": true, "OR": true,
		"ASC": true, "DESC": true, "WHEN": true, "THEN": true, "ELSE": true,
		"END": true, "OPTION": true, "FOR": true, "OFFSET": true, "IS": true,
		"IN": true, "LIKE": true, "BETWEEN": true,
	}
	outputPrevRejectKeywords = map[string]bool{
		"INSERT": true, "INTO": true, "UPDATE": true, "DELETE": true, "MERGE": true,
		"FROM": true, "JOIN": true, "SET": true, "AS": true, "WHERE": true,
		"ON": true, "AND": true, "OR": true, "NOT": true, "WHEN": true,
		"THEN": true, "ELSE": true, "CASE": true, "USING": true, "VALUES": true,
		"SELECT": true,
	}
	outputNextRejectKeywords = map[string]bool{
		"SET": true, "FROM": true, "WHERE": true, "VALUES": true, "USING": true,
		"JOIN": true, "INNER": true, "LEFT": true, "RIGHT": true, "FULL": true,
		"CROSS": true, "ON": true, "AS": true, "AND": true, "OR": true,
		"IS": true, "IN": true, "LIKE": true, "BETWEEN": true, "WHEN": true,
		"THEN": true, "ELSE": true, "END": true, "INTO": true, "DEFAULT": true,
		"ORDER": true, "GROUP": true, "HAVING": true,
	}
)

func isWordByte(b byte) bool {
	return b >= 0x80 || b == '_' || b == '@' || b == '#' || b == '$' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isPunctByte(b byte) bool {
	switch b {
	case '(', ')', ',', '.', '=', '<', '>', '!', '+', '-', '*', '/', '%', '&', '|', '^', '~', ':':
		return true
	}
	return false
}

// scanTokens strips comments (including nested /* ... */) and tokenizes SQL into
// uppercased words, quoted/bracketed identifiers, string-literal placeholders, and
// punctuation tokens, plus a multi-statement flag.
func scanTokens(sql string) (tokens []sqlToken, multi bool, lastSemi int) {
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
			tokens = append(tokens, sqlToken{kind: tokLiteral})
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
				tokens = append(tokens, sqlToken{kind: tokIdent, text: sql[start:i]})
			} else {
				tokens = append(tokens, sqlToken{kind: tokLiteral})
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
			tokens = append(tokens, sqlToken{kind: tokIdent, text: sql[start:i]})
		} else if b == ';' {
			seenSemi, lastSemi = true, i
			i++
		} else {
			multi = multi || seenSemi
			if isPunctByte(b) {
				tokens = append(tokens, sqlToken{kind: tokPunct, text: sql[i : i+1]})
				i++
			} else if isWordByte(b) {
				start := i
				for i < n && isWordByte(sql[i]) {
					i++
				}
				tokens = append(tokens, sqlToken{kind: tokWord, text: strings.ToUpper(sql[start:i])})
			} else {
				i++
			}
		}
	}
	return tokens, multi, lastSemi
}

func firstKeyword(sql string) string {
	tokens, _, _ := scanTokens(sql)
	for _, t := range tokens {
		if t.kind == tokPunct && t.text == "(" {
			continue
		}
		if t.kind == tokWord {
			return t.text
		}
		return ""
	}
	return ""
}

func isStatementStartContext(tokens []sqlToken, idx int) bool {
	if idx == 0 {
		return true
	}
	prev := tokens[idx-1]
	if prev.kind == tokPunct && prev.text != ")" {
		return false
	}
	if prev.kind == tokWord && exprIntroducerKeywords[prev.text] {
		return false
	}
	if idx+1 >= len(tokens) {
		return false
	}
	next := tokens[idx+1]
	if next.kind == tokPunct {
		return false
	}
	if next.kind == tokWord && clauseContinuationKeywords[next.text] {
		return false
	}
	return true
}

func isBackupMutation(tokens []sqlToken, idx int) bool {
	if idx == 0 {
		return true
	}
	if tokens[idx-1].kind == tokPunct && tokens[idx-1].text == "." {
		return false
	}
	if idx+1 < len(tokens) && tokens[idx+1].kind == tokWord {
		switch tokens[idx+1].text {
		case "DATABASE", "LOG", "CERTIFICATE", "MASTER", "SERVICE", "SYMMETRIC":
			return true
		}
	}
	return isStatementStartContext(tokens, idx)
}

// isPaginationFetch returns true when FETCH at idx is part of a T-SQL
// `ORDER BY ... OFFSET <n> ROW[S] FETCH {FIRST|NEXT} <n> ROW[S] ONLY` clause.
func isPaginationFetch(tokens []sqlToken, idx int) bool {
	if idx < 3 || idx+2 >= len(tokens) {
		return false
	}
	prev := tokens[idx-1]
	if prev.kind != tokWord || (prev.text != "ROW" && prev.text != "ROWS") {
		return false
	}
	next := tokens[idx+1]
	if next.kind != tokWord || (next.text != "FIRST" && next.text != "NEXT") {
		return false
	}
	// Cursor FETCH uses `FETCH NEXT FROM cursor_name`.
	if tokens[idx+2].kind == tokWord && tokens[idx+2].text == "FROM" {
		return false
	}
	// Verify OFFSET preceded ROW[S] at the same paren depth within this query clause.
	depth := 0
	for j := idx - 2; j >= 0; j-- {
		tk := tokens[j]
		if tk.kind == tokPunct {
			if tk.text == ")" {
				depth++
			} else if tk.text == "(" {
				if depth == 0 {
					return false
				}
				depth--
			}
			continue
		}
		if depth == 0 && tk.kind == tokWord {
			switch tk.text {
			case "OFFSET":
				return true
			case "SELECT", "UNION", "EXCEPT", "INTERSECT", "FETCH":
				return false
			}
		}
	}
	return false
}

// hasSelectInto detects SELECT ... INTO <target> in standalone SELECT, WITH CTEs,
// EXPLAIN wrappers, or semicolon-less batches.
func hasSelectInto(tokens []sqlToken) bool {
	for i, t := range tokens {
		if t.kind != tokWord || t.text != "SELECT" {
			continue
		}
		depth := 0
		for j := i + 1; j < len(tokens); j++ {
			tk := tokens[j]
			if tk.kind == tokPunct {
				if tk.text == "(" {
					depth++
				} else if tk.text == ")" {
					if depth == 0 {
						break
					}
					depth--
				}
				continue
			}
			if depth == 0 && tk.kind == tokWord {
				switch tk.text {
				case "INTO":
					return true
				case "FROM", "UNION", "EXCEPT", "INTERSECT", "SELECT":
					j = len(tokens)
				}
			}
		}
	}
	return false
}

// isMutation returns true unless sql is provably a single read-only statement.
func isMutation(sql string) bool {
	tokens, multi, _ := scanTokens(sql)
	if multi || len(tokens) == 0 {
		return true
	}
	firstIdx := 0
	for firstIdx < len(tokens) && tokens[firstIdx].kind == tokPunct && tokens[firstIdx].text == "(" {
		firstIdx++
	}
	if firstIdx >= len(tokens) || tokens[firstIdx].kind != tokWord || !readKeywords[tokens[firstIdx].text] {
		return true
	}
	first := tokens[firstIdx].text
	for i := firstIdx; i < len(tokens); i++ {
		tk := tokens[i]
		if tk.kind != tokWord {
			continue
		}
		switch tk.text {
		case "ENABLE", "DISABLE":
			if i+1 < len(tokens) && tokens[i+1].kind == tokWord && tokens[i+1].text == "TRIGGER" {
				return true
			}
		case "SET":
			if isStatementStartContext(tokens, i) {
				return true
			}
		case "BACKUP":
			if isBackupMutation(tokens, i) {
				return true
			}
		case "FETCH":
			if !isPaginationFetch(tokens, i) {
				return true
			}
		case "FOR":
			if i+1 < len(tokens) && tokens[i+1].kind == tokWord && (tokens[i+1].text == "UPDATE" || tokens[i+1].text == "SHARE") {
				return true
			}
		default:
			if writeKeywords[tk.text] {
				return true
			}
		}
	}
	if hasSelectInto(tokens) {
		return true
	}
	if first == "EXPLAIN" && firstIdx+1 < len(tokens) && tokens[firstIdx+1].kind == tokWord {
		// EXPLAIN ANALYZE executes the query so it requires mutation confirmation.
		if tokens[firstIdx+1].text == "ANALYZE" || tokens[firstIdx+1].text == "ANALYSE" {
			return true
		}
	}
	return false
}

// hasOutputClause reports whether a DML statement (INSERT/UPDATE/DELETE/MERGE)
// contains a top-level T-SQL OUTPUT clause, ignoring column/table references
// such as `UPDATE t SET output = 1` or `DELETE FROM t WHERE output = 0`.
func hasOutputClause(tokens []sqlToken) bool {
	depth := 0
	for i, tk := range tokens {
		if tk.kind == tokPunct {
			if tk.text == "(" {
				depth++
			} else if tk.text == ")" && depth > 0 {
				depth--
			}
			continue
		}
		if depth != 0 || tk.kind != tokWord {
			continue
		}
		if tk.text == "WHERE" {
			return false
		}
		if tk.text != "OUTPUT" {
			continue
		}
		if i == 0 || i+1 >= len(tokens) {
			continue
		}
		prev := tokens[i-1]
		if prev.kind == tokPunct && prev.text != ")" {
			continue
		}
		if prev.kind == tokWord && outputPrevRejectKeywords[prev.text] {
			continue
		}
		next := tokens[i+1]
		if next.kind == tokPunct && next.text != "(" && next.text != "+" && next.text != "-" {
			continue
		}
		if next.kind == tokWord && outputNextRejectKeywords[next.text] {
			continue
		}
		return true
	}
	return false
}

func returnsRows(sql string) bool {
	first := firstKeyword(sql)
	switch first {
	case "SELECT", "WITH", "EXPLAIN", "VALUES", "EXEC", "EXECUTE", "DBCC":
		return true
	case "INSERT", "UPDATE", "DELETE", "MERGE":
		tokens, _, _ := scanTokens(sql)
		return hasOutputClause(tokens)
	}
	return false
}

func isDDL(sql string) bool              { return ddlKeywords[firstKeyword(sql)] }
func isNonTransactional(sql string) bool { return nonTransactionalKeywords[firstKeyword(sql)] }
func shouldBeginTx(sql string) bool {
	return isMutation(sql) && !isDDL(sql) && !isNonTransactional(sql)
}

// transactionControl recognizes standalone COMMIT / ROLLBACK (including T-SQL TRAN).
func transactionControl(sql string) string {
	tokens, multi, _ := scanTokens(sql)
	if multi || len(tokens) == 0 || tokens[0].kind != tokWord {
		return ""
	}
	kind := ""
	switch tokens[0].text {
	case "COMMIT":
		kind = "commit"
	case "ROLLBACK":
		kind = "rollback"
	default:
		return ""
	}
	for _, t := range tokens[1:] {
		if t.kind != tokWord || (t.text != "WORK" && t.text != "TRANSACTION" && t.text != "TRAN") {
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
