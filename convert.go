// SQL Server types, values, JSON serialization, and error mapping onto docklet-driver-api shapes.
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	mssql "github.com/microsoft/go-mssqldb"
)

var (
	byteTokBuf [256][4]byte
	byteTokLen [256]uint8
)

func init() {
	for i := range 256 {
		s := "," + strconv.Itoa(i)
		copy(byteTokBuf[i][:], s)
		byteTokLen[i] = uint8(len(s))
	}
}

type byteArray []byte

func (b byteArray) MarshalJSON() ([]byte, error) {
	return appendBytes(make([]byte, 0, len(b)*4+4), b), nil
}

func appendBytes(dst, b []byte) []byte {
	if len(b) == 0 {
		return append(dst, '[', ']')
	}
	need := len(b)*4 + 4
	if cap(dst)-len(dst) < need {
		grown := make([]byte, len(dst), max(cap(dst)*2, len(dst)+need))
		copy(grown, dst)
		dst = grown
	}
	pos := len(dst)
	buf := dst[:pos+need]
	buf[pos] = '['
	pos++
	first := byteTokBuf[b[0]]
	firstLen := int(byteTokLen[b[0]]) - 1
	buf[pos], buf[pos+1], buf[pos+2] = first[1], first[2], first[3]
	pos += firstLen
	for _, v := range b[1:] {
		tok := byteTokBuf[v]
		buf[pos], buf[pos+1], buf[pos+2], buf[pos+3] = tok[0], tok[1], tok[2], tok[3]
		pos += int(byteTokLen[v])
	}
	buf[pos] = ']'
	return buf[:pos+1]
}

func appendJSONString(dst []byte, s string) []byte {
	const hex = "0123456789abcdef"
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			if b >= 0x20 && b != '"' && b != '\\' {
				i++
				continue
			}
			dst = append(dst, s[start:i]...)
			switch b {
			case '"', '\\':
				dst = append(dst, '\\', b)
			case '\b':
				dst = append(dst, '\\', 'b')
			case '\f':
				dst = append(dst, '\\', 'f')
			case '\n':
				dst = append(dst, '\\', 'n')
			case '\r':
				dst = append(dst, '\\', 'r')
			case '\t':
				dst = append(dst, '\\', 't')
			default:
				dst = append(dst, '\\', 'u', '0', '0', hex[b>>4], hex[b&0x0f])
			}
			i++
			start = i
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && size == 1) || r == '\u2028' || r == '\u2029' {
			dst = append(dst, s[start:i]...)
			if r == '\u2028' {
				dst = append(dst, `\u2028`...)
			} else if r == '\u2029' {
				dst = append(dst, `\u2029`...)
			} else {
				dst = append(dst, `\ufffd`...)
			}
			i += size
			start = i
		} else {
			i += size
		}
	}
	return append(append(dst, s[start:]...), '"')
}

func nonFiniteText(f float64) string {
	if math.IsNaN(f) {
		return "NaN"
	}
	if math.IsInf(f, 1) {
		return "Infinity"
	}
	return "-Infinity"
}

func (v Value) appendJSON(dst []byte) []byte {
	switch v.Type {
	case "null":
		return append(dst, `{"type":"null"}`...)
	case "bool":
		if b, _ := v.Value.(bool); b {
			return append(dst, `{"type":"bool","value":true}`...)
		}
		return append(dst, `{"type":"bool","value":false}`...)
	case "int":
		n, ok := v.Value.(int64)
		if !ok {
			if i, ok2 := v.Value.(int); ok2 {
				n = int64(i)
			}
		}
		return append(strconv.AppendInt(append(dst, `{"type":"int","value":`...), n, 10), '}')
	case "float":
		f, _ := v.Value.(float64)
		if f32, ok := v.Value.(float32); ok {
			f = float64(f32)
		}
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return append(appendJSONString(append(dst, `{"type":"text","value":`...), nonFiniteText(f)), '}')
		}
		return append(strconv.AppendFloat(append(dst, `{"type":"float","value":`...), f, 'g', -1, 64), '}')
	case "text":
		s, _ := v.Value.(string)
		return append(appendJSONString(append(dst, `{"type":"text","value":`...), s), '}')
	case "bytes":
		dst = append(dst, `{"type":"bytes","value":`...)
		switch b := v.Value.(type) {
		case byteArray:
			dst = appendBytes(dst, b)
		case []byte:
			dst = appendBytes(dst, b)
		default:
			dst = append(dst, "[]"...)
		}
		return append(dst, '}')
	}
	return append(appendJSONString(append(dst, `{"type":`...), v.Type), '}')
}

func (v Value) MarshalJSON() ([]byte, error) { return v.appendJSON(make([]byte, 0, 32)), nil }

func (r QueryResult) appendJSON(dst []byte) []byte {
	dst = appendJSONString(append(dst, `{"queryId":`...), r.QueryID)
	dst = append(dst, `,"columns":[`...)
	for i, c := range r.Columns {
		if i > 0 {
			dst = append(dst, ',')
		}
		dst = appendJSONString(append(dst, `{"name":`...), c.Name)
		dst = append(appendJSONString(append(dst, `,"dataType":`...), c.DataType), '}')
	}
	dst = append(dst, `],"rows":[`...)
	for i, row := range r.Rows {
		if i > 0 {
			dst = append(dst, ',')
		}
		dst = append(dst, '[')
		for j, cell := range row {
			if j > 0 {
				dst = append(dst, ',')
			}
			dst = cell.appendJSON(dst)
		}
		dst = append(dst, ']')
	}
	dst = append(dst, `],"rowsAffected":`...)
	if r.RowsAffected == nil {
		dst = append(dst, "null"...)
	} else {
		dst = strconv.AppendInt(dst, *r.RowsAffected, 10)
	}
	dst = strconv.AppendBool(append(dst, `,"truncated":`...), r.Truncated)
	dst = strconv.AppendInt(append(dst, `,"elapsedMs":`...), r.ElapsedMs, 10)
	dst = strconv.AppendBool(append(dst, `,"inTransaction":`...), r.InTransaction)
	return append(dst, '}')
}

func (r QueryResult) MarshalJSON() ([]byte, error) {
	est := 128 + len(r.Columns)*48
	if len(r.Rows) > 0 {
		est += len(r.Rows) * max(1, len(r.Rows[0])) * 24
	}
	return r.appendJSON(make([]byte, 0, est)), nil
}

// redactSecrets strips user:pass@ credentials from sqlserver:// URLs and password= query args.
func redactSecrets(msg string) string {
	var b strings.Builder
	rest := msg
	for {
		i := strings.Index(rest, "://")
		if i < 0 {
			b.WriteString(rest)
			break
		}
		b.WriteString(rest[:i+3])
		after := rest[i+3:]
		end := strings.IndexAny(after, " \t\r\n")
		if end < 0 {
			end = len(after)
		}
		seg := after[:end]
		if at := strings.LastIndexByte(seg, '@'); at >= 0 {
			if colon := strings.IndexByte(seg[:at], ':'); colon >= 0 {
				b.WriteString(seg[:colon+1])
				b.WriteString("***")
				b.WriteString(seg[at:])
			} else {
				b.WriteString(seg)
			}
		} else {
			b.WriteString(seg)
		}
		rest = after[end:]
	}
	out := b.String()
	// Also scrub password=<value> fragments if present in DSN errors.
	lower := strings.ToLower(out)
	if idx := strings.Index(lower, "password="); idx >= 0 {
		var sb strings.Builder
		cur := 0
		for {
			rel := strings.Index(strings.ToLower(out[cur:]), "password=")
			if rel < 0 {
				sb.WriteString(out[cur:])
				break
			}
			pos := cur + rel + len("password=")
			sb.WriteString(out[cur:pos])
			sb.WriteString("***")
			stop := strings.IndexAny(out[pos:], ";& \t\r\n")
			if stop < 0 {
				break
			}
			cur = pos + stop
		}
		return sb.String()
	}
	return out
}

func mssqlErrNumber(err error) (int32, bool) {
	var me mssql.Error
	if errors.As(err, &me) {
		return me.Number, true
	}
	return 0, false
}

func isNonCredentialConnectErr(num int32) bool {
	switch num {
	case 4060, 40532, 40615, 18451, 18461, 18470, 18487, 18488, 18452:
		return true
	}
	return false
}

func connectError(err error) *DatabaseError {
	if de, ok := err.(*DatabaseError); ok {
		return de
	}
	var me mssql.Error
	if errors.As(err, &me) {
		chain := me.All
		if len(chain) == 0 {
			chain = []mssql.Error{me}
		}
		has18456 := false
		hasOtherErr := false
		for _, e := range chain {
			if isNonCredentialConnectErr(e.Number) || (e.Number != 0 && e.Number != 18456) {
				hasOtherErr = true
				break
			}
			if e.Number == 18456 {
				has18456 = true
			}
		}
		if has18456 && !hasOtherErr {
			return &DatabaseError{Code: "authenticationFailed"}
		}
	}
	return &DatabaseError{Code: "connectionFailed", Message: redactSecrets(err.Error())}
}

func queryErrorWithContext(err error, queryID, server, op string) *DatabaseError {
	if errors.Is(err, context.Canceled) {
		return &DatabaseError{Code: "cancelled", Query: queryID}
	}
	var state *string
	var stateStr string
	if num, ok := mssqlErrNumber(err); ok {
		stateStr = fmt.Sprintf("MSSQL-%d", num)
		state = &stateStr
	}
	msg := redactSecrets(err.Error())
	ctxParts := make([]string, 0, 3)
	if srv := strings.TrimSpace(server); srv != "" {
		ctxParts = append(ctxParts, "server: "+srv)
	}
	if stateStr != "" {
		ctxParts = append(ctxParts, stateStr)
	}
	if opName := strings.TrimSpace(op); opName != "" {
		ctxParts = append(ctxParts, "op: "+opName)
	}
	if len(ctxParts) > 0 && !strings.Contains(msg, "\n[server:") {
		msg += "\n[" + strings.Join(ctxParts, " | ") + "]"
	}
	return &DatabaseError{Code: "query", Message: msg, SQLState: state}
}

func queryError(err error, queryID string) *DatabaseError {
	return queryErrorWithContext(err, queryID, "", "")
}

// formatColumnType renders SQL Server sys.columns metadata into canonical T-SQL type names.
func formatColumnType(typeName string, maxLen, precision, scale int64) string {
	upper := strings.ToUpper(strings.TrimSpace(typeName))
	switch upper {
	case "NVARCHAR", "NCHAR":
		if maxLen < 0 {
			return upper + "(MAX)"
		}
		if maxLen > 0 {
			return fmt.Sprintf("%s(%d)", upper, maxLen/2)
		}
		return upper
	case "VARCHAR", "CHAR", "VARBINARY", "BINARY":
		if maxLen < 0 {
			return upper + "(MAX)"
		}
		if maxLen > 0 {
			return fmt.Sprintf("%s(%d)", upper, maxLen)
		}
		return upper
	case "DECIMAL", "NUMERIC":
		if precision > 0 {
			return fmt.Sprintf("%s(%d,%d)", upper, precision, scale)
		}
		return upper
	case "DATETIME2", "DATETIMEOFFSET", "TIME":
		if scale >= 0 && scale != 7 {
			return fmt.Sprintf("%s(%d)", upper, scale)
		}
		return upper
	default:
		return upper
	}
}

func resultType(c *sql.ColumnType) string {
	name := strings.ToUpper(strings.TrimSpace(c.DatabaseTypeName()))
	if name == "" {
		return "NVARCHAR"
	}
	switch name {
	case "DECIMAL", "NUMERIC":
		if p, s, ok := c.DecimalSize(); ok && p > 0 {
			return fmt.Sprintf("%s(%d,%d)", name, p, s)
		}
	case "NVARCHAR", "NCHAR", "VARCHAR", "CHAR", "VARBINARY", "BINARY":
		if l, ok := c.Length(); ok {
			if l < 0 || l > 8000 {
				return name + "(MAX)"
			}
			if l > 0 {
				return fmt.Sprintf("%s(%d)", name, l)
			}
		}
	}
	return name
}

type columnMeta struct {
	upperType string
	isDecimal bool
	isVariant bool
	isUUID    bool
	isDate    bool
	isTime    bool
}

func newColumnMeta(c *sql.ColumnType) columnMeta {
	u := strings.ToUpper(strings.TrimSpace(c.DatabaseTypeName()))
	base := u
	if idx := strings.IndexByte(base, '('); idx >= 0 {
		base = strings.TrimSpace(base[:idx])
	}
	return columnMeta{
		upperType: base,
		isDecimal: base == "DECIMAL" || base == "NUMERIC" || base == "MONEY" || base == "SMALLMONEY",
		isVariant: base == "SQL_VARIANT",
		isUUID:    base == "UNIQUEIDENTIFIER",
		isDate:    base == "DATE",
		isTime:    base == "TIME",
	}
}

func isDecimalASCII(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	i := 0
	if b[0] == '-' || b[0] == '+' {
		i++
		if i >= len(b) {
			return false
		}
	}
	digitsBefore := 0
	for i < len(b) && b[i] >= '0' && b[i] <= '9' {
		digitsBefore++
		i++
	}
	if digitsBefore == 0 {
		return false
	}
	if i == len(b) {
		return true
	}
	if b[i] != '.' {
		return false
	}
	i++
	digitsAfter := 0
	for i < len(b) && b[i] >= '0' && b[i] <= '9' {
		digitsAfter++
		i++
	}
	return digitsAfter > 0 && i == len(b)
}

func formatTimeValue(t time.Time, meta columnMeta) string {
	if meta.isDate {
		return t.Format("2006-01-02")
	}
	if meta.isTime {
		if t.Nanosecond() == 0 {
			return t.Format("15:04:05")
		}
		return strings.TrimRight(strings.TrimRight(t.Format("15:04:05.9999999"), "0"), ".")
	}
	if meta.upperType == "DATETIMEOFFSET" {
		return t.Format(time.RFC3339Nano)
	}
	if meta.isVariant {
		if _, offset := t.Zone(); offset != 0 {
			return t.Format(time.RFC3339Nano)
		}
	}
	if t.Nanosecond() == 0 {
		return t.Format("2006-01-02 15:04:05")
	}
	return strings.TrimRight(strings.TrimRight(t.Format("2006-01-02 15:04:05.9999999"), "0"), ".")
}

func cellWithMeta(v any, meta columnMeta) Value {
	if v == nil {
		return Value{Type: "null"}
	}
	switch x := v.(type) {
	case bool:
		return Value{Type: "bool", Value: x}
	case int64:
		return Value{Type: "int", Value: x}
	case int32:
		return Value{Type: "int", Value: int64(x)}
	case int16:
		return Value{Type: "int", Value: int64(x)}
	case int8:
		return Value{Type: "int", Value: int64(x)}
	case uint8:
		return Value{Type: "int", Value: int64(x)}
	case int:
		return Value{Type: "int", Value: int64(x)}
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return Value{Type: "text", Value: nonFiniteText(x)}
		}
		return Value{Type: "float", Value: x}
	case float32:
		f := float64(x)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return Value{Type: "text", Value: nonFiniteText(f)}
		}
		return Value{Type: "float", Value: f}
	case string:
		return Value{Type: "text", Value: x}
	case time.Time:
		return Value{Type: "text", Value: formatTimeValue(x, meta)}
	case mssql.UniqueIdentifier:
		return Value{Type: "text", Value: x.String()}
	case []byte:
		if meta.isUUID && len(x) == 16 {
			var uid mssql.UniqueIdentifier
			if err := uid.Scan(x); err == nil {
				return Value{Type: "text", Value: uid.String()}
			}
		}
		if meta.isDecimal {
			return Value{Type: "text", Value: string(x)}
		}
		if meta.isVariant && isDecimalASCII(x) {
			return Value{Type: "text", Value: string(x)}
		}
		cp := make(byteArray, len(x))
		copy(cp, x)
		return Value{Type: "bytes", Value: cp}
	default:
		return Value{Type: "text", Value: fmt.Sprint(x)}
	}
}
