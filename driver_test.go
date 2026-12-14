package main

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/rand"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mssql "github.com/microsoft/go-mssqldb"
)

func TestManifestMatchesConstants(t *testing.T) {
	raw, err := os.ReadFile("manifest.json")
	if err != nil {
		t.Fatalf("read manifest.json: %v", err)
	}
	var m struct {
		ID         string `json:"id"`
		Kind       string `json:"kind"`
		Version    string `json:"version"`
		APIVersion string `json:"apiVersion"`
		Executable string `json:"executable"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("parse manifest.json: %v", err)
	}
	if m.ID != "mssql" || m.Kind != "mssql" {
		t.Fatalf("unexpected id/kind: %+v", m)
	}
	if m.Version != DriverVersion {
		t.Fatalf("manifest version %q != DriverVersion %q", m.Version, DriverVersion)
	}
	if m.APIVersion != APIVersion {
		t.Fatalf("manifest apiVersion %q != APIVersion %q", m.APIVersion, APIVersion)
	}
	if m.Executable != "docklet-driver-mssql" {
		t.Fatalf("unexpected executable %q", m.Executable)
	}
}

func TestConnectURLValidationAndFormatting(t *testing.T) {
	pw := "p@ss:w/rd"
	base := ConnectionConfig{Kind: "mssql", Host: "db.local", Port: 1433, Database: "app", User: "sa", SSLMode: "prefer"}
	u, err := connectURL(base, &pw)
	if err != nil {
		t.Fatalf("valid config failed: %v", err)
	}
	if !strings.HasPrefix(u, "sqlserver://sa:") || !strings.Contains(u, "@db.local:1433?") {
		t.Fatalf("unexpected url: %s", u)
	}
	if !strings.Contains(u, "database=app") || !strings.Contains(u, "encrypt=true") || !strings.Contains(u, "TrustServerCertificate=true") {
		t.Fatalf("missing expected query params in %s", u)
	}

	// Named instance host\SQLEXPRESS
	named := base
	named.Host = `sqlsrv\SQLEXPRESS`
	named.SSLMode = "disable"
	u2, err := connectURL(named, &pw)
	if err != nil {
		t.Fatalf("named instance failed: %v", err)
	}
	if !strings.Contains(u2, "@sqlsrv:1433/SQLEXPRESS?") || !strings.Contains(u2, "encrypt=disable") {
		t.Fatalf("unexpected named instance url: %s", u2)
	}

	// Invalid configs
	cases := []struct {
		name string
		cfg  ConnectionConfig
		pw   *string
	}{
		{"wrong kind", ConnectionConfig{Kind: "oracle", Host: "h", Port: 1433, User: "sa"}, &pw},
		{"empty host", ConnectionConfig{Kind: "mssql", Host: " ", Port: 1433, User: "sa"}, &pw},
		{"bad port", ConnectionConfig{Kind: "mssql", Host: "h", Port: 0, User: "sa"}, &pw},
		{"empty user", ConnectionConfig{Kind: "mssql", Host: "h", Port: 1433, User: ""}, &pw},
		{"nil password", base, nil},
		{"bad sslMode", ConnectionConfig{Kind: "mssql", Host: "h", Port: 1433, User: "sa", SSLMode: "bogus"}, &pw},
	}
	for _, tc := range cases {
		if _, err := connectURL(tc.cfg, tc.pw); err == nil {
			t.Errorf("case %q: expected error, got nil", tc.name)
		}
	}
}

func TestStatementClassificationAndGuard(t *testing.T) {
	reads := []string{
		"SELECT 1",
		"  -- leading comment\nSELECT * FROM [dbo].[users]",
		"SELECT [INTO], [DELETE], [EXEC] FROM [dbo].[orders]",
		"/* outer /* nested */ still comment */ SELECT 1",
		"\xef\xbb\xbfSELECT N'DROP TABLE x; DELETE FROM y' AS msg",
		"WITH cte AS (SELECT id FROM [dbo].[t]) SELECT * FROM cte",
		"(SELECT 1)",
		"EXPLAIN SELECT * FROM [dbo].[users]",
	}
	for _, sql := range reads {
		if isMutation(sql) {
			t.Errorf("expected Read, got Mutation for: %s", sql)
		}
	}

	mutations := []string{
		"",
		"-- only comment",
		"INSERT INTO t VALUES (1)",
		"UPDATE t SET a = 1",
		"DELETE FROM t",
		"MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE",
		"TRUNCATE TABLE t",
		"DROP TABLE t",
		"CREATE TABLE t (id INT)",
		"ALTER TABLE t ADD c INT",
		"EXEC sp_executesql N'DROP TABLE t'",
		"EXECUTE dbo.my_proc",
		"BULK INSERT t FROM '/tmp/x'",
		"SELECT * INTO backup_t FROM t",
		"SELECT 1; DROP TABLE users",
		"/* /* */ SELECT */ DROP TABLE users",
		"WITH d AS (DELETE FROM users) SELECT * FROM d",
		"EXPLAIN ANALYZE SELECT * FROM users",
		"EXPLAIN ANALYSE SELECT * FROM users",
		"SELECT * FROM users FOR UPDATE",
		"DBCC CHECKDB",
	}
	for _, sql := range mutations {
		if !isMutation(sql) {
			t.Errorf("expected Mutation, got Read for: %s", sql)
		}
	}

	// Deterministic fuzzing: semicolon-smuggled mutations are NEVER classified as Read.
	rng := rand.New(rand.NewSource(42))
	smuggled := []string{"DROP TABLE x", "DELETE FROM x", "EXEC sp_who", "UPDATE x SET a=1"}
	for range 500 {
		payload := smuggled[rng.Intn(len(smuggled))]
		q := "SELECT " + strings.Repeat(" ", rng.Intn(4)) + "1 ; " + payload
		if !isMutation(q) {
			t.Fatalf("smuggled mutation bypassed guard: %s", q)
		}
	}
}

func TestTransactionControlAndExplainStrip(t *testing.T) {
	if got := transactionControl("COMMIT;"); got != "commit" {
		t.Fatalf("expected commit, got %q", got)
	}
	if got := transactionControl("/* c */ COMMIT TRAN"); got != "commit" {
		t.Fatalf("expected commit for COMMIT TRAN, got %q", got)
	}
	if got := transactionControl("ROLLBACK TRANSACTION;"); got != "rollback" {
		t.Fatalf("expected rollback, got %q", got)
	}
	if got := transactionControl("ROLLBACK TRAN sp1"); got != "" {
		t.Fatalf("savepoint rollback must not match full tx control, got %q", got)
	}
	if got := transactionControl("COMMIT; SELECT 1"); got != "" {
		t.Fatalf("multi-statement commit must not match, got %q", got)
	}

	mode, inner := stripExplain("  EXPLAIN   SELECT * FROM dbo.t ")
	if mode != "estimate" || inner != "SELECT * FROM dbo.t" {
		t.Fatalf("stripExplain estimate mismatch: mode=%q inner=%q", mode, inner)
	}
	mode, inner = stripExplain("explain analyze select 1")
	if mode != "analyze" || inner != "select 1" {
		t.Fatalf("stripExplain analyze mismatch: mode=%q inner=%q", mode, inner)
	}
	mode, inner = stripExplain("SELECT 1")
	if mode != "" || inner != "SELECT 1" {
		t.Fatalf("stripExplain non-explain mismatch: mode=%q inner=%q", mode, inner)
	}

	// Leading BOM, line comments, nested block comments, and ANALYSE spelling
	explainCases := []struct {
		name      string
		input     string
		wantMode  string
		wantInner string
	}{
		{"bom estimate", "\xef\xbb\xbfEXPLAIN SELECT 1", "estimate", "SELECT 1"},
		{"line comment estimate", "-- explain header\nEXPLAIN SELECT * FROM dbo.t", "estimate", "SELECT * FROM dbo.t"},
		{"block comment estimate", "/* outer /* nested */ comment */ EXPLAIN SELECT 1", "estimate", "SELECT 1"},
		{"bom and comments analyze", "\xef\xbb\xbf  -- line\n/* block */\n  EXPLAIN ANALYZE SELECT 1", "analyze", "SELECT 1"},
		{"analyse spelling", "/* c */ explain analyse select 1", "analyze", "select 1"},
		{"comment between explain and analyze", "EXPLAIN /* c */ ANALYSE -- c2\n SELECT 1", "analyze", "SELECT 1"},
		{"comment directly after explain", "EXPLAIN/*c*/SELECT 1", "estimate", "SELECT 1"},
		{"word boundary reject", "EXPLAINED SELECT 1", "", "EXPLAINED SELECT 1"},
		{"analyze word boundary", "EXPLAIN ANALYZER SELECT 1", "estimate", "ANALYZER SELECT 1"},
		{"empty after explain", "EXPLAIN   -- nothing", "", "EXPLAIN   -- nothing"},
		{"empty after explain analyze", "EXPLAIN ANALYZE   ", "", "EXPLAIN ANALYZE   "},
		{"unclosed block comment", "/* unclosed EXPLAIN SELECT 1", "", "/* unclosed EXPLAIN SELECT 1"},
	}
	for _, tc := range explainCases {
		m, in := stripExplain(tc.input)
		if m != tc.wantMode || in != tc.wantInner {
			t.Errorf("%s: stripExplain(%q) = (%q, %q), want (%q, %q)", tc.name, tc.input, m, in, tc.wantMode, tc.wantInner)
		}
	}
}

func TestReturnsRowsAndExecDBCC(t *testing.T) {
	rowReturning := []string{
		"SELECT 1",
		"WITH cte AS (SELECT 1 AS a) SELECT * FROM cte",
		"EXPLAIN SELECT 1",
		"VALUES (1)",
		"EXEC sp_who2",
		"EXECUTE dbo.my_proc @id = 1",
		"  -- run proc\nEXEC sp_help",
		"DBCC CHECKDB",
		"DBCC SHOW_STATISTICS('dbo.users', 'IX_users')",
		"INSERT INTO dbo.t OUTPUT INSERTED.id VALUES (1)",
	}
	for _, q := range rowReturning {
		if !returnsRows(q) {
			t.Errorf("returnsRows(%q) = false, want true", q)
		}
	}

	nonRowReturning := []string{
		"INSERT INTO dbo.t VALUES (1)",
		"UPDATE dbo.t SET a = 1",
		"DELETE FROM dbo.t WHERE id = 1",
		"CREATE TABLE dbo.t (id INT)",
		"DROP TABLE dbo.t",
	}
	for _, q := range nonRowReturning {
		if returnsRows(q) {
			t.Errorf("returnsRows(%q) = true, want false", q)
		}
	}
}

func TestTypeFormattingAndDefaultParens(t *testing.T) {
	if got := formatColumnType("nvarchar", 100, 0, 0); got != "NVARCHAR(50)" {
		t.Fatalf("nvarchar(100 bytes) -> %q, want NVARCHAR(50)", got)
	}
	if got := formatColumnType("nvarchar", -1, 0, 0); got != "NVARCHAR(MAX)" {
		t.Fatalf("nvarchar(-1) -> %q", got)
	}
	if got := formatColumnType("varchar", 255, 0, 0); got != "VARCHAR(255)" {
		t.Fatalf("varchar(255) -> %q", got)
	}
	if got := formatColumnType("decimal", 9, 18, 2); got != "DECIMAL(18,2)" {
		t.Fatalf("decimal -> %q", got)
	}
	if got := formatColumnType("datetime2", 8, 27, 3); got != "DATETIME2(3)" {
		t.Fatalf("datetime2(3) -> %q", got)
	}
	if got := formatColumnType("datetime2", 8, 27, 7); got != "DATETIME2" {
		t.Fatalf("datetime2(7) -> %q", got)
	}

	if got := trimDefaultParens("((0))"); got != "0" {
		t.Fatalf("trimDefaultParens ((0)) -> %q", got)
	}
	if got := trimDefaultParens("(getdate())"); got != "getdate()" {
		t.Fatalf("trimDefaultParens (getdate()) -> %q", got)
	}
	if got := trimDefaultParens("((1)+(2))"); got != "(1)+(2)" {
		t.Fatalf("trimDefaultParens ((1)+(2)) -> %q", got)
	}
	if got := quoteIdent("my]col"); got != "[my]]col]" {
		t.Fatalf("quoteIdent -> %q", got)
	}
}

func TestValueEncodingAndJSONSafety(t *testing.T) {
	// UniqueIdentifier: TDS mixed-endian bytes -> canonical RFC 4122 UUID string
	uidBytes := []byte{
		0x67, 0x45, 0x23, 0x01, // Data1 little-endian -> 01234567
		0xAB, 0x89, // Data2 little-endian -> 89AB
		0xEF, 0xCD, // Data3 little-endian -> CDEF
		0x01, 0x23, // Data4[0:2] big-endian -> 0123
		0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, // Data4[2:8] big-endian -> 456789ABCDEF
	}
	origBytes := append([]byte(nil), uidBytes...)
	var expectedUID mssql.UniqueIdentifier
	if err := expectedUID.Scan(uidBytes); err != nil {
		t.Fatalf("UniqueIdentifier.Scan failed: %v", err)
	}
	const wantUUID = "01234567-89AB-CDEF-0123-456789ABCDEF"
	if !strings.EqualFold(expectedUID.String(), wantUUID) {
		t.Fatalf("unexpected go-mssqldb UniqueIdentifier.String(): got %q, want %q", expectedUID.String(), wantUUID)
	}
	gotUID := cellWithMeta(uidBytes, columnMeta{isUUID: true})
	if gotUID.Type != "text" || gotUID.Value != expectedUID.String() || !strings.EqualFold(gotUID.Value.(string), wantUUID) {
		t.Fatalf("UUID encoding failed: got %+v, want %q", gotUID, wantUUID)
	}
	if !bytes.Equal(uidBytes, origBytes) {
		t.Fatalf("UUID conversion mutated input slice: got %x, want %x", uidBytes, origBytes)
	}
	// Direct mssql.UniqueIdentifier value path
	gotDirectUID := cellWithMeta(expectedUID, columnMeta{isUUID: true})
	if gotDirectUID.Type != "text" || !strings.EqualFold(gotDirectUID.Value.(string), wantUUID) {
		t.Fatalf("direct UniqueIdentifier encoding failed: %+v", gotDirectUID)
	}
	// Non-16-byte slice with isUUID should fall back to bytes
	shortUID := cellWithMeta([]byte{1, 2, 3}, columnMeta{isUUID: true})
	if shortUID.Type != "bytes" {
		t.Fatalf("non-16-byte UUID fallback failed: %+v", shortUID)
	}

	// Decimal []byte -> exact text
	dec := cellWithMeta([]byte("12345.6789"), columnMeta{isDecimal: true})
	if dec.Type != "text" || dec.Value != "12345.6789" {
		t.Fatalf("decimal encoding failed: %+v", dec)
	}

	// Non-finite floats serialize as valid JSON text without error
	for _, f := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		v := cellWithMeta(f, columnMeta{})
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal non-finite failed: %v", err)
		}
		var back map[string]any
		if err := json.Unmarshal(raw, &back); err != nil {
			t.Fatalf("invalid JSON for non-finite: %s", raw)
		}
		if back["type"] != "text" {
			t.Fatalf("expected text fallback, got %v", back)
		}
	}

	// Date/Time formatting
	dt := time.Date(2026, 12, 12, 9, 30, 45, 0, time.UTC)
	if v := cellWithMeta(dt, columnMeta{isDate: true}); v.Value != "2026-12-12" {
		t.Fatalf("DATE formatting -> %+v", v)
	}
	if v := cellWithMeta(dt, columnMeta{upperType: "DATETIME2"}); v.Value != "2026-12-12 09:30:45" {
		t.Fatalf("DATETIME2 formatting -> %+v", v)
	}
}

func TestRedactSecrets(t *testing.T) {
	secret := "MyTopSecret!99"
	for _, msg := range []string{
		"dial sqlserver://sa:" + secret + "@127.0.0.1:1433?database=app failed",
		"dsn error: server=127.0.0.1;user id=sa;password=" + secret + ";database=master",
	} {
		redacted := redactSecrets(msg)
		if strings.Contains(redacted, secret) {
			t.Fatalf("secret leaked in redacted message: %q", redacted)
		}
		if !strings.Contains(redacted, "***") {
			t.Fatalf("expected *** marker in %q", redacted)
		}
	}
}

func TestProtocolRoundtrip(t *testing.T) {
	input := strings.Join([]string{
		`{"id":1,"op":"hello"}`,
		`{"id":2,"op":"check"}`,
		`{"id":3,"op":"executeQuery","connection":"missing","request":{"queryId":"q1","sql":"DELETE FROM t","maxRows":10,"allowMutation":false}}`,
		`{"id":4,"op":"listSchemas","connection":"missing"}`,
		`{"id":5,"op":"bogusOp"}`,
		`not-json`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := Serve(NewMssqlDriver(), DriverVersion, strings.NewReader(input), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	byID := map[uint64]map[string]any{}
	badCount := 0
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var frame map[string]any
		if err := json.Unmarshal([]byte(line), &frame); err != nil {
			t.Fatalf("invalid output JSON %q: %v", line, err)
		}
		id := uint64(frame["id"].(float64))
		if id == 0 {
			badCount++
		} else {
			byID[id] = frame
		}
	}
	if badCount != 1 {
		t.Fatalf("expected 1 bad-request frame with id=0, got %d", badCount)
	}
	hello := byID[1]["ok"].(map[string]any)
	if hello["kind"] != "mssql" || hello["apiVersion"] != APIVersion || hello["driverVersion"] != DriverVersion {
		t.Fatalf("unexpected hello: %+v", hello)
	}
	if !strings.Contains(byID[2]["ok"].(string), "go-mssqldb") {
		t.Fatalf("unexpected check: %+v", byID[2])
	}
	if byID[3]["error"].(map[string]any)["code"] != "mutationNotConfirmed" {
		t.Fatalf("expected mutationNotConfirmed, got %+v", byID[3])
	}
	if byID[4]["error"].(map[string]any)["code"] != "unknownConnection" {
		t.Fatalf("expected unknownConnection, got %+v", byID[4])
	}
	if byID[5]["error"].(map[string]any)["code"] != "unsupported" {
		t.Fatalf("expected unsupported, got %+v", byID[5])
	}
}

// --- Lightweight in-memory database/sql/driver stub for query/result-set/metadata regression tests ---

type fakeCol struct {
	name      string
	dbType    string
	length    int64
	hasLength bool
	precision int64
	scale     int64
	hasDec    bool
}

type fakeResultSet struct {
	cols []fakeCol
	rows [][]driver.Value
}

type fakeHandler struct {
	mu      sync.Mutex
	queries []string
	execs   []string
	onQuery func(query string, args []driver.NamedValue) ([]fakeResultSet, error)
	onExec  func(query string, args []driver.NamedValue) (int64, error)
}

func (h *fakeHandler) recordQuery(q string) {
	h.mu.Lock()
	h.queries = append(h.queries, q)
	h.mu.Unlock()
}

func (h *fakeHandler) recordExec(q string) {
	h.mu.Lock()
	h.execs = append(h.execs, q)
	h.mu.Unlock()
}

var (
	fakeRegisterOnce sync.Once
	fakeRegistryMu   sync.Mutex
	fakeRegistry     = map[string]*fakeHandler{}
	fakeSeq          atomic.Uint64
)

type fakeSQLDriver struct{}

func (fakeSQLDriver) Open(name string) (driver.Conn, error) {
	fakeRegistryMu.Lock()
	h := fakeRegistry[name]
	fakeRegistryMu.Unlock()
	if h == nil {
		return nil, fmt.Errorf("missing fake handler %q", name)
	}
	return &fakeConn{h: h}, nil
}

type fakeConn struct{ h *fakeHandler }

func (c *fakeConn) Prepare(string) (driver.Stmt, error) {
	return nil, fmt.Errorf("prepare unsupported")
}
func (c *fakeConn) Close() error              { return nil }
func (c *fakeConn) Begin() (driver.Tx, error) { return fakeTx{}, nil }
func (c *fakeConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return fakeTx{}, nil
}

type fakeTx struct{}

func (fakeTx) Commit() error   { return nil }
func (fakeTx) Rollback() error { return nil }

func (c *fakeConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.h.recordQuery(query)
	if c.h.onQuery == nil {
		return &fakeRows{}, nil
	}
	sets, err := c.h.onQuery(query, args)
	if err != nil {
		return nil, err
	}
	return &fakeRows{sets: sets}, nil
}

func (c *fakeConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.h.recordExec(query)
	if c.h.onExec == nil {
		return driver.RowsAffected(0), nil
	}
	n, err := c.h.onExec(query, args)
	if err != nil {
		return nil, err
	}
	return driver.RowsAffected(n), nil
}

// fakeRows intentionally mirrors go-mssqldb's Rows contract: nextSetReady only becomes
// true once Next() drains the current result set to io.EOF.
type fakeRows struct {
	sets         []fakeResultSet
	setIdx       int
	rowIdx       int
	nextSetReady bool
}

func (r *fakeRows) cur() fakeResultSet {
	if r.setIdx >= len(r.sets) {
		return fakeResultSet{}
	}
	return r.sets[r.setIdx]
}

func (r *fakeRows) Columns() []string {
	c := r.cur().cols
	out := make([]string, len(c))
	for i, col := range c {
		out[i] = col.name
	}
	return out
}

func (r *fakeRows) Close() error { return nil }

func (r *fakeRows) Next(dest []driver.Value) error {
	rs := r.cur()
	if r.rowIdx >= len(rs.rows) {
		if r.setIdx+1 < len(r.sets) {
			r.nextSetReady = true
		}
		return io.EOF
	}
	copy(dest, rs.rows[r.rowIdx])
	r.rowIdx++
	return nil
}

func (r *fakeRows) HasNextResultSet() bool {
	return r.nextSetReady
}

func (r *fakeRows) NextResultSet() error {
	if !r.nextSetReady {
		return io.EOF
	}
	r.setIdx++
	r.rowIdx = 0
	r.nextSetReady = false
	if r.setIdx >= len(r.sets) {
		return io.EOF
	}
	return nil
}

func (r *fakeRows) ColumnTypeDatabaseTypeName(index int) string {
	return r.cur().cols[index].dbType
}

func (r *fakeRows) ColumnTypeLength(index int) (int64, bool) {
	c := r.cur().cols[index]
	return c.length, c.hasLength
}

func (r *fakeRows) ColumnTypePrecisionScale(index int) (int64, int64, bool) {
	c := r.cur().cols[index]
	return c.precision, c.scale, c.hasDec
}

func (r *fakeRows) ColumnTypeScanType(int) reflect.Type {
	return reflect.TypeOf((*any)(nil)).Elem()
}

func newFakeSession(t *testing.T, h *fakeHandler) (*MssqlDriver, string, *session) {
	t.Helper()
	fakeRegisterOnce.Do(func() {
		sql.Register("fake_mssql_test", fakeSQLDriver{})
	})
	dsn := fmt.Sprintf("fake-%d", fakeSeq.Add(1))
	fakeRegistryMu.Lock()
	fakeRegistry[dsn] = h
	fakeRegistryMu.Unlock()
	t.Cleanup(func() {
		fakeRegistryMu.Lock()
		delete(fakeRegistry, dsn)
		fakeRegistryMu.Unlock()
	})
	db, err := sql.Open("fake_mssql_test", dsn)
	if err != nil {
		t.Fatalf("sql.Open fake: %v", err)
	}
	conn, err := db.Conn(context.Background())
	if err != nil {
		db.Close()
		t.Fatalf("db.Conn fake: %v", err)
	}
	s := &session{db: db, conn: conn, user: "sa", database: "app", autoCommit: true}
	t.Cleanup(func() { _ = s.close() })
	d := NewMssqlDriver()
	d.sessions["c1"] = s
	return d, "c1", s
}

func TestResultTypeLengthFormatting(t *testing.T) {
	h := &fakeHandler{
		onQuery: func(string, []driver.NamedValue) ([]fakeResultSet, error) {
			return []fakeResultSet{{
				cols: []fakeCol{
					{name: "nvmax", dbType: "NVARCHAR", length: 1073741822, hasLength: true},
					{name: "nv4000", dbType: "NVARCHAR", length: 4000, hasLength: true},
					{name: "nvneg", dbType: "NVARCHAR", length: -1, hasLength: true},
					{name: "vmax", dbType: "VARCHAR", length: 2147483645, hasLength: true},
					{name: "v8000", dbType: "VARCHAR", length: 8000, hasLength: true},
					{name: "v8001", dbType: "VARCHAR", length: 8001, hasLength: true},
					{name: "vbmax", dbType: "VARBINARY", length: 2147483645, hasLength: true},
					{name: "dec", dbType: "DECIMAL", precision: 18, scale: 2, hasDec: true},
					{name: "i", dbType: "INT"},
				},
			}}, nil
		},
	}
	_, _, s := newFakeSession(t, h)
	res, err := runQuery(context.Background(), s, QueryRequest{QueryID: "q1", SQL: "SELECT 1", MaxRows: 10})
	if err != nil {
		t.Fatalf("runQuery failed: %v", err)
	}
	want := []string{
		"NVARCHAR(MAX)",
		"NVARCHAR(4000)",
		"NVARCHAR(MAX)",
		"VARCHAR(MAX)",
		"VARCHAR(8000)",
		"VARCHAR(MAX)",
		"VARBINARY(MAX)",
		"DECIMAL(18,2)",
		"INT",
	}
	if len(res.Columns) != len(want) {
		t.Fatalf("got %d columns, want %d", len(res.Columns), len(want))
	}
	for i, w := range want {
		if res.Columns[i].DataType != w {
			t.Errorf("col %q: DataType = %q, want %q", res.Columns[i].Name, res.Columns[i].DataType, w)
		}
	}
}

func TestExplainShowplanAndStatisticsProfile(t *testing.T) {
	t.Run("SHOWPLAN_TEXT selects RS2 plan tree", func(t *testing.T) {
		h := &fakeHandler{
			onQuery: func(query string, _ []driver.NamedValue) ([]fakeResultSet, error) {
				if query != "SELECT * FROM dbo.users" {
					t.Errorf("unexpected inner SQL: %q", query)
				}
				return []fakeResultSet{
					{
						cols: []fakeCol{{name: "StmtText", dbType: "NVARCHAR", length: 4000, hasLength: true}},
						rows: [][]driver.Value{{"SELECT * FROM dbo.users"}},
					},
					{
						cols: []fakeCol{{name: "StmtText", dbType: "NVARCHAR", length: 4000, hasLength: true}},
						rows: [][]driver.Value{{"  |--Clustered Index Scan(OBJECT:([dbo].[users].[PK_users]))"}},
					},
				}, nil
			},
		}
		_, _, s := newFakeSession(t, h)
		res, err := runQuery(context.Background(), s, QueryRequest{
			QueryID: "q-plan",
			SQL:     "\xef\xbb\xbf-- plan me\nEXPLAIN SELECT * FROM dbo.users",
			MaxRows: 100,
		})
		if err != nil {
			t.Fatalf("runQuery SHOWPLAN_TEXT failed: %v", err)
		}
		if len(res.Rows) != 1 || res.Rows[0][0].Value != "  |--Clustered Index Scan(OBJECT:([dbo].[users].[PK_users]))" {
			t.Fatalf("expected RS2 plan tree, got %+v", res.Rows)
		}
		if len(h.execs) != 2 || h.execs[0] != "SET SHOWPLAN_TEXT ON" || h.execs[1] != "SET SHOWPLAN_TEXT OFF" {
			t.Fatalf("unexpected SET SHOWPLAN_TEXT execs: %+v", h.execs)
		}
	})

	t.Run("SHOWPLAN_TEXT drains truncated RS1 before advancing to RS2", func(t *testing.T) {
		h := &fakeHandler{
			onQuery: func(string, []driver.NamedValue) ([]fakeResultSet, error) {
				return []fakeResultSet{
					{
						cols: []fakeCol{{name: "StmtText", dbType: "NVARCHAR"}},
						rows: [][]driver.Value{{"echo1"}, {"echo2"}},
					},
					{
						cols: []fakeCol{{name: "StmtText", dbType: "NVARCHAR"}},
						rows: [][]driver.Value{{"  |--Table Scan"}},
					},
				}, nil
			},
		}
		_, _, s := newFakeSession(t, h)
		res, err := runQuery(context.Background(), s, QueryRequest{
			QueryID: "q-plan-trunc",
			SQL:     "EXPLAIN SELECT 1",
			MaxRows: 1,
		})
		if err != nil {
			t.Fatalf("runQuery failed: %v", err)
		}
		if len(res.Rows) != 1 || res.Rows[0][0].Value != "  |--Table Scan" || res.Truncated {
			t.Fatalf("expected RS2 without truncation, got rows=%+v truncated=%v", res.Rows, res.Truncated)
		}
	})

	t.Run("SHOWPLAN_TEXT falls back to RS1 when only 1 result set exists", func(t *testing.T) {
		h := &fakeHandler{
			onQuery: func(string, []driver.NamedValue) ([]fakeResultSet, error) {
				return []fakeResultSet{
					{
						cols: []fakeCol{{name: "StmtText", dbType: "NVARCHAR"}},
						rows: [][]driver.Value{{"  |--Constant Scan"}},
					},
				}, nil
			},
		}
		_, _, s := newFakeSession(t, h)
		res, err := runQuery(context.Background(), s, QueryRequest{
			QueryID: "q-plan-1rs",
			SQL:     "EXPLAIN SELECT 1",
			MaxRows: 10,
		})
		if err != nil {
			t.Fatalf("runQuery failed: %v", err)
		}
		if len(res.Rows) != 1 || res.Rows[0][0].Value != "  |--Constant Scan" {
			t.Fatalf("expected RS1 fallback, got %+v", res.Rows)
		}
	})

	t.Run("STATISTICS PROFILE picks StmtText+PhysicalOp across truncated multi-RS", func(t *testing.T) {
		h := &fakeHandler{
			onQuery: func(query string, _ []driver.NamedValue) ([]fakeResultSet, error) {
				if query != "SELECT id FROM dbo.users" {
					t.Errorf("unexpected inner SQL: %q", query)
				}
				return []fakeResultSet{
					{
						cols: []fakeCol{{name: "id", dbType: "INT"}},
						rows: [][]driver.Value{{int64(1)}, {int64(2)}, {int64(3)}, {int64(4)}},
					},
					{
						cols: []fakeCol{{name: "extra", dbType: "NVARCHAR"}},
						rows: [][]driver.Value{{"noise"}},
					},
					{
						cols: []fakeCol{
							{name: "Rows", dbType: "BIGINT"},
							{name: "stmttext", dbType: "NVARCHAR"},
							{name: "physicalop", dbType: "NVARCHAR"},
						},
						rows: [][]driver.Value{
							{int64(4), "  |--Index Scan", "Index Scan"},
						},
					},
				}, nil
			},
		}
		_, _, s := newFakeSession(t, h)
		res, err := runQuery(context.Background(), s, QueryRequest{
			QueryID:       "q-analyze",
			SQL:           "/* c */ EXPLAIN ANALYSE SELECT id FROM dbo.users",
			MaxRows:       2,
			AllowMutation: true,
		})
		if err != nil {
			t.Fatalf("runQuery STATISTICS PROFILE failed: %v", err)
		}
		if len(res.Columns) != 3 || res.Columns[1].Name != "stmttext" || res.Columns[2].Name != "physicalop" {
			t.Fatalf("expected STATISTICS PROFILE columns, got %+v", res.Columns)
		}
		if len(res.Rows) != 1 || res.Rows[0][2].Value != "Index Scan" || res.Truncated {
			t.Fatalf("unexpected plan rows=%+v truncated=%v", res.Rows, res.Truncated)
		}
		if len(h.execs) != 2 || h.execs[0] != "SET STATISTICS PROFILE ON" || h.execs[1] != "SET STATISTICS PROFILE OFF" {
			t.Fatalf("unexpected SET STATISTICS PROFILE execs: %+v", h.execs)
		}
	})

	t.Run("STATISTICS PROFILE falls back to last non-empty result set", func(t *testing.T) {
		h := &fakeHandler{
			onQuery: func(string, []driver.NamedValue) ([]fakeResultSet, error) {
				return []fakeResultSet{
					{
						cols: []fakeCol{{name: "a", dbType: "INT"}},
						rows: [][]driver.Value{{int64(1)}},
					},
					{
						cols: []fakeCol{{name: "b", dbType: "NVARCHAR"}},
						rows: [][]driver.Value{{"fallback-plan"}},
					},
					{
						cols: []fakeCol{{name: "empty_col", dbType: "INT"}},
						rows: nil,
					},
				}, nil
			},
		}
		_, _, s := newFakeSession(t, h)
		res, err := runQuery(context.Background(), s, QueryRequest{
			QueryID:       "q-analyze-fb",
			SQL:           "EXPLAIN ANALYZE SELECT 1",
			MaxRows:       10,
			AllowMutation: true,
		})
		if err != nil {
			t.Fatalf("runQuery failed: %v", err)
		}
		if len(res.Columns) != 1 || res.Columns[0].Name != "b" || len(res.Rows) != 1 || res.Rows[0][0].Value != "fallback-plan" {
			t.Fatalf("expected last non-empty RS2 fallback, got cols=%+v rows=%+v", res.Columns, res.Rows)
		}
	})
}

func TestExecAndDBCCReturnRowsInRunQuery(t *testing.T) {
	h := &fakeHandler{
		onQuery: func(query string, _ []driver.NamedValue) ([]fakeResultSet, error) {
			return []fakeResultSet{{
				cols: []fakeCol{{name: "SPID", dbType: "INT"}, {name: "Status", dbType: "NVARCHAR"}},
				rows: [][]driver.Value{{int64(51), "RUNNABLE"}},
			}}, nil
		},
	}
	_, _, s := newFakeSession(t, h)
	res, err := runQuery(context.Background(), s, QueryRequest{
		QueryID:       "q-exec",
		SQL:           "EXEC sp_who2",
		MaxRows:       100,
		AllowMutation: true,
	})
	if err != nil {
		t.Fatalf("EXEC sp_who2 failed: %v", err)
	}
	if len(h.execs) != 0 {
		t.Fatalf("EXEC should use QueryContext, not ExecContext; execs=%+v", h.execs)
	}
	if len(res.Columns) != 2 || len(res.Rows) != 1 || res.Rows[0][1].Value != "RUNNABLE" {
		t.Fatalf("unexpected EXEC result: cols=%+v rows=%+v", res.Columns, res.Rows)
	}

	resDBCC, err := runQuery(context.Background(), s, QueryRequest{
		QueryID:       "q-dbcc",
		SQL:           "DBCC SHOW_STATISTICS('dbo.orders', 'PK_orders')",
		MaxRows:       100,
		AllowMutation: true,
	})
	if err != nil {
		t.Fatalf("DBCC failed: %v", err)
	}
	if len(h.execs) != 0 || len(resDBCC.Rows) != 1 {
		t.Fatalf("DBCC should use QueryContext and return rows: execs=%+v rows=%+v", h.execs, resDBCC.Rows)
	}
}

func TestMetadataSchemasSequencesAndTableDDL(t *testing.T) {
	t.Run("ListSchemas includes programmable object types", func(t *testing.T) {
		h := &fakeHandler{
			onQuery: func(query string, _ []driver.NamedValue) ([]fakeResultSet, error) {
				for _, tok := range []string{"'U'", "'V'", "'P'", "'FN'", "'IF'", "'TF'", "'SO'"} {
					if !strings.Contains(query, tok) {
						t.Errorf("ListSchemas query missing object type %s: %s", tok, query)
					}
				}
				return []fakeResultSet{{
					cols: []fakeCol{{name: "name", dbType: "NVARCHAR"}},
					rows: [][]driver.Value{{"dbo"}, {"analytics"}},
				}}, nil
			},
		}
		d, id, _ := newFakeSession(t, h)
		schemas, err := d.ListSchemas(id)
		if err != nil {
			t.Fatalf("ListSchemas failed: %v", err)
		}
		if len(schemas) != 2 || schemas[0].Name != "dbo" || schemas[1].Name != "analytics" {
			t.Fatalf("unexpected schemas: %+v", schemas)
		}
	})

	t.Run("listObjects includes SEQUENCE and objectDDL synthesizes sys.sequences", func(t *testing.T) {
		h := &fakeHandler{
			onQuery: func(query string, _ []driver.NamedValue) ([]fakeResultSet, error) {
				switch {
				case strings.Contains(query, "WHEN 'SO' THEN 'SEQUENCE'"):
					return []fakeResultSet{{
						cols: []fakeCol{{name: "kind", dbType: "NVARCHAR"}, {name: "name", dbType: "NVARCHAR"}},
						rows: [][]driver.Value{{"SEQUENCE", "order_seq"}, {"TABLE", "orders"}},
					}}, nil
				case strings.Contains(query, "FROM sys.foreign_keys fk"):
					return []fakeResultSet{{
						cols: []fakeCol{{name: "pt", dbType: "NVARCHAR"}, {name: "rt", dbType: "NVARCHAR"}},
					}}, nil
				case strings.Contains(query, "OBJECT_DEFINITION(o.object_id)"):
					return []fakeResultSet{{
						cols: []fakeCol{{name: "type", dbType: "NVARCHAR"}, {name: "def", dbType: "NVARCHAR"}},
						rows: [][]driver.Value{{"SO", ""}},
					}}, nil
				case strings.Contains(query, "FROM sys.sequences"):
					return []fakeResultSet{{
						cols: []fakeCol{
							{name: "type", dbType: "NVARCHAR"},
							{name: "prec", dbType: "VARCHAR"},
							{name: "scale", dbType: "VARCHAR"},
							{name: "start", dbType: "NVARCHAR"},
							{name: "inc", dbType: "NVARCHAR"},
							{name: "min", dbType: "NVARCHAR"},
							{name: "max", dbType: "NVARCHAR"},
							{name: "cycle", dbType: "VARCHAR"},
							{name: "cached", dbType: "VARCHAR"},
							{name: "cache_size", dbType: "VARCHAR"},
						},
						rows: [][]driver.Value{
							{"bigint", "19", "0", "100", "5", "1", "9223372036854775807", "0", "1", "50"},
						},
					}}, nil
				default:
					t.Fatalf("unexpected query: %s", query)
					return nil, nil
				}
			},
		}
		_, _, s := newFakeSession(t, h)
		objs, err := listObjects(s, "dbo")
		if err != nil {
			t.Fatalf("listObjects failed: %v", err)
		}
		if len(objs) != 2 || objs[0].Kind != "SEQUENCE" || objs[0].Name != "order_seq" {
			t.Fatalf("unexpected objects: %+v", objs)
		}

		ddl, err := objectDDL(s, "dbo", "order_seq")
		if err != nil {
			t.Fatalf("objectDDL sequence failed: %v", err)
		}
		wantDDL := strings.Join([]string{
			"CREATE SEQUENCE [dbo].[order_seq]",
			"  AS BIGINT",
			"  START WITH 100",
			"  INCREMENT BY 5",
			"  MINVALUE 1",
			"  MAXVALUE 9223372036854775807",
			"  NO CYCLE",
			"  CACHE 50;",
		}, "\n")
		if ddl != wantDDL {
			t.Fatalf("sequence DDL mismatch:\ngot:\n%s\nwant:\n%s", ddl, wantDDL)
		}

		// Also check exportDDL delegates SEQUENCE through objectDDL
		exp, err := exportDDL(s, "dbo", "SEQUENCE", "order_seq")
		if err != nil || exp.DDL != wantDDL {
			t.Fatalf("exportDDL sequence mismatch: err=%v ddl=%q", err, exp.DDL)
		}

		// Verify CYCLE / NO CACHE / default CACHE formatting helper
		cyc := formatSequenceDDL("dbo", "s2", "DECIMAL(18,0)", "1", "1", "1", "999", true, false, "")
		if !strings.Contains(cyc, "AS DECIMAL(18,0)") || !strings.Contains(cyc, "\n  CYCLE\n  NO CACHE;") {
			t.Fatalf("unexpected cycle/no-cache DDL:\n%s", cyc)
		}
		defCache := formatSequenceDDL("dbo", "s3", "INT", "1", "1", "1", "100", false, true, "")
		if !strings.HasSuffix(defCache, "\n  NO CYCLE\n  CACHE;") {
			t.Fatalf("unexpected default-cache DDL:\n%s", defCache)
		}
	})

	t.Run("synthesizeTableDDL avoids unused queries and uses real identity seed/increment", func(t *testing.T) {
		h := &fakeHandler{
			onQuery: func(query string, _ []driver.NamedValue) ([]fakeResultSet, error) {
				switch {
				case strings.Contains(query, "FROM sys.objects o"):
					return []fakeResultSet{{
						cols: []fakeCol{
							{name: "id"}, {name: "type"}, {name: "created"}, {name: "modified"}, {name: "comment"}, {name: "viewdef"},
						},
						rows: [][]driver.Value{
							{"42", "U", "2026-01-01 00:00:00", "2026-01-02 00:00:00", "Order's table", nil},
						},
					}}, nil
				case strings.Contains(query, "FROM sys.columns c") && strings.Contains(query, "sys.identity_columns"):
					return []fakeResultSet{{
						cols: []fakeCol{
							{name: "name"}, {name: "type"}, {name: "max_len"}, {name: "prec"}, {name: "scale"},
							{name: "nullable"}, {name: "identity"}, {name: "seed"}, {name: "inc"}, {name: "def"},
						},
						rows: [][]driver.Value{
							{"id", "bigint", int64(8), int64(19), int64(0), int64(0), int64(1), "100", "5", nil},
							{"fallback_id", "int", int64(4), int64(10), int64(0), int64(0), int64(1), nil, nil, nil},
							{"customer_id", "int", int64(4), int64(10), int64(0), int64(0), int64(0), nil, nil, nil},
							{"note", "nvarchar", int64(-1), int64(0), int64(0), int64(1), int64(0), nil, nil, "(N'hi')"},
						},
					}}, nil
				case strings.Contains(query, "FROM sys.key_constraints kc"):
					return []fakeResultSet{{
						cols: []fakeCol{{name: "name"}, {name: "type"}, {name: "sys"}, {name: "col"}},
						rows: [][]driver.Value{{"PK_orders", "PK", "0", "id"}},
					}}, nil
				case strings.Contains(query, "FROM sys.check_constraints cc"):
					return []fakeResultSet{{
						cols: []fakeCol{{name: "name"}, {name: "def"}, {name: "en"}, {name: "val"}, {name: "sys"}},
						rows: [][]driver.Value{{"CK_orders_cust", "([customer_id]>(0))", "1", "1", "0"}},
					}}, nil
				case strings.Contains(query, "FROM sys.foreign_keys fk") && strings.Contains(query, "WHERE fk.parent_object_id"):
					return []fakeResultSet{{
						cols: []fakeCol{
							{name: "name"}, {name: "en"}, {name: "val"}, {name: "sys"}, {name: "del"},
							{name: "rs"}, {name: "rt"}, {name: "pc"}, {name: "rc"},
						},
						rows: [][]driver.Value{
							{"FK_orders_cust", "1", "1", "0", "CASCADE", "dbo", "customers", "customer_id", "id"},
						},
					}}, nil
				case strings.Contains(query, "FROM sys.indexes i"):
					return []fakeResultSet{{
						cols: []fakeCol{
							{name: "name"}, {name: "uniq"}, {name: "desc"}, {name: "status"}, {name: "kc"}, {name: "col"}, {name: "is_desc"},
						},
						rows: [][]driver.Value{
							{"PK_orders", "1", "CLUSTERED", "VALID", "PK_orders", "id", "0"},
							{"IX_orders_cust", "0", "NONCLUSTERED", "VALID", nil, "customer_id", "1"},
						},
					}}, nil
				default:
					t.Errorf("synthesizeTableDDL ran unexpected query: %s", query)
					return []fakeResultSet{{}}, nil
				}
			},
		}
		_, _, s := newFakeSession(t, h)
		ddl, fkDDL, err := synthesizeTableDDL(s, "dbo", "orders")
		if err != nil {
			t.Fatalf("synthesizeTableDDL failed: %v", err)
		}
		for _, q := range h.queries {
			if strings.Contains(q, "sys.dm_db_partition_stats") {
				t.Errorf("synthesizeTableDDL must not query sys.dm_db_partition_stats")
			}
			if strings.Contains(q, "fk.referenced_object_id = CAST(@p1 AS INT)") {
				t.Errorf("synthesizeTableDDL must not query incoming ReferencedBy FKs")
			}
			if strings.Contains(q, "sys.triggers") {
				t.Errorf("synthesizeTableDDL must not query sys.triggers")
			}
		}
		if !strings.Contains(ddl, "[id] BIGINT IDENTITY(100,5) NOT NULL") {
			t.Errorf("expected real IDENTITY(100,5) in DDL:\n%s", ddl)
		}
		if !strings.Contains(ddl, "[fallback_id] INT IDENTITY(1,1) NOT NULL") {
			t.Errorf("expected fallback IDENTITY(1,1) in DDL:\n%s", ddl)
		}
		if !strings.Contains(ddl, "CREATE INDEX [IX_orders_cust] ON [dbo].[orders] ([customer_id] DESC);") {
			t.Errorf("expected non-constraint index in DDL:\n%s", ddl)
		}
		if !strings.Contains(ddl, "EXEC sys.sp_addextendedproperty @name = N'MS_Description', @value = N'Order''s table'") {
			t.Errorf("expected escaped table comment in DDL:\n%s", ddl)
		}
		if fkDDL != "ALTER TABLE [dbo].[orders] ADD CONSTRAINT [FK_orders_cust] FOREIGN KEY ([customer_id]) REFERENCES [dbo].[customers] ([id]) ON DELETE CASCADE;" {
			t.Errorf("unexpected fkDDL: %q", fkDDL)
		}
	})

	t.Run("details reuses shared helpers and loads stats, incoming FKs, and triggers", func(t *testing.T) {
		h := &fakeHandler{
			onQuery: func(query string, _ []driver.NamedValue) ([]fakeResultSet, error) {
				switch {
				case strings.Contains(query, "FROM sys.objects o"):
					return []fakeResultSet{{
						cols: []fakeCol{
							{name: "id"}, {name: "type"}, {name: "created"}, {name: "modified"}, {name: "comment"}, {name: "viewdef"},
						},
						rows: [][]driver.Value{
							{"42", "U", "2026-01-01 00:00:00", "2026-01-02 00:00:00", "Orders", nil},
						},
					}}, nil
				case strings.Contains(query, "FROM sys.dm_db_partition_stats"):
					return []fakeResultSet{{
						cols: []fakeCol{{name: "rows"}, {name: "bytes"}},
						rows: [][]driver.Value{{"150", "16384"}},
					}}, nil
				case strings.Contains(query, "FROM sys.indexes i"):
					return []fakeResultSet{{
						cols: []fakeCol{
							{name: "name"}, {name: "uniq"}, {name: "desc"}, {name: "status"}, {name: "kc"}, {name: "col"}, {name: "is_desc"},
						},
						rows: [][]driver.Value{{"PK_orders", "1", "CLUSTERED", "VALID", "PK_orders", "id", "0"}},
					}}, nil
				case strings.Contains(query, "FROM sys.key_constraints kc"):
					return []fakeResultSet{{
						cols: []fakeCol{{name: "name"}, {name: "type"}, {name: "sys"}, {name: "col"}},
						rows: [][]driver.Value{{"PK_orders", "PK", "0", "id"}},
					}}, nil
				case strings.Contains(query, "FROM sys.check_constraints cc"):
					return []fakeResultSet{{cols: []fakeCol{{name: "name"}, {name: "def"}, {name: "en"}, {name: "val"}, {name: "sys"}}}}, nil
				case strings.Contains(query, "WHERE fk.parent_object_id"):
					return []fakeResultSet{{cols: []fakeCol{{name: "name"}, {name: "en"}, {name: "val"}, {name: "sys"}, {name: "del"}, {name: "rs"}, {name: "rt"}, {name: "pc"}, {name: "rc"}}}}, nil
				case strings.Contains(query, "WHERE fk.referenced_object_id"):
					return []fakeResultSet{{
						cols: []fakeCol{{name: "name"}, {name: "ps"}, {name: "pt"}, {name: "en"}, {name: "del"}, {name: "pc"}, {name: "rc"}},
						rows: [][]driver.Value{{"FK_items_order", "dbo", "order_items", "1", "NO ACTION", "order_id", "id"}},
					}}, nil
				case strings.Contains(query, "FROM sys.triggers tr"):
					return []fakeResultSet{{
						cols: []fakeCol{{name: "name"}, {name: "timing"}, {name: "event"}, {name: "en"}, {name: "src"}},
						rows: [][]driver.Value{{"TR_orders_audit", "AFTER", "INSERT, UPDATE", "1", "CREATE TRIGGER TR_orders_audit ON dbo.orders AFTER INSERT AS BEGIN SET NOCOUNT ON; END"}},
					}}, nil
				default:
					t.Errorf("details ran unexpected query: %s", query)
					return []fakeResultSet{{}}, nil
				}
			},
		}
		_, _, s := newFakeSession(t, h)
		det, err := details(s, "dbo", "orders")
		if err != nil {
			t.Fatalf("details failed: %v", err)
		}
		if det.Comment == nil || *det.Comment != "Orders" {
			t.Errorf("expected comment 'Orders', got %+v", det.Comment)
		}
		if det.Stats.NumRows == nil || *det.Stats.NumRows != 150 || det.Stats.SizeBytes == nil || *det.Stats.SizeBytes != 16384 {
			t.Errorf("unexpected stats: %+v", det.Stats)
		}
		if len(det.Indexes) != 1 || len(det.Constraints) != 1 || len(det.ReferencedBy) != 1 || len(det.Triggers) != 1 {
			t.Errorf("unexpected details counts: idx=%d cons=%d ref=%d trg=%d", len(det.Indexes), len(det.Constraints), len(det.ReferencedBy), len(det.Triggers))
		}
	})
}
