package main

import (
	"bytes"
	"encoding/json"
	"math"
	"math/rand"
	"os"
	"strings"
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
		"SELECT * FROM users FOR UPDATE",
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
	// UniqueIdentifier bytes -> canonical UUID string
	uidBytes := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}
	var expectedUID mssql.UniqueIdentifier
	copy(expectedUID[:], uidBytes)
	gotUID := cellWithMeta(uidBytes, columnMeta{isUUID: true})
	if gotUID.Type != "text" || gotUID.Value != expectedUID.String() {
		t.Fatalf("UUID encoding failed: %+v", gotUID)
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
