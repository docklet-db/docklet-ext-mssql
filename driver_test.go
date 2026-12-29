package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"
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
	if DriverVersion != "0.1.3" {
		t.Fatalf("DriverVersion = %q, want 0.1.3", DriverVersion)
	}
	if m.APIVersion != APIVersion {
		t.Fatalf("manifest apiVersion %q != APIVersion %q", m.APIVersion, APIVersion)
	}
	if APIVersion != "0.1.6" {
		t.Fatalf("APIVersion = %q, want 0.1.6", APIVersion)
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
	if strings.Contains(u, "connection+timeout") || strings.Contains(u, "connection%20timeout") {
		t.Fatalf("must not set connection timeout (kills long queries): %s", u)
	}
	if !strings.Contains(u, "dial+timeout=20") {
		t.Fatalf("missing dial timeout=20 in %s", u)
	}
	parsedPrefer, err := msdsn.Parse(u)
	if err != nil {
		t.Fatalf("msdsn.Parse prefer failed: %v", err)
	}
	if parsedPrefer.ConnTimeout != 0 {
		t.Fatalf("expected ConnTimeout == 0 (no per-Read/Write socket deadline), got %v", parsedPrefer.ConnTimeout)
	}
	if parsedPrefer.DialTimeout != 20*time.Second {
		t.Fatalf("expected DialTimeout == 20s, got %v", parsedPrefer.DialTimeout)
	}
	if parsedPrefer.Encryption != msdsn.EncryptionRequired {
		t.Fatalf("expected EncryptionRequired for prefer, got %v", parsedPrefer.Encryption)
	}

	// Omitted sslMode ("") must map to encrypt=disable (matching ConnectionDialog.tsx)
	omittedSSL := base
	omittedSSL.SSLMode = ""
	uOmitted, err := connectURL(omittedSSL, &pw)
	if err != nil {
		t.Fatalf("omitted sslMode failed: %v", err)
	}
	if !strings.Contains(uOmitted, "encrypt=disable") {
		t.Fatalf("omitted sslMode should set encrypt=disable, got %s", uOmitted)
	}
	parsedOmitted, err := msdsn.Parse(uOmitted)
	if err != nil {
		t.Fatalf("msdsn.Parse omitted sslMode failed: %v", err)
	}
	if parsedOmitted.Encryption != msdsn.EncryptionDisabled {
		t.Fatalf("expected EncryptionDisabled for omitted sslMode, got %v", parsedOmitted.Encryption)
	}

	// Named instance host\SQLEXPRESS with explicit custom port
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
	parsedNamedPort, err := msdsn.Parse(u2)
	if err != nil {
		t.Fatalf("msdsn.Parse named+port failed: %v", err)
	}
	if parsedNamedPort.Host != "sqlsrv" || parsedNamedPort.Instance != "SQLEXPRESS" || parsedNamedPort.Port != 1433 {
		t.Fatalf("unexpected parsed named+port: host=%q inst=%q port=%d", parsedNamedPort.Host, parsedNamedPort.Instance, parsedNamedPort.Port)
	}

	// Named instance with Port == 0 must omit port from u.Host so go-mssqldb invokes SQL Server Browser (UDP 1434)
	namedBrowser := base
	namedBrowser.Host = `sqlsrv\SQLEXPRESS`
	namedBrowser.Port = 0
	namedBrowser.SSLMode = ""
	uBrowser, err := connectURL(namedBrowser, &pw)
	if err != nil {
		t.Fatalf("named instance with port 0 failed: %v", err)
	}
	if !strings.Contains(uBrowser, "@sqlsrv/SQLEXPRESS?") {
		t.Fatalf("expected port omitted for browser-resolved named instance, got %s", uBrowser)
	}
	parsedBrowser, err := msdsn.Parse(uBrowser)
	if err != nil {
		t.Fatalf("msdsn.Parse named browser failed: %v", err)
	}
	if parsedBrowser.Host != "sqlsrv" || parsedBrowser.Instance != "SQLEXPRESS" || parsedBrowser.Port != 0 {
		t.Fatalf("expected Port=0 and Instance=SQLEXPRESS for Browser lookup, got host=%q inst=%q port=%d", parsedBrowser.Host, parsedBrowser.Instance, parsedBrowser.Port)
	}

	// IPv6 named instance with Port == 0
	namedV6 := namedBrowser
	namedV6.Host = `::1\SQLEXPRESS`
	uV6, err := connectURL(namedV6, &pw)
	if err != nil {
		t.Fatalf("IPv6 named instance with port 0 failed: %v", err)
	}
	if !strings.Contains(uV6, "@[::1]/SQLEXPRESS?") {
		t.Fatalf("expected bracketed IPv6 host without port, got %s", uV6)
	}

	// Invalid configs
	cases := []struct {
		name string
		cfg  ConnectionConfig
		pw   *string
	}{
		{"wrong kind", ConnectionConfig{Kind: "oracle", Host: "h", Port: 1433, User: "sa"}, &pw},
		{"empty host", ConnectionConfig{Kind: "mssql", Host: " ", Port: 1433, User: "sa"}, &pw},
		{"empty host before backslash", ConnectionConfig{Kind: "mssql", Host: `\SQLEXPRESS`, Port: 1433, User: "sa"}, &pw},
		{"whitespace host before backslash", ConnectionConfig{Kind: "mssql", Host: `  \ SQLEXPRESS`, Port: 0, User: "sa"}, &pw},
		{"bad port without instance", ConnectionConfig{Kind: "mssql", Host: "h", Port: 0, User: "sa"}, &pw},
		{"negative port with instance", ConnectionConfig{Kind: "mssql", Host: `h\INST`, Port: -1, User: "sa"}, &pw},
		{"overflow port with instance", ConnectionConfig{Kind: "mssql", Host: `h\INST`, Port: 65536, User: "sa"}, &pw},
		{"trailing backslash empty instance port 0", ConnectionConfig{Kind: "mssql", Host: `h\`, Port: 0, User: "sa"}, &pw},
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

func TestOpenSessionTLSFallbackPolicy(t *testing.T) {
	pw := "SuperSecret!42"
	base := ConnectionConfig{Kind: "mssql", Host: "db.local", Port: 1433, Database: "app", User: "sa"}

	t.Run("omitted, disable, and require sslMode never fall back", func(t *testing.T) {
		for _, mode := range []string{"", "disable", "require"} {
			cfg := base
			cfg.SSLMode = mode
			calls := 0
			_, err := openSessionWith(cfg, &pw, func(c ConnectionConfig, _ *string) (*session, error) {
				calls++
				return nil, errors.New("server does not support encryption")
			})
			if err == nil {
				t.Fatalf("sslMode=%q: expected error", mode)
			}
			if calls != 1 {
				t.Fatalf("sslMode=%q: expected 1 dial attempt (no fallback), got %d", mode, calls)
			}
		}
	})

	t.Run("prefer never falls back on SQL Server errors or dial/timeout errors", func(t *testing.T) {
		noFallbackErrs := []struct {
			name     string
			err      error
			wantCode string
		}{
			{
				name: "4060 database not found",
				err: mssql.Error{
					Number:  18456,
					Message: "Login failed for user 'sa'.",
					All: []mssql.Error{
						{Number: 4060, Message: `Cannot open database "missing" requested by the login.`},
						{Number: 18456, Message: "Login failed for user 'sa'."},
					},
				},
				wantCode: "connectionFailed",
			},
			{name: "18456 pure auth error", err: mssql.Error{Number: 18456, Message: "Login failed for user 'sa'."}, wantCode: "authenticationFailed"},
			{name: "18470 account disabled", err: mssql.Error{Number: 18470, Message: "Account is disabled."}, wantCode: "connectionFailed"},
			{name: "18487 password expired", err: mssql.Error{Number: 18487, Message: "Password has expired."}, wantCode: "connectionFailed"},
			{name: "40615 firewall blocked", err: mssql.Error{Number: 40615, Message: "Client IP not allowed."}, wantCode: "connectionFailed"},
			{name: "TCP dial refused", err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}, wantCode: "connectionFailed"},
			{name: "DNS lookup failure", err: &net.DNSError{Err: "no such host", Name: "db.local"}, wantCode: "connectionFailed"},
			{name: "connect timeout", err: context.DeadlineExceeded, wantCode: "connectionFailed"},
		}
		for _, tc := range noFallbackErrs {
			cfg := base
			cfg.SSLMode = "prefer"
			calls := 0
			_, err := openSessionWith(cfg, &pw, func(c ConnectionConfig, _ *string) (*session, error) {
				calls++
				return nil, tc.err
			})
			if calls != 1 {
				t.Errorf("%s: expected 1 dial attempt (no fallback), got %d", tc.name, calls)
			}
			de, ok := err.(*DatabaseError)
			if !ok || de.Code != tc.wantCode {
				t.Errorf("%s: got err=%v, want DatabaseError{Code:%q}", tc.name, err, tc.wantCode)
			}
		}
	})

	t.Run("prefer falls back to disable on TLS/transport errors", func(t *testing.T) {
		tlsErrs := []error{
			errors.New("server does not support encryption"),
			errors.New("TLS Handshake failed: remote error: tls: protocol version not supported"),
			io.ErrUnexpectedEOF,
			tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"},
			&net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")},
		}
		for _, firstErr := range tlsErrs {
			cfg := base
			cfg.SSLMode = "prefer"
			var modes []string
			sentinel := &session{user: "sa"}
			got, err := openSessionWith(cfg, &pw, func(c ConnectionConfig, _ *string) (*session, error) {
				modes = append(modes, c.SSLMode)
				if len(modes) == 1 {
					return nil, firstErr
				}
				return sentinel, nil
			})
			if err != nil || got != sentinel {
				t.Fatalf("firstErr=%v: expected fallback success, got s=%v err=%v", firstErr, got, err)
			}
			if len(modes) != 2 || modes[0] != "prefer" || modes[1] != "disable" {
				t.Fatalf("firstErr=%v: unexpected dial modes %v", firstErr, modes)
			}
		}
	})

	t.Run("prefer fallback failure preserves both TLS and fallback context with secrets redacted", func(t *testing.T) {
		cfg := base
		cfg.SSLMode = "prefer"
		_, err := openSessionWith(cfg, &pw, func(c ConnectionConfig, _ *string) (*session, error) {
			if c.SSLMode == "prefer" {
				return nil, errors.New("TLS Handshake failed for sqlserver://sa:" + pw + "@db.local:1433")
			}
			return nil, mssql.Error{Number: 4060, Message: `Cannot open database "app"`}
		})
		de, ok := err.(*DatabaseError)
		if !ok || de.Code != "connectionFailed" {
			t.Fatalf("expected connectionFailed, got %+v", err)
		}
		if strings.Contains(de.Message, pw) {
			t.Fatalf("secret leaked in fallback error: %q", de.Message)
		}
		if !strings.Contains(de.Message, "TLS Handshake failed") || !strings.Contains(de.Message, "4060") {
			t.Fatalf("expected both TLS and fallback errors in message, got %q", de.Message)
		}

		// When plaintext fallback hits pure 18456, surface authenticationFailed directly.
		_, errAuth := openSessionWith(cfg, &pw, func(c ConnectionConfig, _ *string) (*session, error) {
			if c.SSLMode == "prefer" {
				return nil, errors.New("server does not support encryption")
			}
			return nil, mssql.Error{Number: 18456, Message: "Login failed for user 'sa'."}
		})
		if de, ok := errAuth.(*DatabaseError); !ok || de.Code != "authenticationFailed" {
			t.Fatalf("expected authenticationFailed when fallback gets pure 18456, got %+v", errAuth)
		}
	})
}

func TestConnectErrorClassification(t *testing.T) {
	// Pure 18456 (empty All, single-entry All, or wrapped) -> authenticationFailed
	pureAuth := []error{
		mssql.Error{Number: 18456, Message: "Login failed for user 'sa'."},
		mssql.Error{Number: 18456, Message: "Login failed for user 'sa'.", All: []mssql.Error{{Number: 18456, Message: "Login failed for user 'sa'."}}},
		fmt.Errorf("dial: %w", mssql.Error{Number: 18456, Message: "Login failed for user 'sa'."}),
	}
	for _, err := range pureAuth {
		got := connectError(err)
		if got.Code != "authenticationFailed" {
			t.Errorf("connectError(%v) = %+v, want authenticationFailed", err, got)
		}
	}

	// Non-credential SQL Server errors (standalone and paired with trailing 18456 in me.All) -> connectionFailed with full message
	nonCredNums := []int32{4060, 40532, 40615, 18451, 18461, 18470, 18487, 18488, 18452, 916}
	for _, num := range nonCredNums {
		standalone := mssql.Error{Number: num, Message: fmt.Sprintf("detail for %d", num)}
		if got := connectError(standalone); got.Code != "connectionFailed" || !strings.Contains(got.Message, fmt.Sprintf("detail for %d", num)) {
			t.Errorf("standalone %d: got %+v, want connectionFailed with full message", num, got)
		}

		chained := mssql.Error{
			Number:  18456,
			Message: "Login failed for user 'sa'.",
			All: []mssql.Error{
				{Number: num, Message: fmt.Sprintf("primary cause %d", num)},
				{Number: 18456, Message: "Login failed for user 'sa'."},
			},
		}
		if got := connectError(chained); got.Code != "connectionFailed" || !strings.Contains(got.Message, fmt.Sprintf("primary cause %d", num)) {
			t.Errorf("chained [%d, 18456]: got %+v, want connectionFailed preserving primary cause", num, got)
		}
	}

	// Generic non-mssql error containing "login failed" must NOT be classified as authenticationFailed
	generic := errors.New("proxy login failed for sqlserver://sa:TopSecret99@db.local:1433: 502 bad gateway")
	gotGeneric := connectError(generic)
	if gotGeneric.Code != "connectionFailed" {
		t.Fatalf("generic 'login failed' error must map to connectionFailed, got %+v", gotGeneric)
	}
	if strings.Contains(gotGeneric.Message, "TopSecret99") || !strings.Contains(gotGeneric.Message, "***") {
		t.Fatalf("expected secret redaction in %q", gotGeneric.Message)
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
		// Non-reserved column names must not trigger false-positive mutation blocks:
		"SELECT id, enable, disable FROM dbo.flags",
		"SELECT enable, disable, backup, set FROM dbo.flags WHERE enable = 1 AND disable = 0 AND backup = 0",
		"SELECT f.enable, f.disable, f.backup, f.set FROM dbo.flags f",
		"SELECT id AS backup, name AS set FROM dbo.jobs",
		"SELECT id backup FROM dbo.jobs",
		"SELECT id set FROM dbo.jobs",
		"WITH cte AS (SELECT id, enable, disable, backup FROM dbo.flags) SELECT * FROM cte",
		"EXPLAIN SELECT id, enable, disable FROM dbo.flags",
		"EXPLAIN SELECT analyze FROM dbo.metrics",
		// SQL Server 2012+ pagination OFFSET ... FETCH must remain Read:
		"SELECT * FROM dbo.orders ORDER BY id OFFSET 0 ROWS FETCH NEXT 10 ROWS ONLY",
		"SELECT * FROM dbo.orders ORDER BY id OFFSET 1 ROW FETCH FIRST 5 ROW ONLY",
		"SELECT * FROM dbo.users FOR JSON PATH",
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
		"WITH cte AS (SELECT 1 AS a) SELECT * INTO dbo.pwned FROM cte",
		"WITH a AS (SELECT 1 AS x), b AS (SELECT x FROM a) SELECT * INTO dbo.pwned FROM b",
		"WITH cte AS (SELECT 1 AS a) (SELECT * INTO dbo.pwned FROM cte)",
		"EXPLAIN WITH cte AS (SELECT 1 AS a) SELECT * INTO dbo.pwned FROM cte",
		"SELECT 1 FROM dbo.a SELECT * INTO dbo.pwned FROM dbo.b",
		"SELECT 1; DROP TABLE users",
		"/* /* */ SELECT */ DROP TABLE users",
		"WITH d AS (DELETE FROM users) SELECT * FROM d",
		"EXPLAIN ANALYZE SELECT * FROM users",
		"EXPLAIN ANALYSE SELECT * FROM users",
		"SELECT * FROM users FOR UPDATE",
		"SELECT * FROM users FOR SHARE",
		"DBCC CHECKDB",
		// Statement-starting DDL/session/admin verbs:
		"ENABLE TRIGGER ALL ON dbo.t",
		"DISABLE TRIGGER ALL ON dbo.t",
		"SET NOCOUNT ON",
		"SET @x = 1",
		"BACKUP DATABASE app TO DISK = '/tmp/a.bak'",
		// Semicolon-less T-SQL write/control batches:
		"SELECT 1 COMMIT",
		"SELECT 1 COMMIT TRAN",
		"SELECT 1 ROLLBACK",
		"SELECT 1 BEGIN TRAN",
		"SELECT 1 SAVE TRAN sp1",
		"SELECT 1 CHECKPOINT",
		"SELECT 1 RECEIVE TOP(1) * FROM dbo.q",
		"SELECT 1 SEND ON CONVERSATION @h",
		"SELECT 1 WAITFOR DELAY '00:00:05'",
		"SELECT 1 OPEN cur",
		"SELECT 1 CLOSE cur",
		"SELECT 1 DEALLOCATE cur",
		"SELECT 1 FETCH NEXT FROM cur",
		"SELECT 1 FETCH cur",
		"SELECT * FROM dbo.rows FETCH NEXT FROM cur",
		"SELECT 1 MOVE FORWARD 1",
		"SELECT 1 USE master",
		"SELECT 1 ENABLE TRIGGER ALL ON dbo.t",
		"SELECT 1 DISABLE TRIGGER dbo.tr ON dbo.t",
		"SELECT 1 SET NOCOUNT ON",
		"SELECT 1 SET @x = 1",
		"SELECT * FROM dbo.t WHERE a = 'x' SET XACT_ABORT ON",
		"SELECT 1 BACKUP DATABASE app TO DISK = '/tmp/a.bak'",
		"SELECT 1 BACKUP LOG app TO DISK = '/tmp/a.trn'",
	}
	for _, sql := range mutations {
		if !isMutation(sql) {
			t.Errorf("expected Mutation, got Read for: %s", sql)
		}
	}

	// Deterministic fuzzing: semicolon-smuggled and semicolon-less T-SQL control/write batches are NEVER classified as Read.
	rng := rand.New(rand.NewSource(42))
	smuggled := []string{
		"DROP TABLE x", "DELETE FROM x", "EXEC sp_who", "UPDATE x SET a=1",
		"COMMIT TRAN", "ROLLBACK", "BEGIN TRAN", "SAVE TRAN s1", "CHECKPOINT",
		"RECEIVE TOP(1) * FROM q", "SEND ON CONVERSATION @h", "WAITFOR DELAY '00:00:01'",
		"OPEN cur", "CLOSE cur", "DEALLOCATE cur", "FETCH NEXT FROM cur", "MOVE 1",
		"ENABLE TRIGGER ALL ON dbo.t", "DISABLE TRIGGER ALL ON dbo.t",
		"SET NOCOUNT ON", "SET @x = 1", "BACKUP DATABASE app TO DISK = 'x'",
	}
	for range 500 {
		payload := smuggled[rng.Intn(len(smuggled))]
		sep := " ; "
		if rng.Intn(2) == 0 {
			sep = " " // semicolon-less T-SQL batch
		}
		q := "SELECT " + strings.Repeat(" ", rng.Intn(4)) + "1" + sep + payload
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
		"INSERT INTO dbo.t (a) OUTPUT 'ok', INSERTED.id VALUES (1)",
		"UPDATE dbo.t SET a = 'x' OUTPUT INSERTED.id WHERE id = 1",
		"UPDATE dbo.t SET output = 1 OUTPUT INSERTED.output WHERE output = 0",
		"DELETE FROM dbo.t OUTPUT DELETED.id WHERE id = 1",
		"MERGE INTO dbo.t USING dbo.s ON t.id = s.id WHEN MATCHED THEN UPDATE SET t.a = s.a OUTPUT $action, INSERTED.id, DELETED.id",
	}
	for _, q := range rowReturning {
		if !returnsRows(q) {
			t.Errorf("returnsRows(%q) = false, want true", q)
		}
	}

	nonRowReturning := []string{
		"INSERT INTO dbo.t VALUES (1)",
		"INSERT INTO dbo.t (id, output) VALUES (1, 'x')",
		"INSERT INTO output (id) VALUES (1)",
		"UPDATE dbo.t SET a = 1",
		"UPDATE dbo.t SET output = 1",
		"UPDATE dbo.t SET a = 1, output = 2",
		"UPDATE dbo.t SET t.output = 1",
		"UPDATE dbo.t SET a = output WHERE output = 0",
		"UPDATE output SET a = 1",
		"DELETE FROM dbo.t WHERE id = 1",
		"DELETE FROM dbo.t WHERE output = 1",
		"DELETE FROM output WHERE id = 1",
		"DELETE FROM dbo.t output WHERE id = 1",
		"CREATE TABLE output (id INT)",
		"CREATE TABLE dbo.t (id INT)",
		"DROP TABLE dbo.t",
		"MERGE INTO dbo.t USING dbo.s ON t.id = s.id WHEN MATCHED THEN UPDATE SET t.output = s.output",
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
	// String-literal and quoted-identifier awareness in trimDefaultParens
	parenCases := []struct{ in, want string }{
		{"((N'(')+(N')'))", "(N'(')+(N')')"},
		{"(N'hello)')", "N'hello)'"},
		{"(N'it''s (ok)')", "N'it''s (ok)'"},
		{"((N'a''(')+(N')''b'))", "(N'a''(')+(N')''b')"},
		{"([a)b])", "[a)b]"},
		{`("a)b")`, `"a)b"`},
		{"('unclosed)", "('unclosed)"},
	}
	for _, tc := range parenCases {
		if got := trimDefaultParens(tc.in); got != tc.want {
			t.Errorf("trimDefaultParens(%q) = %q, want %q", tc.in, got, tc.want)
		}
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

	// Decimal / Money / SmallMoney []byte -> exact text
	for _, tc := range []struct {
		raw  string
		meta columnMeta
	}{
		{"12345.6789", columnMeta{upperType: "DECIMAL", isDecimal: true}},
		{"-19.9900", columnMeta{upperType: "MONEY", isDecimal: true}},
		{"0.0001", columnMeta{upperType: "SMALLMONEY", isDecimal: true}},
	} {
		dec := cellWithMeta([]byte(tc.raw), tc.meta)
		if dec.Type != "text" || dec.Value != tc.raw {
			t.Fatalf("%s encoding failed: got %+v, want text %q", tc.meta.upperType, dec, tc.raw)
		}
	}

	// SQL_VARIANT: DECIMAL/MONEY bytes -> exact text; arbitrary binary -> bytes; scalars & DATETIMEOFFSET handled cleanly
	varMeta := columnMeta{upperType: "SQL_VARIANT", isVariant: true}
	for _, decText := range []string{"12345.67", "-99.9500", "42", "+0.5"} {
		v := cellWithMeta([]byte(decText), varMeta)
		if v.Type != "text" || v.Value != decText {
			t.Fatalf("SQL_VARIANT decimal %q -> %+v, want text", decText, v)
		}
	}
	varBin := cellWithMeta([]byte{0xDE, 0xAD, 0xBE, 0xEF}, varMeta)
	if varBin.Type != "bytes" {
		t.Fatalf("SQL_VARIANT varbinary -> %+v, want bytes", varBin)
	}
	if v := cellWithMeta(int64(7), varMeta); v.Type != "int" || v.Value != int64(7) {
		t.Fatalf("SQL_VARIANT int -> %+v", v)
	}
	if v := cellWithMeta(true, varMeta); v.Type != "bool" || v.Value != true {
		t.Fatalf("SQL_VARIANT bool -> %+v", v)
	}
	dto := time.Date(2026, 12, 12, 9, 30, 0, 0, time.FixedZone("", 8*3600))
	if v := cellWithMeta(dto, varMeta); v.Type != "text" || v.Value != "2026-12-12T09:30:00+08:00" {
		t.Fatalf("SQL_VARIANT DATETIMEOFFSET -> %+v", v)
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
	mu            sync.Mutex
	queries       []string
	execs         []string
	beginCount    int
	commitCount   int
	rollbackCount int
	closeCount    int
	onQuery       func(query string, args []driver.NamedValue) ([]fakeResultSet, error)
	onExec        func(query string, args []driver.NamedValue) (int64, error)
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

func (h *fakeHandler) counts() (begins, commits, rollbacks, closes int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.beginCount, h.commitCount, h.rollbackCount, h.closeCount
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
func (c *fakeConn) Close() error {
	c.h.mu.Lock()
	c.h.closeCount++
	c.h.mu.Unlock()
	return nil
}
func (c *fakeConn) Begin() (driver.Tx, error) {
	c.h.mu.Lock()
	c.h.beginCount++
	c.h.mu.Unlock()
	return fakeTx{h: c.h}, nil
}
func (c *fakeConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.h.mu.Lock()
	c.h.beginCount++
	c.h.mu.Unlock()
	return fakeTx{h: c.h}, nil
}

type fakeTx struct{ h *fakeHandler }

func (t fakeTx) Commit() error {
	if t.h != nil {
		t.h.mu.Lock()
		t.h.commitCount++
		t.h.mu.Unlock()
	}
	return nil
}
func (t fakeTx) Rollback() error {
	if t.h != nil {
		t.h.mu.Lock()
		t.h.rollbackCount++
		t.h.mu.Unlock()
	}
	return nil
}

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

	t.Run("synthesizeTableDDL avoids unused queries and preserves identity, computed columns, filtered/include indexes, FK ON UPDATE, and column comments", func(t *testing.T) {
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
					if !strings.Contains(query, "sys.computed_columns") {
						t.Errorf("synthesizeTableDDL column query missing sys.computed_columns join")
					}
					if !strings.Contains(query, "sys.extended_properties") {
						t.Errorf("synthesizeTableDDL column query missing column MS_Description join")
					}
					return []fakeResultSet{{
						cols: []fakeCol{
							{name: "name"}, {name: "type"}, {name: "max_len"}, {name: "prec"}, {name: "scale"},
							{name: "nullable"}, {name: "identity"}, {name: "seed"}, {name: "inc"}, {name: "def"},
							{name: "is_comp"}, {name: "comp_def"}, {name: "is_persisted"}, {name: "col_desc"},
						},
						rows: [][]driver.Value{
							{"id", "bigint", int64(8), int64(19), int64(0), int64(0), int64(1), "100", "5", nil, int64(0), nil, int64(0), "Primary ID"},
							{"fallback_id", "int", int64(4), int64(10), int64(0), int64(0), int64(1), nil, nil, nil, int64(0), nil, int64(0), nil},
							{"customer_id", "int", int64(4), int64(10), int64(0), int64(0), int64(0), nil, nil, nil, int64(0), nil, int64(0), "Customer's ID"},
							{"note", "nvarchar", int64(-1), int64(0), int64(0), int64(1), int64(0), nil, nil, "((N'(')+(N')'))", int64(0), nil, int64(0), nil},
							{"subtotal", "decimal", int64(9), int64(18), int64(2), int64(1), int64(0), nil, nil, nil, int64(1), "([price]*[qty])", int64(0), "Computed subtotal"},
							{"total", "decimal", int64(9), int64(18), int64(2), int64(0), int64(0), nil, nil, nil, int64(1), "([price]*[qty]+(1))", int64(1), nil},
							{"opaque_comp", "int", int64(4), int64(10), int64(0), int64(1), int64(0), nil, nil, nil, int64(1), nil, int64(0), nil},
						},
					}}, nil
				case strings.Contains(query, "FROM sys.key_constraints kc"):
					if !strings.Contains(query, "ic.key_ordinal > 0") {
						t.Errorf("tableConstraints key_constraints query missing ic.key_ordinal > 0")
					}
					if !strings.Contains(query, "JOIN sys.indexes i") || !strings.Contains(query, "i.is_disabled") {
						t.Errorf("tableConstraints key_constraints query missing sys.indexes.is_disabled")
					}
					return []fakeResultSet{{
						cols: []fakeCol{{name: "name"}, {name: "type"}, {name: "sys"}, {name: "col"}, {name: "en"}},
						rows: [][]driver.Value{
							{"PK_orders", "PK", "0", "id", "1"},
							{"UQ_orders_disabled", "UQ", "0", "customer_id", "0"},
						},
					}}, nil
				case strings.Contains(query, "FROM sys.check_constraints cc"):
					return []fakeResultSet{{
						cols: []fakeCol{{name: "name"}, {name: "def"}, {name: "en"}, {name: "val"}, {name: "sys"}},
						rows: [][]driver.Value{
							{"CK_orders_cust", "([customer_id]>(0))", "1", "1", "0"},
							{"CK_orders_hidden", nil, "1", "1", "0"},
						},
					}}, nil
				case strings.Contains(query, "FROM sys.foreign_keys fk") && strings.Contains(query, "WHERE fk.parent_object_id"):
					return []fakeResultSet{{
						cols: []fakeCol{
							{name: "name"}, {name: "en"}, {name: "val"}, {name: "sys"}, {name: "del"},
							{name: "rs"}, {name: "rt"}, {name: "pc"}, {name: "rc"}, {name: "upd"},
						},
						rows: [][]driver.Value{
							{"FK_orders_cust", "1", "1", "0", "CASCADE", "dbo", "customers", "customer_id", "id", "SET NULL"},
						},
					}}, nil
				case strings.Contains(query, "FROM sys.indexes i"):
					if !strings.Contains(query, "ic.key_ordinal > 0") {
						t.Errorf("tableIndexes query missing ic.key_ordinal > 0")
					}
					return []fakeResultSet{{
						cols: []fakeCol{
							{name: "name"}, {name: "uniq"}, {name: "desc"}, {name: "status"}, {name: "kc"},
							{name: "col"}, {name: "is_desc"}, {name: "is_inc"}, {name: "filter"},
						},
						rows: [][]driver.Value{
							{"PK_orders", "1", "CLUSTERED", "VALID", "PK_orders", "id", "0", "0", nil},
							{"IX_orders_cust", "0", "NONCLUSTERED", "VALID", nil, "customer_id", "1", "0", "([customer_id] IS NOT NULL)"},
							{"IX_orders_cust", "0", "NONCLUSTERED", "VALID", nil, "note", "0", "1", "([customer_id] IS NOT NULL)"},
							{"IX_orders_cust", "0", "NONCLUSTERED", "VALID", nil, "total", "0", "1", "([customer_id] IS NOT NULL)"},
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
		for _, want := range []string{
			"[id] BIGINT IDENTITY(100,5) NOT NULL",
			"[fallback_id] INT IDENTITY(1,1) NOT NULL",
			"[note] NVARCHAR(MAX) DEFAULT (N'(')+(N')') NULL",
			"[subtotal] AS ([price]*[qty])",
			"[total] AS ([price]*[qty]+(1)) PERSISTED NOT NULL",
			"[opaque_comp] INT NULL",
			"CONSTRAINT [CK_orders_cust] CHECK ([customer_id]>(0))",
			"CREATE INDEX [IX_orders_cust] ON [dbo].[orders] ([customer_id] DESC) INCLUDE ([note], [total]) WHERE ([customer_id] IS NOT NULL);",
			"EXEC sys.sp_addextendedproperty @name = N'MS_Description', @value = N'Order''s table', @level0type = N'SCHEMA', @level0name = N'dbo', @level1type = N'TABLE', @level1name = N'orders';",
			"EXEC sys.sp_addextendedproperty @name = N'MS_Description', @value = N'Primary ID', @level0type = N'SCHEMA', @level0name = N'dbo', @level1type = N'TABLE', @level1name = N'orders', @level2type = N'COLUMN', @level2name = N'id';",
			"EXEC sys.sp_addextendedproperty @name = N'MS_Description', @value = N'Customer''s ID', @level0type = N'SCHEMA', @level0name = N'dbo', @level1type = N'TABLE', @level1name = N'orders', @level2type = N'COLUMN', @level2name = N'customer_id';",
			"EXEC sys.sp_addextendedproperty @name = N'MS_Description', @value = N'Computed subtotal', @level0type = N'SCHEMA', @level0name = N'dbo', @level1type = N'TABLE', @level1name = N'orders', @level2type = N'COLUMN', @level2name = N'subtotal';",
		} {
			if !strings.Contains(ddl, want) {
				t.Errorf("missing expected DDL fragment %q in:\n%s", want, ddl)
			}
		}
		if strings.Contains(ddl, "CK_orders_hidden") || strings.Contains(ddl, "CHECK ()") {
			t.Errorf("NULL check constraint definition must not emit CHECK (): \n%s", ddl)
		}
		wantFK := "ALTER TABLE [dbo].[orders] ADD CONSTRAINT [FK_orders_cust] FOREIGN KEY ([customer_id]) REFERENCES [dbo].[customers] ([id]) ON DELETE CASCADE ON UPDATE SET NULL;"
		if fkDDL != wantFK {
			t.Errorf("fkDDL mismatch:\ngot:  %q\nwant: %q", fkDDL, wantFK)
		}
	})

	t.Run("details reuses shared helpers, groups trigger events in Go, detects disabled PK/UQ, and avoids refPos key collisions", func(t *testing.T) {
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
							{name: "name"}, {name: "uniq"}, {name: "desc"}, {name: "status"}, {name: "kc"},
							{name: "col"}, {name: "is_desc"}, {name: "is_inc"}, {name: "filter"},
						},
						rows: [][]driver.Value{
							{"PK_orders", "1", "CLUSTERED", "VALID", "PK_orders", "id", "0", "0", nil},
							{"IX_orders_cov", "0", "NONCLUSTERED", "VALID", nil, "customer_id", "0", "0", "([active]=(1))"},
							{"IX_orders_cov", "0", "NONCLUSTERED", "VALID", nil, "note", "0", "1", "([active]=(1))"},
						},
					}}, nil
				case strings.Contains(query, "FROM sys.key_constraints kc"):
					return []fakeResultSet{{
						cols: []fakeCol{{name: "name"}, {name: "type"}, {name: "sys"}, {name: "col"}, {name: "en"}},
						rows: [][]driver.Value{
							{"PK_orders", "PK", "0", "id", "1"},
							{"UQ_orders_code", "UQ", "0", "code", "0"},
						},
					}}, nil
				case strings.Contains(query, "FROM sys.check_constraints cc"):
					return []fakeResultSet{{
						cols: []fakeCol{{name: "name"}, {name: "def"}, {name: "en"}, {name: "val"}, {name: "sys"}},
						rows: [][]driver.Value{{"CK_hidden", nil, "1", "1", "0"}},
					}}, nil
				case strings.Contains(query, "WHERE fk.parent_object_id"):
					return []fakeResultSet{{
						cols: []fakeCol{
							{name: "name"}, {name: "en"}, {name: "val"}, {name: "sys"}, {name: "del"},
							{name: "rs"}, {name: "rt"}, {name: "pc"}, {name: "rc"}, {name: "upd"},
						},
						rows: [][]driver.Value{
							{"FK_parent", "1", "1", "0", "NO ACTION", "dbo", "customers", "cust_id", "id", "CASCADE"},
						},
					}}, nil
				case strings.Contains(query, "WHERE fk.referenced_object_id"):
					// Two distinct FKs whose naive `schema.table.fk` concat would both be "a.b.c.fk":
					return []fakeResultSet{{
						cols: []fakeCol{{name: "name"}, {name: "ps"}, {name: "pt"}, {name: "en"}, {name: "del"}, {name: "pc"}, {name: "rc"}},
						rows: [][]driver.Value{
							{"fk", "a", "b.c", "1", "NO ACTION", "col1", "id"},
							{"fk", "a.b", "c", "1", "CASCADE", "col2", "id"},
						},
					}}, nil
				case strings.Contains(query, "FROM sys.triggers tr"):
					if strings.Contains(query, "STRING_AGG") {
						t.Errorf("tableTriggers must not use STRING_AGG (breaks SQL Server 2012-2016)")
					}
					if !strings.Contains(query, "LEFT JOIN sys.trigger_events") {
						t.Errorf("tableTriggers must LEFT JOIN sys.trigger_events")
					}
					return []fakeResultSet{{
						cols: []fakeCol{{name: "name"}, {name: "timing"}, {name: "event"}, {name: "en"}, {name: "src"}},
						rows: [][]driver.Value{
							{"TR_orders_audit", "AFTER", "INSERT", "1", "CREATE TRIGGER TR_orders_audit ON dbo.orders AFTER INSERT, UPDATE AS BEGIN SET NOCOUNT ON; END"},
							{"TR_orders_audit", "AFTER", "UPDATE", "1", "CREATE TRIGGER TR_orders_audit ON dbo.orders AFTER INSERT, UPDATE AS BEGIN SET NOCOUNT ON; END"},
							{"TR_orders_empty", "AFTER", nil, "0", ""},
						},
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
		// IndexInfo.Columns must exclude INCLUDE columns; wire JSON must not include internal fields.
		if len(det.Indexes) != 2 || len(det.Indexes[1].Columns) != 1 || det.Indexes[1].Columns[0].Name != "customer_id" {
			t.Fatalf("unexpected indexes: %+v", det.Indexes)
		}
		if rawIdx, err := json.Marshal(det.Indexes[1]); err != nil || strings.Contains(string(rawIdx), "IncludeColumns") || strings.Contains(string(rawIdx), "Filter") {
			t.Errorf("IndexInfo JSON leaked internal fields: err=%v json=%s", err, rawIdx)
		}
		// PK enabled=true, UQ disabled -> enabled=false, check constraint with NULL def -> Condition==nil
		if len(det.Constraints) != 4 {
			t.Fatalf("expected 4 constraints, got %+v", det.Constraints)
		}
		if !det.Constraints[0].Enabled || det.Constraints[1].Enabled {
			t.Errorf("expected PK enabled=true and UQ enabled=false, got %+v", det.Constraints[:2])
		}
		if det.Constraints[2].Kind != "check" || det.Constraints[2].Condition != nil {
			t.Errorf("expected NULL check definition to yield nil Condition, got %+v", det.Constraints[2])
		}
		if rawFK, err := json.Marshal(det.Constraints[3].References); err != nil || strings.Contains(string(rawFK), "OnUpdate") {
			t.Errorf("ForeignKeyTarget JSON leaked internal OnUpdate field: err=%v json=%s", err, rawFK)
		}
		// refPos struct key keeps colliding dot names distinct:
		if len(det.ReferencedBy) != 2 || det.ReferencedBy[0].Schema != "a" || det.ReferencedBy[0].Table != "b.c" || det.ReferencedBy[1].Schema != "a.b" || det.ReferencedBy[1].Table != "c" {
			t.Errorf("refPos struct key collision: %+v", det.ReferencedBy)
		}
		// Trigger events grouped in Go:
		if len(det.Triggers) != 2 || det.Triggers[0].Event != "INSERT, UPDATE" || det.Triggers[1].Event != "" || det.Triggers[1].Enabled {
			t.Errorf("unexpected triggers: %+v", det.Triggers)
		}
	})

	t.Run("details loads indexes and triggers for views too", func(t *testing.T) {
		h := &fakeHandler{
			onQuery: func(query string, _ []driver.NamedValue) ([]fakeResultSet, error) {
				switch {
				case strings.Contains(query, "FROM sys.objects o"):
					return []fakeResultSet{{
						cols: []fakeCol{
							{name: "id"}, {name: "type"}, {name: "created"}, {name: "modified"}, {name: "comment"}, {name: "viewdef"},
						},
						rows: [][]driver.Value{
							{"99", "V", "2026-01-01 00:00:00", "2026-01-02 00:00:00", "Active orders view", "CREATE VIEW dbo.v_orders WITH SCHEMABINDING AS SELECT id FROM dbo.orders"},
						},
					}}, nil
				case strings.Contains(query, "FROM sys.indexes i"):
					return []fakeResultSet{{
						cols: []fakeCol{
							{name: "name"}, {name: "uniq"}, {name: "desc"}, {name: "status"}, {name: "kc"},
							{name: "col"}, {name: "is_desc"}, {name: "is_inc"}, {name: "filter"},
						},
						rows: [][]driver.Value{
							{"IX_v_orders_id", "1", "CLUSTERED", "VALID", nil, "id", "0", "0", nil},
						},
					}}, nil
				case strings.Contains(query, "FROM sys.triggers tr"):
					return []fakeResultSet{{
						cols: []fakeCol{{name: "name"}, {name: "timing"}, {name: "event"}, {name: "en"}, {name: "src"}},
						rows: [][]driver.Value{
							{"TR_v_orders_ins", "INSTEAD OF", "INSERT", "1", "CREATE TRIGGER TR_v_orders_ins ON dbo.v_orders INSTEAD OF INSERT AS BEGIN SET NOCOUNT ON; END"},
							{"TR_v_orders_ins", "INSTEAD OF", "DELETE", "1", "CREATE TRIGGER TR_v_orders_ins ON dbo.v_orders INSTEAD OF INSERT AS BEGIN SET NOCOUNT ON; END"},
						},
					}}, nil
				default:
					t.Errorf("view details ran unexpected table-only query: %s", query)
					return []fakeResultSet{{}}, nil
				}
			},
		}
		_, _, s := newFakeSession(t, h)
		det, err := details(s, "dbo", "v_orders")
		if err != nil {
			t.Fatalf("view details failed: %v", err)
		}
		if det.ViewQuery == nil || !strings.Contains(*det.ViewQuery, "CREATE VIEW") {
			t.Errorf("expected view query, got %+v", det.ViewQuery)
		}
		if len(det.Indexes) != 1 || det.Indexes[0].Name != "IX_v_orders_id" || !det.Indexes[0].Unique {
			t.Errorf("expected indexed view index to be loaded, got %+v", det.Indexes)
		}
		if len(det.Triggers) != 1 || det.Triggers[0].Timing != "INSTEAD OF" || det.Triggers[0].Event != "INSERT, DELETE" {
			t.Errorf("expected view INSTEAD OF trigger to be loaded, got %+v", det.Triggers)
		}
	})

	t.Run("DescribeTable filters partition columns with key_ordinal > 0", func(t *testing.T) {
		h := &fakeHandler{
			onQuery: func(query string, _ []driver.NamedValue) ([]fakeResultSet, error) {
				if !strings.Contains(query, "ic.key_ordinal > 0") {
					t.Errorf("DescribeTable PK subquery missing ic.key_ordinal > 0: %s", query)
				}
				return []fakeResultSet{{
					cols: []fakeCol{
						{name: "name"}, {name: "type"}, {name: "max_len"}, {name: "prec"}, {name: "scale"},
						{name: "nullable"}, {name: "def"}, {name: "pk"}, {name: "comment"}, {name: "otype"},
					},
					rows: [][]driver.Value{
						{"id", "bigint", int64(8), int64(19), int64(0), int64(0), nil, int64(1), nil, "U"},
					},
				}}, nil
			},
		}
		d, id, _ := newFakeSession(t, h)
		desc, err := d.DescribeTable(id, "dbo", "orders")
		if err != nil || len(desc.Columns) != 1 || !desc.Columns[0].PrimaryKey {
			t.Fatalf("DescribeTable unexpected result: desc=%+v err=%v", desc, err)
		}
	})
}

func TestRunQueryExplainTxPoisonCloseAndRowsAffected(t *testing.T) {
	t.Run("EXPLAIN ANALYZE begins tx for DML when autoCommit is off, not for SELECT/DDL", func(t *testing.T) {
		h := &fakeHandler{
			onQuery: func(string, []driver.NamedValue) ([]fakeResultSet, error) {
				return []fakeResultSet{{
					cols: []fakeCol{{name: "StmtText", dbType: "NVARCHAR"}, {name: "PhysicalOp", dbType: "NVARCHAR"}},
					rows: [][]driver.Value{{"  |--Table Update", "Table Update"}},
				}}, nil
			},
		}
		_, _, s := newFakeSession(t, h)
		s.autoCommit = false

		resSel, err := runQuery(context.Background(), s, QueryRequest{
			QueryID: "q-sel", SQL: "EXPLAIN ANALYZE SELECT * FROM dbo.t", MaxRows: 10, AllowMutation: true,
		})
		if err != nil {
			t.Fatalf("EXPLAIN ANALYZE SELECT failed: %v", err)
		}
		if resSel.InTransaction {
			t.Fatalf("EXPLAIN ANALYZE SELECT must not begin tx")
		}

		resDDL, err := runQuery(context.Background(), s, QueryRequest{
			QueryID: "q-ddl", SQL: "EXPLAIN ANALYZE CREATE TABLE dbo.tmp (id INT)", MaxRows: 10, AllowMutation: true,
		})
		if err != nil {
			t.Fatalf("EXPLAIN ANALYZE DDL failed: %v", err)
		}
		if resDDL.InTransaction {
			t.Fatalf("EXPLAIN ANALYZE DDL must not begin tx")
		}

		resDML, err := runQuery(context.Background(), s, QueryRequest{
			QueryID: "q-dml", SQL: "EXPLAIN ANALYZE UPDATE dbo.t SET a = 1", MaxRows: 10, AllowMutation: true,
		})
		if err != nil {
			t.Fatalf("EXPLAIN ANALYZE UPDATE failed: %v", err)
		}
		if !resDML.InTransaction {
			t.Fatalf("EXPLAIN ANALYZE UPDATE must begin tx when autoCommit is false")
		}
		begins, _, _, _ := h.counts()
		if begins != 1 {
			t.Fatalf("expected exactly 1 tx Begin, got %d", begins)
		}
	})

	t.Run("non-transactional admin verbs never call s.begin()", func(t *testing.T) {
		verbs := []string{
			"BACKUP DATABASE app TO DISK = '/tmp/a.bak'",
			"RESTORE DATABASE app FROM DISK = '/tmp/a.bak'",
			"RECONFIGURE",
			"KILL 55",
			"SHUTDOWN",
		}
		for _, sqlText := range verbs {
			h := &fakeHandler{}
			_, _, s := newFakeSession(t, h)
			s.autoCommit = false
			res, err := runQuery(context.Background(), s, QueryRequest{
				QueryID: "q-admin", SQL: sqlText, MaxRows: 10, AllowMutation: true,
			})
			if err != nil {
				t.Fatalf("%s failed: %v", sqlText, err)
			}
			begins, _, _, _ := h.counts()
			if begins != 0 || res.InTransaction {
				t.Errorf("%s must not begin a transaction: begins=%d inTx=%v", sqlText, begins, res.InTransaction)
			}
		}
	})

	t.Run("poisoned SHOWPLAN_TEXT OFF or STATISTICS PROFILE OFF closes connection cleanly", func(t *testing.T) {
		cases := []struct {
			name       string
			sql        string
			failOffSQL string
			autoCommit bool
		}{
			{"SHOWPLAN_TEXT OFF failure", "EXPLAIN SELECT 1", "SET SHOWPLAN_TEXT OFF", true},
			{"STATISTICS PROFILE OFF failure", "EXPLAIN ANALYZE SELECT 1", "SET STATISTICS PROFILE OFF", true},
			{"STATISTICS PROFILE OFF failure inside active tx", "EXPLAIN ANALYZE UPDATE dbo.t SET a = 1", "SET STATISTICS PROFILE OFF", false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				h := &fakeHandler{
					onExec: func(query string, _ []driver.NamedValue) (int64, error) {
						if query == tc.failOffSQL {
							return 0, errors.New("connection reset during reset")
						}
						return 0, nil
					},
					onQuery: func(string, []driver.NamedValue) ([]fakeResultSet, error) {
						return []fakeResultSet{{
							cols: []fakeCol{{name: "StmtText", dbType: "NVARCHAR"}, {name: "PhysicalOp", dbType: "NVARCHAR"}},
							rows: [][]driver.Value{{"  |--Scan", "Scan"}},
						}}, nil
					},
				}
				_, _, s := newFakeSession(t, h)
				s.autoCommit = tc.autoCommit
				_, err := runQuery(context.Background(), s, QueryRequest{
					QueryID: "q-poison", SQL: tc.sql, MaxRows: 10, AllowMutation: true,
				})
				if err == nil {
					t.Fatalf("expected error when %s fails", tc.failOffSQL)
				}
				_, _, rollbacks, closes := h.counts()
				if closes == 0 {
					t.Fatalf("expected poisoned driver.Conn to be closed")
				}
				if !tc.autoCommit && rollbacks == 0 {
					t.Fatalf("expected active tx to be rolled back on poison close")
				}
				// Subsequent query must fail immediately rather than running on a showplan-stuck connection.
				if _, nextErr := runQuery(context.Background(), s, QueryRequest{QueryID: "q-next", SQL: "SELECT 1", MaxRows: 10}); nextErr == nil {
					t.Fatalf("expected subsequent query on poisoned closed session to fail")
				}
			})
		}
	})

	t.Run("UPDATE SET output = 1 uses ExecContext and RowsAffected guards negative counts", func(t *testing.T) {
		var retCount int64 = 3
		h := &fakeHandler{
			onExec: func(string, []driver.NamedValue) (int64, error) {
				return retCount, nil
			},
		}
		_, _, s := newFakeSession(t, h)

		res, err := runQuery(context.Background(), s, QueryRequest{
			QueryID: "q-upd", SQL: "UPDATE dbo.t SET output = 1 WHERE id = 2", MaxRows: 10, AllowMutation: true,
		})
		if err != nil {
			t.Fatalf("UPDATE SET output = 1 failed: %v", err)
		}
		if len(h.queries) != 0 || len(h.execs) != 1 {
			t.Fatalf("UPDATE SET output = 1 must use ExecContext, queries=%v execs=%v", h.queries, h.execs)
		}
		if res.RowsAffected == nil || *res.RowsAffected != 3 {
			t.Fatalf("expected RowsAffected=3, got %v", res.RowsAffected)
		}

		// Negative RowsAffected (e.g. SET NOCOUNT ON / DDL) must be omitted as null so u64 IPC never breaks.
		retCount = -1
		resNeg, err := runQuery(context.Background(), s, QueryRequest{
			QueryID: "q-neg", SQL: "CREATE TABLE dbo.x (id INT)", MaxRows: 10, AllowMutation: true,
		})
		if err != nil {
			t.Fatalf("CREATE TABLE failed: %v", err)
		}
		if resNeg.RowsAffected != nil {
			t.Fatalf("expected nil RowsAffected for negative driver count, got %d", *resNeg.RowsAffected)
		}
		raw, err := json.Marshal(resNeg)
		if err != nil || !strings.Contains(string(raw), `"rowsAffected":null`) {
			t.Fatalf("expected rowsAffected:null in JSON, err=%v raw=%s", err, raw)
		}

		// Zero RowsAffected is valid and preserved.
		retCount = 0
		resZero, err := runQuery(context.Background(), s, QueryRequest{
			QueryID: "q-zero", SQL: "DELETE FROM dbo.t WHERE 1 = 0", MaxRows: 10, AllowMutation: true,
		})
		if err != nil || resZero.RowsAffected == nil || *resZero.RowsAffected != 0 {
			t.Fatalf("expected RowsAffected=0, got res=%+v err=%v", resZero, err)
		}
	})
}

func TestMssqlQueryErrorWithServerContext(t *testing.T) {
	err := queryErrorWithContext(
		mssql.Error{Number: 208, Message: "Invalid object name 'dbo.missing'."},
		"q1",
		"Microsoft SQL Server 2022 (RTM-CU12) - 16.0.4115.5",
		"describe_table",
	)
	if err.SQLState == nil || *err.SQLState != "MSSQL-208" {
		t.Fatalf("expected MSSQL-208, got %#v", err.SQLState)
	}
	if !strings.Contains(err.Message, "server: Microsoft SQL Server 2022") || !strings.Contains(err.Message, "MSSQL-208") || !strings.Contains(err.Message, "op: describe_table") {
		t.Fatalf("missing server/op diagnostic context: %q", err.Message)
	}
}
