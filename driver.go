// Pure-Go Microsoft SQL Server driver backed by github.com/microsoft/go-mssqldb
// (zero ODBC / zero FreeTDS / zero CGo required).
package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mssql "github.com/microsoft/go-mssqldb"
)

const connectTimeout = 20 * time.Second

type session struct {
	db         *sql.DB
	conn       *sql.Conn
	user       string
	database   string
	serverInfo string
	opMu       sync.Mutex
	mu         sync.Mutex
	autoCommit bool
	tx         *sql.Tx
}

func (s *session) queryErr(err error, queryID, op string) *DatabaseError {
	return queryErrorWithContext(err, queryID, s.serverInfo, op)
}

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func (s *session) on() queryer {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tx != nil {
		return s.tx
	}
	return s.conn
}

func (s *session) inTransaction() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tx != nil
}

func (s *session) begin() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.autoCommit || s.tx != nil {
		return nil
	}
	tx, err := s.conn.BeginTx(context.Background(), nil)
	if err == nil {
		s.tx = tx
	}
	return err
}

func (s *session) end(commit bool) error {
	s.mu.Lock()
	tx := s.tx
	s.tx = nil
	s.mu.Unlock()
	if tx == nil {
		return nil
	}
	if commit {
		return tx.Commit()
	}
	return tx.Rollback()
}

type queryKey struct{ connection, query string }

type MssqlDriver struct {
	lock     sync.Mutex
	sessions map[string]*session
	running  map[queryKey]context.CancelFunc
	next     atomic.Uint64
}

func NewMssqlDriver() *MssqlDriver {
	return &MssqlDriver{
		sessions: map[string]*session{},
		running:  map[queryKey]context.CancelFunc{},
	}
}

func connectURL(config ConnectionConfig, password *string) (string, error) {
	if config.Kind != "mssql" {
		return "", invalidConfig(fmt.Sprintf("expected an mssql config, got %s", config.Kind))
	}
	rawHost := strings.TrimSpace(config.Host)
	if rawHost == "" {
		return "", invalidConfig("host is required")
	}
	hostPart, instance := rawHost, ""
	if idx := strings.IndexByte(rawHost, '\\'); idx >= 0 {
		hostPart = strings.TrimSpace(rawHost[:idx])
		instance = strings.TrimSpace(rawHost[idx+1:])
		if hostPart == "" {
			return "", invalidConfig("host is required")
		}
	}
	if instance != "" {
		if config.Port < 0 || config.Port > 65535 {
			return "", invalidConfig("port must be between 0 and 65535")
		}
	} else if config.Port <= 0 || config.Port > 65535 {
		return "", invalidConfig("port is required")
	}
	if strings.TrimSpace(config.User) == "" {
		return "", invalidConfig("user is required")
	}
	if password == nil {
		return "", invalidConfig("password is required")
	}
	if config.SSLMode != "" && config.SSLMode != "disable" && config.SSLMode != "prefer" && config.SSLMode != "require" {
		return "", invalidConfig("unsupported sslMode: " + config.SSLMode)
	}

	q := url.Values{}
	q.Set("dial timeout", "20")
	q.Set("app name", "Docklet")
	if db := strings.TrimSpace(config.Database); db != "" {
		q.Set("database", db)
	}
	switch config.SSLMode {
	case "disable", "":
		q.Set("encrypt", "disable")
	case "require", "prefer":
		q.Set("encrypt", "true")
		q.Set("TrustServerCertificate", "true")
	}

	hostField := hostPart
	if config.Port > 0 {
		hostField = net.JoinHostPort(hostPart, strconv.Itoa(config.Port))
	} else if strings.Contains(hostPart, ":") && !strings.HasPrefix(hostPart, "[") {
		hostField = "[" + hostPart + "]"
	}

	u := &url.URL{
		Scheme:   "sqlserver",
		User:     url.UserPassword(strings.TrimSpace(config.User), *password),
		Host:     hostField,
		RawQuery: q.Encode(),
	}
	if instance != "" {
		u.Path = "/" + instance
	}
	return u.String(), nil
}

func dialOnce(config ConnectionConfig, password *string) (*session, error) {
	dsn, err := connectURL(config, password)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlserver", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err == nil {
		err = conn.PingContext(ctx)
	}
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		db.Close()
		return nil, err
	}
	return &session{
		db:         db,
		conn:       conn,
		user:       strings.TrimSpace(config.User),
		database:   strings.TrimSpace(config.Database),
		autoCommit: true,
	}, nil
}

func shouldFallbackToPlaintext(err error) bool {
	if err == nil {
		return false
	}
	var de *DatabaseError
	if errors.As(err, &de) {
		return false
	}
	var me mssql.Error
	if errors.As(err, &me) {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return false
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if opErr.Op == "dial" {
			return false
		}
		if opErr.Op == "read" || opErr.Op == "write" {
			return true
		}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var recErr tls.RecordHeaderError
	if errors.As(err, &recErr) {
		return true
	}
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) {
		return true
	}
	lower := strings.ToLower(err.Error())
	for _, needle := range []string{
		"server does not support encryption",
		"encrypt negotiation failed",
		"tls",
		"ssl",
		"handshake",
		"x509",
		"certificate",
		"encryption",
		"connection reset",
		"broken pipe",
		"unexpected eof",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func openSessionWith(config ConnectionConfig, password *string, dial func(ConnectionConfig, *string) (*session, error)) (*session, error) {
	s, err := dial(config, password)
	if err == nil {
		return s, nil
	}
	if config.SSLMode == "prefer" && shouldFallbackToPlaintext(err) {
		plain := config
		plain.SSLMode = "disable"
		fb, ferr := dial(plain, password)
		if ferr == nil {
			return fb, nil
		}
		fbErr := connectError(ferr)
		if fbErr.Code == "authenticationFailed" {
			return nil, fbErr
		}
		tlsErr := connectError(err)
		return nil, &DatabaseError{
			Code:    "connectionFailed",
			Message: fmt.Sprintf("TLS connection failed (%s); plaintext fallback also failed: %s", tlsErr.Message, fbErr.Message),
		}
	}
	return nil, connectError(err)
}

func openSession(config ConnectionConfig, password *string) (*session, error) {
	return openSessionWith(config, password, dialOnce)
}

// poisonClose discards and closes the underlying connection without acquiring s.opMu
// (caller must already hold s.opMu). Used when session-level state (e.g. SHOWPLAN)
// cannot be restored cleanly.
func (s *session) poisonClose() {
	_ = s.end(false)
	if s.conn != nil {
		_ = s.conn.Raw(func(any) error { return driver.ErrBadConn })
		_ = s.conn.Close()
	}
	if s.db != nil {
		_ = s.db.Close()
	}
}

func (s *session) close() error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	_ = s.end(false)
	_ = s.conn.Close()
	return s.db.Close()
}

func (s *session) strings(query string, args ...any) ([]string, error) {
	rows, err := s.text(query, args...)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(rows))
	for i, row := range rows {
		out[i] = row[0].String
	}
	return out, nil
}

func (s *session) text(query string, args ...any) ([][]sql.NullString, error) {
	rows, err := s.on().QueryContext(context.Background(), query, args...)
	if err != nil {
		return nil, s.queryErr(err, "", "metadata")
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, s.queryErr(err, "", "metadata")
	}
	targets := make([]any, len(cols))
	out := [][]sql.NullString{}
	for rows.Next() {
		row := make([]sql.NullString, len(cols))
		for i := range row {
			targets[i] = &row[i]
		}
		if err := rows.Scan(targets...); err != nil {
			return nil, s.queryErr(err, "", "metadata")
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, s.queryErr(err, "", "metadata")
	}
	return out, nil
}

func (s *session) serverVersion() *string {
	if s.serverInfo != "" {
		v := s.serverInfo
		return &v
	}
	if found, err := s.strings("SELECT CAST(@@VERSION AS NVARCHAR(512))"); err == nil && len(found) > 0 && strings.TrimSpace(found[0]) != "" {
		first := strings.TrimSpace(strings.SplitN(found[0], "\n", 2)[0])
		s.serverInfo = first
		return &first
	}
	return nil
}

func (d *MssqlDriver) session(id string) (*session, error) {
	d.lock.Lock()
	defer d.lock.Unlock()
	if s, ok := d.sessions[id]; ok {
		return s, nil
	}
	return nil, &DatabaseError{Code: "unknownConnection", Connection: id}
}

func withSession[T any](d *MssqlDriver, id string, fn func(*session) (T, error)) (T, error) {
	s, err := d.session(id)
	if err != nil {
		var zero T
		return zero, err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return fn(s)
}

func (d *MssqlDriver) Check() (string, error) {
	return "纯 Go 实现（go-mssqldb），无需 ODBC 或 FreeTDS", nil
}

func (d *MssqlDriver) Connect(config ConnectionConfig, password *string) (ConnectionSummary, error) {
	s, err := openSession(config, password)
	if err != nil {
		return ConnectionSummary{}, err
	}
	id := fmt.Sprintf("mssql-%d", d.next.Add(1))
	d.lock.Lock()
	d.sessions[id] = s
	d.lock.Unlock()
	return ConnectionSummary{ID: id, Kind: "mssql", ServerVersion: s.serverVersion()}, nil
}

func (d *MssqlDriver) TestConnection(config ConnectionConfig, password *string) (ConnectionSummary, error) {
	s, err := openSession(config, password)
	if err != nil {
		return ConnectionSummary{}, err
	}
	defer s.close()
	return ConnectionSummary{ID: "test", Kind: "mssql", ServerVersion: s.serverVersion()}, nil
}

func (d *MssqlDriver) Disconnect(id string) error {
	d.lock.Lock()
	s, ok := d.sessions[id]
	delete(d.sessions, id)
	var cancels []context.CancelFunc
	for key, cancel := range d.running {
		if key.connection == id {
			cancels = append(cancels, cancel)
		}
	}
	d.lock.Unlock()
	if !ok {
		return &DatabaseError{Code: "unknownConnection", Connection: id}
	}
	for _, cancel := range cancels {
		cancel()
	}
	if err := s.close(); err != nil {
		return connectError(err)
	}
	return nil
}

func (d *MssqlDriver) ListSchemas(id string) ([]SchemaInfo, error) {
	return withSession(d, id, func(s *session) ([]SchemaInfo, error) {
		names, err := s.strings(`
			SELECT s.name
			FROM sys.schemas s
			WHERE s.name = SCHEMA_NAME()
			   OR s.name = 'dbo'
			   OR (
			     s.name NOT IN (
			       'sys', 'INFORMATION_SCHEMA', 'guest',
			       'db_owner', 'db_accessadmin', 'db_securityadmin', 'db_ddladmin',
			       'db_backupoperator', 'db_datareader', 'db_datawriter',
			       'db_denydatareader', 'db_denydatawriter'
			     )
			     AND EXISTS (
			       SELECT 1 FROM sys.objects o
			       WHERE o.schema_id = s.schema_id AND o.type IN ('U', 'V', 'P', 'FN', 'IF', 'TF', 'SO') AND o.is_ms_shipped = 0
			     )
			   )
			ORDER BY CASE WHEN s.name = SCHEMA_NAME() THEN 0 WHEN s.name = 'dbo' THEN 1 ELSE 2 END, s.name`)
		if err != nil {
			return nil, err
		}
		out := make([]SchemaInfo, len(names))
		for i, name := range names {
			out[i] = SchemaInfo{Name: name}
		}
		return out, nil
	})
}

func (d *MssqlDriver) objects(id, schema, kind, query string) ([]TableInfo, error) {
	return withSession(d, id, func(s *session) ([]TableInfo, error) {
		names, err := s.strings(query, sql.Named("p1", schema))
		if err != nil {
			return nil, err
		}
		out := make([]TableInfo, len(names))
		for i, name := range names {
			out[i] = TableInfo{Schema: schema, Name: name, Kind: kind}
		}
		return out, nil
	})
}

func (d *MssqlDriver) ListTables(id, schema string) ([]TableInfo, error) {
	return d.objects(id, schema, "table", `
		SELECT t.name
		FROM sys.tables t
		JOIN sys.schemas s ON s.schema_id = t.schema_id
		WHERE s.name = @p1 AND t.is_ms_shipped = 0
		ORDER BY t.name`)
}

func (d *MssqlDriver) ListViews(id, schema string) ([]TableInfo, error) {
	return d.objects(id, schema, "view", `
		SELECT v.name
		FROM sys.views v
		JOIN sys.schemas s ON s.schema_id = v.schema_id
		WHERE s.name = @p1 AND v.is_ms_shipped = 0
		ORDER BY v.name`)
}

func trimDefaultParens(s string) string {
	t := strings.TrimSpace(s)
	for len(t) >= 2 && t[0] == '(' && t[len(t)-1] == ')' {
		depth := 0
		balanced := true
		for i := 0; i < len(t)-1; i++ {
			switch t[i] {
			case '\'':
				closed := false
				for i++; i < len(t)-1; i++ {
					if t[i] == '\'' {
						if i+1 < len(t)-1 && t[i+1] == '\'' {
							i++
							continue
						}
						closed = true
						break
					}
				}
				if !closed {
					balanced = false
				}
			case '"':
				closed := false
				for i++; i < len(t)-1; i++ {
					if t[i] == '"' {
						if i+1 < len(t)-1 && t[i+1] == '"' {
							i++
							continue
						}
						closed = true
						break
					}
				}
				if !closed {
					balanced = false
				}
			case '[':
				closed := false
				for i++; i < len(t)-1; i++ {
					if t[i] == ']' {
						if i+1 < len(t)-1 && t[i+1] == ']' {
							i++
							continue
						}
						closed = true
						break
					}
				}
				if !closed {
					balanced = false
				}
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					balanced = false
				}
			}
			if !balanced {
				break
			}
		}
		if !balanced || depth != 1 {
			break
		}
		t = strings.TrimSpace(t[1 : len(t)-1])
	}
	return t
}

func (d *MssqlDriver) DescribeTable(id, schema, table string) (TableDescription, error) {
	return withSession(d, id, func(s *session) (TableDescription, error) {
		rows, err := s.on().QueryContext(context.Background(), `
			SELECT c.name,
			       t.name AS type_name,
			       CAST(c.max_length AS BIGINT),
			       CAST(c.precision AS BIGINT),
			       CAST(c.scale AS BIGINT),
			       CASE WHEN c.is_nullable = 1 THEN 1 ELSE 0 END,
			       dc.definition,
			       CASE WHEN pk.column_id IS NULL THEN 0 ELSE 1 END,
			       CAST(ep.value AS NVARCHAR(4000)),
			       o.type
			FROM sys.objects o
			JOIN sys.schemas sc ON sc.schema_id = o.schema_id
			JOIN sys.columns c ON c.object_id = o.object_id
			JOIN sys.types t ON t.user_type_id = c.user_type_id
			LEFT JOIN sys.default_constraints dc ON dc.object_id = c.default_object_id
			LEFT JOIN (
				SELECT ic.object_id, ic.column_id
				FROM sys.indexes i
				JOIN sys.index_columns ic
				  ON ic.object_id = i.object_id AND ic.index_id = i.index_id AND ic.is_included_column = 0 AND ic.key_ordinal > 0
				WHERE i.is_primary_key = 1
			) pk ON pk.object_id = c.object_id AND pk.column_id = c.column_id
			LEFT JOIN sys.extended_properties ep
			  ON ep.class = 1 AND ep.major_id = c.object_id AND ep.minor_id = c.column_id AND ep.name = 'MS_Description'
			WHERE sc.name = @p1 AND o.name = @p2 AND o.type IN ('U', 'V')
			ORDER BY c.column_id`, sql.Named("p1", schema), sql.Named("p2", table))
		if err != nil {
			return TableDescription{}, s.queryErr(err, "", "describe_table")
		}
		defer rows.Close()

		columns := []ColumnInfo{}
		objType := "U"
		for rows.Next() {
			var (
				name, typeName          string
				maxLen, precision, scale int64
				nullable, pk            int64
				defaultValue, comment   sql.NullString
				oType                   string
			)
			if err := rows.Scan(&name, &typeName, &maxLen, &precision, &scale, &nullable, &defaultValue, &pk, &comment, &oType); err != nil {
				return TableDescription{}, s.queryErr(err, "", "describe_table")
			}
			objType = strings.TrimSpace(oType)
			col := ColumnInfo{
				Name:       name,
				DataType:   formatColumnType(typeName, maxLen, precision, scale),
				Nullable:   nullable == 1,
				PrimaryKey: pk == 1,
			}
			if defaultValue.Valid {
				def := trimDefaultParens(defaultValue.String)
				if def != "" {
					col.DefaultValue = &def
				}
			}
			if comment.Valid && strings.TrimSpace(comment.String) != "" {
				cm := strings.TrimSpace(comment.String)
				col.Comment = &cm
			}
			columns = append(columns, col)
		}
		if err := rows.Err(); err != nil {
			return TableDescription{}, s.queryErr(err, "", "describe_table")
		}
		if len(columns) == 0 {
			return TableDescription{}, &DatabaseError{Code: "query", Message: fmt.Sprintf("table or view %s.%s not found", schema, table)}
		}
		kind := "table"
		if objType == "V" {
			kind = "view"
		}
		return TableDescription{Table: TableInfo{Schema: schema, Name: table, Kind: kind}, Columns: columns}, nil
	})
}

func (d *MssqlDriver) ExecuteQuery(id string, request QueryRequest) (QueryResult, error) {
	if isMutation(request.SQL) && !request.AllowMutation {
		return QueryResult{}, &DatabaseError{Code: "mutationNotConfirmed"}
	}
	s, err := d.session(id)
	if err != nil {
		return QueryResult{}, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	key := queryKey{id, request.QueryID}
	d.lock.Lock()
	d.running[key] = cancel
	d.lock.Unlock()
	defer func() {
		d.lock.Lock()
		delete(d.running, key)
		d.lock.Unlock()
		cancel()
	}()
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if ctx.Err() != nil {
		return QueryResult{}, &DatabaseError{Code: "cancelled", Query: request.QueryID}
	}
	return runQuery(ctx, s, request)
}

func scanRows(rows *sql.Rows, request QueryRequest, result *QueryResult) error {
	types, err := rows.ColumnTypes()
	if err != nil {
		return err
	}
	result.Columns = make([]QueryColumn, len(types))
	result.Rows = make([][]Value, 0, min(max(int(request.MaxRows), 1), 1024))
	metas := make([]columnMeta, len(types))
	raw := make([]any, len(types))
	targets := make([]any, len(types))
	for i, c := range types {
		result.Columns[i] = QueryColumn{Name: c.Name(), DataType: resultType(c)}
		metas[i] = newColumnMeta(c)
		targets[i] = &raw[i]
	}
	for rows.Next() {
		if uint32(len(result.Rows)) >= request.MaxRows {
			result.Truncated = true
			break
		}
		if err := rows.Scan(targets...); err != nil {
			return err
		}
		row := make([]Value, len(types))
		for i, v := range raw {
			row[i] = cellWithMeta(v, metas[i])
		}
		result.Rows = append(result.Rows, row)
	}
	return rows.Err()
}

func isStatisticsProfileColumns(cols []QueryColumn) bool {
	var hasStmtText, hasPhysicalOp bool
	for _, c := range cols {
		if strings.EqualFold(c.Name, "StmtText") {
			hasStmtText = true
		} else if strings.EqualFold(c.Name, "PhysicalOp") {
			hasPhysicalOp = true
		}
	}
	return hasStmtText && hasPhysicalOp
}

// scanShowplanRows scans SET SHOWPLAN_TEXT ON output. SQL Server emits RS1 (echoed SQL)
// and RS2 (actual `|--...` plan tree); scanning RS1 first preserves it as a fallback when
// only one result set is returned while draining RS1 so go-mssqldb discovers RS2.
func scanShowplanRows(rows *sql.Rows, request QueryRequest, result *QueryResult) error {
	if err := scanRows(rows, request, result); err != nil {
		return err
	}
	if result.Truncated {
		for rows.Next() {
		}
		if err := rows.Err(); err != nil {
			return err
		}
	}
	if rows.NextResultSet() {
		result.Columns = []QueryColumn{}
		result.Rows = [][]Value{}
		result.Truncated = false
		if err := scanRows(rows, request, result); err != nil {
			return err
		}
	}
	return rows.Err()
}

// scanStatisticsProfileRows scans SET STATISTICS PROFILE ON output, iterating across all
// result sets to select the plan result set (containing both StmtText and PhysicalOp) and
// falling back to the last non-empty result set if none matches.
func scanStatisticsProfileRows(rows *sql.Rows, request QueryRequest, result *QueryResult) error {
	var (
		matched      *QueryResult
		lastNonEmpty *QueryResult
		first        *QueryResult
	)
	for {
		cur := QueryResult{
			QueryID: result.QueryID,
			Columns: []QueryColumn{},
			Rows:    [][]Value{},
		}
		if err := scanRows(rows, request, &cur); err != nil {
			return err
		}
		if cur.Truncated {
			// Drain remaining rows so go-mssqldb advances past the current result set
			// and populates metadata for the next result set.
			for rows.Next() {
			}
			if err := rows.Err(); err != nil {
				return err
			}
		}
		if first == nil {
			cp := cur
			first = &cp
		}
		if len(cur.Rows) > 0 {
			cp := cur
			lastNonEmpty = &cp
		}
		if isStatisticsProfileColumns(cur.Columns) {
			cp := cur
			matched = &cp
		}
		if !rows.NextResultSet() {
			break
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	chosen := matched
	if chosen == nil {
		chosen = lastNonEmpty
	}
	if chosen == nil {
		chosen = first
	}
	if chosen != nil {
		result.Columns = chosen.Columns
		result.Rows = chosen.Rows
		result.Truncated = chosen.Truncated
	}
	return nil
}

func runQuery(ctx context.Context, s *session, request QueryRequest) (res QueryResult, retErr error) {
	started := time.Now()
	stmt := strings.TrimSpace(request.SQL)
	result := QueryResult{QueryID: request.QueryID, Columns: []QueryColumn{}, Rows: [][]Value{}}
	fail := func(err error) (QueryResult, error) { return QueryResult{}, s.queryErr(err, request.QueryID, "") }
	finish := func() (QueryResult, error) {
		result.InTransaction = s.inTransaction()
		result.ElapsedMs = time.Since(started).Milliseconds()
		return result, nil
	}

	if kind := transactionControl(stmt); kind != "" {
		if err := s.end(kind == "commit"); err != nil {
			return fail(err)
		}
		return finish()
	}

	// Synthetic EXPLAIN / EXPLAIN ANALYZE support via T-SQL SHOWPLAN_TEXT / STATISTICS PROFILE.
	if mode, inner := stripExplain(stmt); mode != "" {
		if mode == "estimate" {
			if _, err := s.on().ExecContext(ctx, "SET SHOWPLAN_TEXT ON"); err != nil {
				return fail(err)
			}
			defer func() {
				offCtx, offCancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer offCancel()
				if _, offErr := s.on().ExecContext(offCtx, "SET SHOWPLAN_TEXT OFF"); offErr != nil {
					s.poisonClose()
					if retErr == nil {
						res, retErr = fail(offErr)
					}
				}
			}()
			rows, err := s.on().QueryContext(ctx, inner)
			if err != nil {
				return fail(err)
			}
			defer rows.Close()
			if err := scanShowplanRows(rows, request, &result); err != nil {
				return fail(err)
			}
			return finish()
		}
		if shouldBeginTx(inner) {
			if err := s.begin(); err != nil {
				return fail(err)
			}
		}
		if _, err := s.on().ExecContext(ctx, "SET STATISTICS PROFILE ON"); err != nil {
			return fail(err)
		}
		defer func() {
			offCtx, offCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer offCancel()
			if _, offErr := s.on().ExecContext(offCtx, "SET STATISTICS PROFILE OFF"); offErr != nil {
				s.poisonClose()
				if retErr == nil {
					res, retErr = fail(offErr)
				}
			}
		}()
		rows, err := s.on().QueryContext(ctx, inner)
		if err != nil {
			return fail(err)
		}
		defer rows.Close()
		if err := scanStatisticsProfileRows(rows, request, &result); err != nil {
			return fail(err)
		}
		return finish()
	}

	if shouldBeginTx(stmt) {
		if err := s.begin(); err != nil {
			return fail(err)
		}
	}

	if !returnsRows(stmt) {
		done, err := s.on().ExecContext(ctx, stmt)
		if err != nil {
			return fail(err)
		}
		if n, err := done.RowsAffected(); err == nil && n >= 0 {
			result.RowsAffected = &n
		}
		return finish()
	}

	rows, err := s.on().QueryContext(ctx, stmt)
	if err != nil {
		return fail(err)
	}
	defer rows.Close()
	if err := scanRows(rows, request, &result); err != nil {
		return fail(err)
	}
	return finish()
}

func (d *MssqlDriver) SetAutoCommit(id string, on bool) error {
	_, err := withSession(d, id, func(s *session) (struct{}, error) {
		if on {
			if err := s.end(true); err != nil {
				return struct{}{}, s.queryErr(err, "", "commit")
			}
		}
		s.mu.Lock()
		s.autoCommit = on
		s.mu.Unlock()
		return struct{}{}, nil
	})
	return err
}

func (d *MssqlDriver) endTx(id string, commit bool) error {
	_, err := withSession(d, id, func(s *session) (struct{}, error) {
		if err := s.end(commit); err != nil {
			op := "rollback"
			if commit {
				op = "commit"
			}
			return struct{}{}, s.queryErr(err, "", op)
		}
		return struct{}{}, nil
	})
	return err
}

func (d *MssqlDriver) Commit(id string) error   { return d.endTx(id, true) }
func (d *MssqlDriver) Rollback(id string) error { return d.endTx(id, false) }

func (d *MssqlDriver) CancelQuery(id, query string) error {
	d.lock.Lock()
	cancel, ok := d.running[queryKey{id, query}]
	d.lock.Unlock()
	if !ok {
		return &DatabaseError{Code: "unknownQuery", Query: query}
	}
	cancel()
	return nil
}

func (d *MssqlDriver) DescribeDetails(id, schema, table string) (TableDetails, error) {
	return withSession(d, id, func(s *session) (TableDetails, error) { return details(s, schema, table) })
}

func (d *MssqlDriver) ListObjects(id, schema string) ([]SchemaObject, error) {
	return withSession(d, id, func(s *session) ([]SchemaObject, error) { return listObjects(s, schema) })
}

func (d *MssqlDriver) ExportDDL(id, schema, kind, name string) (ExportedDdl, error) {
	return withSession(d, id, func(s *session) (ExportedDdl, error) { return exportDDL(s, schema, kind, name) })
}

func (d *MssqlDriver) ObjectDDL(id, schema, name string) (string, error) {
	return withSession(d, id, func(s *session) (string, error) { return objectDDL(s, schema, name) })
}
