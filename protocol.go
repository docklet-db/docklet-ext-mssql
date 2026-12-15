// NDJSON process protocol matching docklet-driver-api (`protocol.rs`).
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"sync"
)

const (
	APIVersion    = "0.1.6"
	maxFrameBytes = 128 << 20
)

type ConnectionConfig struct {
	Kind     string `json:"kind"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Database string `json:"database"`
	User     string `json:"user"`
	SSLMode  string `json:"sslMode,omitempty"`
}

type QueryRequest struct {
	QueryID       string `json:"queryId"`
	SQL           string `json:"sql"`
	MaxRows       uint32 `json:"maxRows"`
	AllowMutation bool   `json:"allowMutation"`
}

type Request struct {
	ID         uint64            `json:"id"`
	Op         string            `json:"op"`
	Config     *ConnectionConfig `json:"config"`
	Password   *string           `json:"password"`
	Connection string            `json:"connection"`
	Schema     string            `json:"schema"`
	Table      string            `json:"table"`
	Name       string            `json:"name"`
	Query      string            `json:"query"`
	Request    *QueryRequest     `json:"request"`
	On         bool              `json:"on"`
	Kind       string            `json:"kind"`
}

type SchemaObject struct {
	Kind       string   `json:"kind"`
	Name       string   `json:"name"`
	References []string `json:"references"`
}

type ExportedDdl struct {
	DDL         string `json:"ddl"`
	ForeignKeys string `json:"foreignKeys"`
}

type Response struct {
	ID    uint64         `json:"id"`
	OK    any            `json:"ok,omitempty"`
	Error *DatabaseError `json:"error,omitempty"`
}

// DatabaseError is the API's internally-tagged error enum (`code`).
type DatabaseError struct {
	Code, Message, Kind, Operation, Connection, Query string
	SQLState                                          *string
}

func (e *DatabaseError) appendJSON(dst []byte) []byte {
	add := func(dst []byte, k, v string) []byte {
		return appendJSONString(append(append(dst, `,"`...), k+`":`...), v)
	}
	dst = appendJSONString(append(dst, `{"code":`...), e.Code)
	switch e.Code {
	case "authenticationFailed", "mutationNotConfirmed":
	case "unknownConnection":
		dst = add(dst, "connection", e.Connection)
	case "unknownQuery", "cancelled":
		dst = add(dst, "query", e.Query)
	case "unsupported":
		dst = add(add(dst, "kind", e.Kind), "operation", e.Operation)
	case "query":
		dst = add(dst, "message", e.Message)
		if e.SQLState != nil {
			dst = add(dst, "sqlState", *e.SQLState)
		}
	default:
		dst = add(dst, "message", e.Message)
	}
	return append(dst, '}')
}

func (e *DatabaseError) MarshalJSON() ([]byte, error) {
	return e.appendJSON(make([]byte, 0, 96)), nil
}

func (e *DatabaseError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return e.Code
}

func internalError(f string, args ...any) *DatabaseError {
	return &DatabaseError{Code: "internal", Message: fmt.Sprintf(f, args...)}
}

func invalidConfig(msg string) *DatabaseError {
	return &DatabaseError{Code: "invalidConfig", Message: msg}
}

type Hello struct {
	Kind          string `json:"kind"`
	APIVersion    string `json:"apiVersion"`
	DriverVersion string `json:"driverVersion"`
}

type ConnectionSummary struct {
	ID            string  `json:"id"`
	Kind          string  `json:"kind"`
	ServerVersion *string `json:"serverVersion"`
}

type SchemaInfo struct {
	Name string `json:"name"`
}

type TableInfo struct {
	Schema string `json:"schema"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`
}

type ColumnInfo struct {
	Name         string  `json:"name"`
	DataType     string  `json:"dataType"`
	Nullable     bool    `json:"nullable"`
	PrimaryKey   bool    `json:"primaryKey"`
	DefaultValue *string `json:"defaultValue"`
	Comment      *string `json:"comment,omitempty"`
}

type TableDescription struct {
	Table   TableInfo    `json:"table"`
	Columns []ColumnInfo `json:"columns"`
}

type QueryColumn struct {
	Name     string `json:"name"`
	DataType string `json:"dataType"`
}

type Value struct {
	Type  string `json:"type"`
	Value any    `json:"value,omitempty"`
}

type QueryResult struct {
	QueryID       string        `json:"queryId"`
	Columns       []QueryColumn `json:"columns"`
	Rows          [][]Value     `json:"rows"`
	RowsAffected  *int64        `json:"rowsAffected"`
	Truncated     bool          `json:"truncated"`
	ElapsedMs     int64         `json:"elapsedMs"`
	InTransaction bool          `json:"inTransaction"`
}

type IndexColumn struct {
	Name       string `json:"name"`
	Descending bool   `json:"descending"`
	Expression bool   `json:"expression"`
}

type IndexInfo struct {
	Name           string        `json:"name"`
	Columns        []IndexColumn `json:"columns"`
	Unique         bool          `json:"unique"`
	IndexType      string        `json:"indexType"`
	Status         string        `json:"status"`
	Constraint     *string       `json:"constraint"`
	IncludeColumns []string      `json:"-"`
	Filter         *string       `json:"-"`
}

type ForeignKeyTarget struct {
	Schema   string   `json:"schema"`
	Table    string   `json:"table"`
	Columns  []string `json:"columns"`
	OnDelete string   `json:"onDelete"`
	OnUpdate string   `json:"-"`
}

type ConstraintInfo struct {
	Name          string            `json:"name"`
	Kind          string            `json:"kind"`
	Columns       []string          `json:"columns"`
	Enabled       bool              `json:"enabled"`
	Validated     bool              `json:"validated"`
	GeneratedName bool              `json:"generatedName"`
	Condition     *string           `json:"condition"`
	References    *ForeignKeyTarget `json:"references"`
}

type ReferencingKey struct {
	Name              string   `json:"name"`
	Schema            string   `json:"schema"`
	Table             string   `json:"table"`
	Columns           []string `json:"columns"`
	ReferencedColumns []string `json:"referencedColumns"`
	OnDelete          string   `json:"onDelete"`
	Enabled           bool     `json:"enabled"`
}

type TriggerInfo struct {
	Name    string `json:"name"`
	Timing  string `json:"timing"`
	Event   string `json:"event"`
	Enabled bool   `json:"enabled"`
	Source  string `json:"source"`
}

type TableStats struct {
	NumRows      *int64  `json:"numRows"`
	SizeBytes    *int64  `json:"sizeBytes"`
	Tablespace   *string `json:"tablespace"`
	Partitioned  bool    `json:"partitioned"`
	Temporary    bool    `json:"temporary"`
	Created      *string `json:"created"`
	LastDDL      *string `json:"lastDdl"`
	LastAnalyzed *string `json:"lastAnalyzed"`
}

type TableDetails struct {
	Comment      *string          `json:"comment"`
	Indexes      []IndexInfo      `json:"indexes"`
	Constraints  []ConstraintInfo `json:"constraints"`
	ReferencedBy []ReferencingKey `json:"referencedBy"`
	Triggers     []TriggerInfo    `json:"triggers"`
	Stats        TableStats       `json:"stats"`
	ViewQuery    *string          `json:"viewQuery"`
}

type Driver interface {
	Check() (string, error)
	Connect(ConnectionConfig, *string) (ConnectionSummary, error)
	TestConnection(ConnectionConfig, *string) (ConnectionSummary, error)
	Disconnect(string) error
	ListSchemas(string) ([]SchemaInfo, error)
	ListTables(string, string) ([]TableInfo, error)
	ListViews(string, string) ([]TableInfo, error)
	DescribeTable(string, string, string) (TableDescription, error)
	ExecuteQuery(string, QueryRequest) (QueryResult, error)
	CancelQuery(string, string) error
	DescribeDetails(string, string, string) (TableDetails, error)
	ObjectDDL(string, string, string) (string, error)
	ListObjects(string, string) ([]SchemaObject, error)
	ExportDDL(string, string, string, string) (ExportedDdl, error)
	SetAutoCommit(string, bool) error
	Commit(string) error
	Rollback(string) error
}

func handle(d Driver, version string, r Request) (any, error) {
	switch r.Op {
	case "hello":
		return Hello{Kind: "mssql", APIVersion: APIVersion, DriverVersion: version}, nil
	case "check":
		return d.Check()
	case "connect":
		if r.Config == nil {
			return nil, invalidConfig("config is required")
		}
		return d.Connect(*r.Config, r.Password)
	case "testConnection":
		if r.Config == nil {
			return nil, invalidConfig("config is required")
		}
		return d.TestConnection(*r.Config, r.Password)
	case "disconnect":
		return nil, d.Disconnect(r.Connection)
	case "listSchemas":
		return d.ListSchemas(r.Connection)
	case "listTables":
		return d.ListTables(r.Connection, r.Schema)
	case "listViews":
		return d.ListViews(r.Connection, r.Schema)
	case "describeTable":
		return d.DescribeTable(r.Connection, r.Schema, r.Table)
	case "executeQuery":
		if r.Request == nil {
			return nil, internalError("bad request: request is required")
		}
		return d.ExecuteQuery(r.Connection, *r.Request)
	case "cancelQuery":
		return nil, d.CancelQuery(r.Connection, r.Query)
	case "describeDetails":
		return d.DescribeDetails(r.Connection, r.Schema, r.Table)
	case "objectDdl":
		return d.ObjectDDL(r.Connection, r.Schema, r.Name)
	case "listObjects":
		return d.ListObjects(r.Connection, r.Schema)
	case "exportDdl":
		return d.ExportDDL(r.Connection, r.Schema, r.Kind, r.Name)
	case "setAutoCommit":
		return nil, d.SetAutoCommit(r.Connection, r.On)
	case "commit":
		return nil, d.Commit(r.Connection)
	case "rollback":
		return nil, d.Rollback(r.Connection)
	}
	return nil, &DatabaseError{Code: "unsupported", Kind: "mssql", Operation: r.Op}
}

func asDatabaseError(err error) *DatabaseError {
	if e, ok := err.(*DatabaseError); ok {
		return e
	}
	return internalError("%v", err)
}

func encodeFrame(r Response) []byte {
	if r.Error != nil {
		dst := strconv.AppendUint(append(make([]byte, 0, 128), `{"id":`...), r.ID, 10)
		dst = r.Error.appendJSON(append(dst, `,"error":`...))
		return append(dst, '}', '\n')
	}
	if qr, ok := r.OK.(QueryResult); ok {
		est := 160 + len(qr.Columns)*48
		if len(qr.Rows) > 0 {
			rowEst := 8
			for _, cell := range qr.Rows[0] {
				switch v := cell.Value.(type) {
				case byteArray:
					rowEst += len(v)*4 + 24
				case []byte:
					rowEst += len(v)*4 + 24
				case string:
					rowEst += len(v) + 24
				default:
					rowEst += 28
				}
			}
			est += len(qr.Rows) * rowEst
		}
		dst := strconv.AppendUint(append(make([]byte, 0, est), `{"id":`...), r.ID, 10)
		dst = qr.appendJSON(append(dst, `,"ok":`...))
		return append(dst, '}', '\n')
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		buf.Reset()
		_ = enc.Encode(Response{ID: r.ID, Error: internalError("driver reply: %v", err)})
	}
	return buf.Bytes()
}

func readLine(r *bufio.Reader) ([]byte, bool, error) {
	var line []byte
	tooLarge := false
	for {
		chunk, isPrefix, err := r.ReadLine()
		if !tooLarge {
			if len(line)+len(chunk) > maxFrameBytes {
				tooLarge, line = true, nil
			} else {
				line = append(line, chunk...)
			}
		}
		if err != nil || !isPrefix {
			return line, tooLarge, err
		}
	}
}

// Serve answers NDJSON requests concurrently until EOF.
func Serve(driver Driver, version string, input io.Reader, output io.Writer) error {
	var lock sync.Mutex
	writer := bufio.NewWriterSize(output, 256*1024)
	write := func(resp Response) {
		frame := encodeFrame(resp)
		lock.Lock()
		_, _ = writer.Write(frame)
		_ = writer.Flush()
		lock.Unlock()
	}
	reader := bufio.NewReaderSize(input, 64*1024)
	var running sync.WaitGroup
	defer running.Wait()
	for {
		line, tooLarge, err := readLine(reader)
		if tooLarge {
			write(Response{Error: internalError("request exceeds %d bytes", maxFrameBytes)})
		} else if trimmed := bytes.TrimSpace(line); len(trimmed) > 0 {
			var req Request
			if jerr := json.Unmarshal(trimmed, &req); jerr != nil {
				write(Response{ID: req.ID, Error: internalError("bad request: %v", jerr)})
			} else {
				running.Add(1)
				go func(req Request) {
					defer running.Done()
					defer func() {
						if rec := recover(); rec != nil {
							write(Response{ID: req.ID, Error: internalError("driver panic: %v", rec)})
						}
					}()
					if ok, herr := handle(driver, version, req); herr != nil {
						write(Response{ID: req.ID, Error: asDatabaseError(herr)})
					} else {
						write(Response{ID: req.ID, OK: nullable(ok)})
					}
				}(req)
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func nullable(v any) any {
	if v == nil {
		return json.RawMessage("null")
	}
	return v
}
