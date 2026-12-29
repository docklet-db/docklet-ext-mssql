// SQL Server metadata inspection (indexes, constraints, FKs, triggers, stats) and DDL synthesis.
package main

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
)

func nullStrPtr(s sql.NullString) *string {
	if !s.Valid || strings.TrimSpace(s.String) == "" {
		return nil
	}
	v := strings.TrimSpace(s.String)
	return &v
}

func parseInt64Ptr(s sql.NullString) *int64 {
	if !s.Valid || strings.TrimSpace(s.String) == "" {
		return nil
	}
	n, err := strconv.ParseInt(strings.TrimSpace(s.String), 10, 64)
	if err != nil {
		return nil
	}
	return &n
}

func quoteTSQLString(s string) string {
	return "N'" + strings.ReplaceAll(s, "'", "''") + "'"
}

type tableObjectMeta struct {
	objID     string
	objType   string
	created   *string
	lastDDL   *string
	comment   *string
	viewQuery *string
}

func loadTableObjectMeta(s *session, schema, table string) (tableObjectMeta, error) {
	var meta tableObjectMeta
	objRows, err := s.text(`
		SELECT CAST(o.object_id AS VARCHAR(30)),
		       RTRIM(o.type),
		       CONVERT(VARCHAR(19), o.create_date, 120),
		       CONVERT(VARCHAR(19), o.modify_date, 120),
		       CAST(ep.value AS NVARCHAR(4000)),
		       CASE WHEN o.type = 'V' THEN OBJECT_DEFINITION(o.object_id) ELSE NULL END
		FROM sys.objects o
		JOIN sys.schemas sc ON sc.schema_id = o.schema_id
		LEFT JOIN sys.extended_properties ep
		  ON ep.class = 1 AND ep.major_id = o.object_id AND ep.minor_id = 0 AND ep.name = 'MS_Description'
		WHERE sc.name = @p1 AND o.name = @p2 AND o.type IN ('U', 'V')`,
		sql.Named("p1", schema), sql.Named("p2", table))
	if err != nil {
		return meta, err
	}
	if len(objRows) == 0 {
		return meta, &DatabaseError{Code: "query", Message: fmt.Sprintf("table or view %s.%s not found", schema, table)}
	}
	meta.objID = objRows[0][0].String
	meta.objType = objRows[0][1].String
	meta.created = nullStrPtr(objRows[0][2])
	meta.lastDDL = nullStrPtr(objRows[0][3])
	meta.comment = nullStrPtr(objRows[0][4])
	meta.viewQuery = nullStrPtr(objRows[0][5])
	return meta, nil
}

func tableIndexes(s *session, objID string) ([]IndexInfo, error) {
	idxRows, err := s.text(`
		SELECT i.name,
		       CASE WHEN i.is_unique = 1 THEN '1' ELSE '0' END,
		       i.type_desc,
		       CASE WHEN i.is_disabled = 1 THEN 'DISABLED' ELSE 'VALID' END,
		       kc.name,
		       c.name,
		       CASE WHEN ic.is_descending_key = 1 THEN '1' ELSE '0' END,
		       CASE WHEN ic.is_included_column = 1 THEN '1' ELSE '0' END,
		       i.filter_definition
		FROM sys.indexes i
		JOIN sys.index_columns ic
		  ON ic.object_id = i.object_id
		 AND ic.index_id = i.index_id
		 AND ((ic.is_included_column = 0 AND ic.key_ordinal > 0) OR ic.is_included_column = 1)
		JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
		LEFT JOIN sys.key_constraints kc ON kc.parent_object_id = i.object_id AND kc.unique_index_id = i.index_id
		WHERE i.object_id = CAST(@p1 AS INT) AND i.index_id > 0 AND i.name IS NOT NULL
		ORDER BY i.is_primary_key DESC, i.name, ic.is_included_column, ic.key_ordinal, ic.index_column_id`, sql.Named("p1", objID))
	if err != nil {
		return nil, err
	}
	indexes := []IndexInfo{}
	idxPos := map[string]int{}
	for _, r := range idxRows {
		name := r[0].String
		pos, ok := idxPos[name]
		if !ok {
			pos = len(indexes)
			idxPos[name] = pos
			indexes = append(indexes, IndexInfo{
				Name:       name,
				Columns:    []IndexColumn{},
				Unique:     r[1].String == "1",
				IndexType:  r[2].String,
				Status:     r[3].String,
				Constraint: nullStrPtr(r[4]),
				Filter:     nullStrPtr(r[8]),
			})
		}
		if r[7].String == "1" {
			indexes[pos].IncludeColumns = append(indexes[pos].IncludeColumns, r[5].String)
		} else {
			indexes[pos].Columns = append(indexes[pos].Columns, IndexColumn{
				Name:       r[5].String,
				Descending: r[6].String == "1",
			})
		}
	}
	return indexes, nil
}

func tableConstraints(s *session, objID string) ([]ConstraintInfo, error) {
	constraints := []ConstraintInfo{}

	// Primary key & unique constraints.
	kcRows, err := s.text(`
		SELECT kc.name,
		       kc.type,
		       CASE WHEN kc.is_system_named = 1 THEN '1' ELSE '0' END,
		       c.name,
		       CASE WHEN i.is_disabled = 1 THEN '0' ELSE '1' END
		FROM sys.key_constraints kc
		JOIN sys.indexes i ON i.object_id = kc.parent_object_id AND i.index_id = kc.unique_index_id
		JOIN sys.index_columns ic
		  ON ic.object_id = kc.parent_object_id
		 AND ic.index_id = kc.unique_index_id
		 AND ic.is_included_column = 0
		 AND ic.key_ordinal > 0
		JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
		WHERE kc.parent_object_id = CAST(@p1 AS INT)
		ORDER BY CASE WHEN kc.type = 'PK' THEN 0 ELSE 1 END, kc.name, ic.key_ordinal`, sql.Named("p1", objID))
	if err != nil {
		return nil, err
	}
	kcPos := map[string]int{}
	for _, r := range kcRows {
		name := r[0].String
		pos, ok := kcPos[name]
		if !ok {
			kind := "unique"
			if strings.TrimSpace(r[1].String) == "PK" {
				kind = "primaryKey"
			}
			pos = len(constraints)
			kcPos[name] = pos
			constraints = append(constraints, ConstraintInfo{
				Name:          name,
				Kind:          kind,
				Columns:       []string{},
				Enabled:       r[4].String == "1",
				Validated:     true,
				GeneratedName: r[2].String == "1",
			})
		}
		constraints[pos].Columns = append(constraints[pos].Columns, r[3].String)
	}

	// Check constraints.
	chkRows, err := s.text(`
		SELECT cc.name,
		       cc.definition,
		       CASE WHEN cc.is_disabled = 1 THEN '0' ELSE '1' END,
		       CASE WHEN cc.is_not_trusted = 1 THEN '0' ELSE '1' END,
		       CASE WHEN cc.is_system_named = 1 THEN '1' ELSE '0' END
		FROM sys.check_constraints cc
		WHERE cc.parent_object_id = CAST(@p1 AS INT)
		ORDER BY cc.name`, sql.Named("p1", objID))
	if err != nil {
		return nil, err
	}
	for _, r := range chkRows {
		var cond *string
		if raw := nullStrPtr(r[1]); raw != nil {
			if trimmed := trimDefaultParens(*raw); trimmed != "" {
				cond = &trimmed
			}
		}
		constraints = append(constraints, ConstraintInfo{
			Name:          r[0].String,
			Kind:          "check",
			Columns:       []string{},
			Enabled:       r[2].String == "1",
			Validated:     r[3].String == "1",
			GeneratedName: r[4].String == "1",
			Condition:     cond,
		})
	}

	// Outgoing foreign keys.
	fkRows, err := s.text(`
		SELECT fk.name,
		       CASE WHEN fk.is_disabled = 1 THEN '0' ELSE '1' END,
		       CASE WHEN fk.is_not_trusted = 1 THEN '0' ELSE '1' END,
		       CASE WHEN fk.is_system_named = 1 THEN '1' ELSE '0' END,
		       REPLACE(fk.delete_referential_action_desc, '_', ' '),
		       rs.name,
		       rt.name,
		       pc.name,
		       rc.name,
		       REPLACE(fk.update_referential_action_desc, '_', ' ')
		FROM sys.foreign_keys fk
		JOIN sys.foreign_key_columns fkc ON fkc.constraint_object_id = fk.object_id
		JOIN sys.columns pc ON pc.object_id = fkc.parent_object_id AND pc.column_id = fkc.parent_column_id
		JOIN sys.tables rt ON rt.object_id = fk.referenced_object_id
		JOIN sys.schemas rs ON rs.schema_id = rt.schema_id
		JOIN sys.columns rc ON rc.object_id = fkc.referenced_object_id AND rc.column_id = fkc.referenced_column_id
		WHERE fk.parent_object_id = CAST(@p1 AS INT)
		ORDER BY fk.name, fkc.constraint_column_id`, sql.Named("p1", objID))
	if err != nil {
		return nil, err
	}
	fkPos := map[string]int{}
	for _, r := range fkRows {
		name := r[0].String
		pos, ok := fkPos[name]
		if !ok {
			pos = len(constraints)
			fkPos[name] = pos
			constraints = append(constraints, ConstraintInfo{
				Name:          name,
				Kind:          "foreignKey",
				Columns:       []string{},
				Enabled:       r[1].String == "1",
				Validated:     r[2].String == "1",
				GeneratedName: r[3].String == "1",
				References: &ForeignKeyTarget{
					Schema:   r[5].String,
					Table:    r[6].String,
					Columns:  []string{},
					OnDelete: r[4].String,
					OnUpdate: r[9].String,
				},
			})
		}
		constraints[pos].Columns = append(constraints[pos].Columns, r[7].String)
		constraints[pos].References.Columns = append(constraints[pos].References.Columns, r[8].String)
	}

	return constraints, nil
}

func tableTriggers(s *session, objID string) ([]TriggerInfo, error) {
	trgRows, err := s.text(`
		SELECT tr.name,
		       CASE WHEN tr.is_instead_of_trigger = 1 THEN 'INSTEAD OF' ELSE 'AFTER' END,
		       te.type_desc,
		       CASE WHEN tr.is_disabled = 1 THEN '0' ELSE '1' END,
		       ISNULL(OBJECT_DEFINITION(tr.object_id), '')
		FROM sys.triggers tr
		LEFT JOIN sys.trigger_events te ON te.object_id = tr.object_id
		WHERE tr.parent_id = CAST(@p1 AS INT)
		ORDER BY tr.name, te.type`, sql.Named("p1", objID))
	if err != nil {
		return nil, err
	}
	triggers := []TriggerInfo{}
	trgPos := map[string]int{}
	eventsByTrg := [][]string{}
	for _, r := range trgRows {
		name := r[0].String
		pos, ok := trgPos[name]
		if !ok {
			pos = len(triggers)
			trgPos[name] = pos
			triggers = append(triggers, TriggerInfo{
				Name:    name,
				Timing:  r[1].String,
				Enabled: r[3].String == "1",
				Source:  strings.TrimSpace(r[4].String),
			})
			eventsByTrg = append(eventsByTrg, nil)
		}
		if ev := nullStrPtr(r[2]); ev != nil {
			dup := false
			for _, existing := range eventsByTrg[pos] {
				if existing == *ev {
					dup = true
					break
				}
			}
			if !dup {
				eventsByTrg[pos] = append(eventsByTrg[pos], *ev)
			}
		}
	}
	for i := range triggers {
		triggers[i].Event = strings.Join(eventsByTrg[i], ", ")
	}
	return triggers, nil
}

func details(s *session, schema, table string) (TableDetails, error) {
	out := TableDetails{
		Indexes:      []IndexInfo{},
		Constraints:  []ConstraintInfo{},
		ReferencedBy: []ReferencingKey{},
		Triggers:     []TriggerInfo{},
	}

	meta, err := loadTableObjectMeta(s, schema, table)
	if err != nil {
		return out, err
	}
	objID := meta.objID
	out.Stats.Created = meta.created
	out.Stats.LastDDL = meta.lastDDL
	out.Comment = meta.comment
	out.ViewQuery = meta.viewQuery

	if meta.objType == "V" {
		if out.Indexes, err = tableIndexes(s, objID); err != nil {
			return out, err
		}
		if out.Triggers, err = tableTriggers(s, objID); err != nil {
			return out, err
		}
		return out, nil
	}

	// Table row count & storage size (gracefully skipped if lacking VIEW DATABASE STATE).
	if statRows, serr := s.text(`
		SELECT CAST(SUM(CASE WHEN index_id IN (0, 1) THEN row_count ELSE 0 END) AS VARCHAR(30)),
		       CAST(SUM(used_page_count) * 8192 AS VARCHAR(30))
		FROM sys.dm_db_partition_stats
		WHERE object_id = CAST(@p1 AS INT)`, sql.Named("p1", objID)); serr == nil && len(statRows) > 0 {
		out.Stats.NumRows = parseInt64Ptr(statRows[0][0])
		out.Stats.SizeBytes = parseInt64Ptr(statRows[0][1])
	}

	if out.Indexes, err = tableIndexes(s, objID); err != nil {
		return out, err
	}
	if out.Constraints, err = tableConstraints(s, objID); err != nil {
		return out, err
	}

	// Incoming foreign keys (other tables referencing this table).
	refRows, err := s.text(`
		SELECT fk.name,
		       ps.name,
		       pt.name,
		       CASE WHEN fk.is_disabled = 1 THEN '0' ELSE '1' END,
		       REPLACE(fk.delete_referential_action_desc, '_', ' '),
		       pc.name,
		       rc.name
		FROM sys.foreign_keys fk
		JOIN sys.foreign_key_columns fkc ON fkc.constraint_object_id = fk.object_id
		JOIN sys.tables pt ON pt.object_id = fk.parent_object_id
		JOIN sys.schemas ps ON ps.schema_id = pt.schema_id
		JOIN sys.columns pc ON pc.object_id = fkc.parent_object_id AND pc.column_id = fkc.parent_column_id
		JOIN sys.columns rc ON rc.object_id = fkc.referenced_object_id AND rc.column_id = fkc.referenced_column_id
		WHERE fk.referenced_object_id = CAST(@p1 AS INT)
		ORDER BY ps.name, pt.name, fk.name, fkc.constraint_column_id`, sql.Named("p1", objID))
	if err != nil {
		return out, err
	}
	type refKey struct{ schema, table, name string }
	refPos := map[refKey]int{}
	for _, r := range refRows {
		key := refKey{schema: r[1].String, table: r[2].String, name: r[0].String}
		pos, ok := refPos[key]
		if !ok {
			pos = len(out.ReferencedBy)
			refPos[key] = pos
			out.ReferencedBy = append(out.ReferencedBy, ReferencingKey{
				Name:              r[0].String,
				Schema:            r[1].String,
				Table:             r[2].String,
				Columns:           []string{},
				ReferencedColumns: []string{},
				OnDelete:          r[4].String,
				Enabled:           r[3].String == "1",
			})
		}
		out.ReferencedBy[pos].Columns = append(out.ReferencedBy[pos].Columns, r[5].String)
		out.ReferencedBy[pos].ReferencedColumns = append(out.ReferencedBy[pos].ReferencedColumns, r[6].String)
	}

	if out.Triggers, err = tableTriggers(s, objID); err != nil {
		return out, err
	}

	return out, nil
}

func synthesizeTableDDL(s *session, schema, table string) (tableDDL string, fkDDL string, err error) {
	meta, err := loadTableObjectMeta(s, schema, table)
	if err != nil {
		return "", "", err
	}
	if meta.objType != "U" {
		return "", "", &DatabaseError{Code: "query", Message: fmt.Sprintf("table %s.%s not found", schema, table)}
	}

	colRows, err := s.on().QueryContext(context.Background(), `
		SELECT c.name,
		       t.name,
		       CAST(c.max_length AS BIGINT),
		       CAST(c.precision AS BIGINT),
		       CAST(c.scale AS BIGINT),
		       CASE WHEN c.is_nullable = 1 THEN 1 ELSE 0 END,
		       CASE WHEN c.is_identity = 1 THEN 1 ELSE 0 END,
		       CAST(ic.seed_value AS NVARCHAR(64)),
		       CAST(ic.increment_value AS NVARCHAR(64)),
		       dc.definition,
		       CASE WHEN c.is_computed = 1 THEN 1 ELSE 0 END,
		       cc.definition,
		       CASE WHEN cc.is_persisted = 1 THEN 1 ELSE 0 END,
		       CAST(ep.value AS NVARCHAR(4000))
		FROM sys.columns c
		JOIN sys.types t ON t.user_type_id = c.user_type_id
		LEFT JOIN sys.identity_columns ic ON ic.object_id = c.object_id AND ic.column_id = c.column_id
		LEFT JOIN sys.default_constraints dc ON dc.object_id = c.default_object_id
		LEFT JOIN sys.computed_columns cc ON cc.object_id = c.object_id AND cc.column_id = c.column_id
		LEFT JOIN sys.extended_properties ep
		  ON ep.class = 1 AND ep.major_id = c.object_id AND ep.minor_id = c.column_id AND ep.name = 'MS_Description'
		WHERE c.object_id = CAST(@p1 AS INT)
		ORDER BY c.column_id`, sql.Named("p1", meta.objID))
	if err != nil {
		return "", "", s.queryErr(err, "", "export_ddl")
	}
	defer colRows.Close()

	type colComment struct{ column, comment string }
	var colComments []colComment
	var lines []string
	for colRows.Next() {
		var (
			name, typeName                      string
			maxLen, precision, scale            int64
			nullable, identity                  int64
			seedVal, incVal, defVal             sql.NullString
			isComputed, isPersisted             int64
			compDef, colDesc                    sql.NullString
		)
		if err := colRows.Scan(
			&name, &typeName, &maxLen, &precision, &scale, &nullable, &identity,
			&seedVal, &incVal, &defVal, &isComputed, &compDef, &isPersisted, &colDesc,
		); err != nil {
			return "", "", s.queryErr(err, "", "export_ddl")
		}
		if cm := nullStrPtr(colDesc); cm != nil {
			colComments = append(colComments, colComment{column: name, comment: *cm})
		}
		var b strings.Builder
		b.WriteString("  ")
		b.WriteString(quoteIdent(name))
		if compExpr := nullStrPtr(compDef); isComputed == 1 && compExpr != nil {
			b.WriteString(" AS ")
			b.WriteString(*compExpr)
			if isPersisted == 1 {
				b.WriteString(" PERSISTED")
				if nullable == 0 {
					b.WriteString(" NOT NULL")
				}
			}
			lines = append(lines, b.String())
			continue
		}
		b.WriteByte(' ')
		b.WriteString(formatColumnType(typeName, maxLen, precision, scale))
		if identity == 1 {
			seed := strings.TrimSpace(seedVal.String)
			inc := strings.TrimSpace(incVal.String)
			if seedVal.Valid && incVal.Valid && seed != "" && inc != "" {
				fmt.Fprintf(&b, " IDENTITY(%s,%s)", seed, inc)
			} else {
				b.WriteString(" IDENTITY(1,1)")
			}
		}
		if defVal.Valid {
			if def := trimDefaultParens(defVal.String); def != "" {
				b.WriteString(" DEFAULT ")
				b.WriteString(def)
			}
		}
		if nullable == 0 {
			b.WriteString(" NOT NULL")
		} else {
			b.WriteString(" NULL")
		}
		lines = append(lines, b.String())
	}
	if err := colRows.Err(); err != nil {
		return "", "", s.queryErr(err, "", "export_ddl")
	}
	if len(lines) == 0 {
		return "", "", &DatabaseError{Code: "query", Message: fmt.Sprintf("table %s.%s not found", schema, table)}
	}

	constraints, err := tableConstraints(s, meta.objID)
	if err != nil {
		return "", "", err
	}
	indexes, err := tableIndexes(s, meta.objID)
	if err != nil {
		return "", "", err
	}

	var fkStmts []string
	for _, c := range constraints {
		switch c.Kind {
		case "primaryKey":
			cols := make([]string, len(c.Columns))
			for i, col := range c.Columns {
				cols[i] = quoteIdent(col)
			}
			lines = append(lines, fmt.Sprintf("  CONSTRAINT %s PRIMARY KEY (%s)", quoteIdent(c.Name), strings.Join(cols, ", ")))
		case "unique":
			cols := make([]string, len(c.Columns))
			for i, col := range c.Columns {
				cols[i] = quoteIdent(col)
			}
			lines = append(lines, fmt.Sprintf("  CONSTRAINT %s UNIQUE (%s)", quoteIdent(c.Name), strings.Join(cols, ", ")))
		case "check":
			if c.Condition != nil && *c.Condition != "" {
				lines = append(lines, fmt.Sprintf("  CONSTRAINT %s CHECK (%s)", quoteIdent(c.Name), *c.Condition))
			}
		case "foreignKey":
			if c.References != nil {
				srcCols := make([]string, len(c.Columns))
				for i, col := range c.Columns {
					srcCols[i] = quoteIdent(col)
				}
				refCols := make([]string, len(c.References.Columns))
				for i, col := range c.References.Columns {
					refCols[i] = quoteIdent(col)
				}
				stmt := fmt.Sprintf("ALTER TABLE %s.%s ADD CONSTRAINT %s FOREIGN KEY (%s) REFERENCES %s.%s (%s)",
					quoteIdent(schema), quoteIdent(table), quoteIdent(c.Name),
					strings.Join(srcCols, ", "),
					quoteIdent(c.References.Schema), quoteIdent(c.References.Table),
					strings.Join(refCols, ", "))
				if c.References.OnDelete != "" && c.References.OnDelete != "NO ACTION" {
					stmt += " ON DELETE " + c.References.OnDelete
				}
				if c.References.OnUpdate != "" && c.References.OnUpdate != "NO ACTION" {
					stmt += " ON UPDATE " + c.References.OnUpdate
				}
				fkStmts = append(fkStmts, stmt+";")
			}
		}
	}

	var ddl strings.Builder
	fmt.Fprintf(&ddl, "CREATE TABLE %s.%s (\n%s\n);", quoteIdent(schema), quoteIdent(table), strings.Join(lines, ",\n"))

	for _, idx := range indexes {
		if idx.Constraint != nil || len(idx.Columns) == 0 {
			continue
		}
		cols := make([]string, len(idx.Columns))
		for i, ic := range idx.Columns {
			cols[i] = quoteIdent(ic.Name)
			if ic.Descending {
				cols[i] += " DESC"
			}
		}
		unique := ""
		if idx.Unique {
			unique = "UNIQUE "
		}
		fmt.Fprintf(&ddl, "\n\nCREATE %sINDEX %s ON %s.%s (%s)",
			unique, quoteIdent(idx.Name), quoteIdent(schema), quoteIdent(table), strings.Join(cols, ", "))
		if len(idx.IncludeColumns) > 0 {
			inc := make([]string, len(idx.IncludeColumns))
			for i, col := range idx.IncludeColumns {
				inc[i] = quoteIdent(col)
			}
			fmt.Fprintf(&ddl, " INCLUDE (%s)", strings.Join(inc, ", "))
		}
		if idx.Filter != nil {
			fmt.Fprintf(&ddl, " WHERE %s", *idx.Filter)
		}
		ddl.WriteByte(';')
	}

	if meta.comment != nil {
		fmt.Fprintf(&ddl, "\n\nEXEC sys.sp_addextendedproperty @name = N'MS_Description', @value = %s, @level0type = N'SCHEMA', @level0name = %s, @level1type = N'TABLE', @level1name = %s;",
			quoteTSQLString(*meta.comment), quoteTSQLString(schema), quoteTSQLString(table))
	}
	for _, cc := range colComments {
		fmt.Fprintf(&ddl, "\n\nEXEC sys.sp_addextendedproperty @name = N'MS_Description', @value = %s, @level0type = N'SCHEMA', @level0name = %s, @level1type = N'TABLE', @level1name = %s, @level2type = N'COLUMN', @level2name = %s;",
			quoteTSQLString(cc.comment), quoteTSQLString(schema), quoteTSQLString(table), quoteTSQLString(cc.column))
	}

	return ddl.String(), strings.Join(fkStmts, "\n"), nil
}

func formatSequenceDDL(schema, name, dataType, startVal, increment, minVal, maxVal string, cycling, cached bool, cacheSize string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "CREATE SEQUENCE %s.%s", quoteIdent(schema), quoteIdent(name))
	if dataType != "" {
		fmt.Fprintf(&b, "\n  AS %s", dataType)
	}
	if startVal != "" {
		fmt.Fprintf(&b, "\n  START WITH %s", startVal)
	}
	if increment != "" {
		fmt.Fprintf(&b, "\n  INCREMENT BY %s", increment)
	}
	if minVal != "" {
		fmt.Fprintf(&b, "\n  MINVALUE %s", minVal)
	}
	if maxVal != "" {
		fmt.Fprintf(&b, "\n  MAXVALUE %s", maxVal)
	}
	if cycling {
		b.WriteString("\n  CYCLE")
	} else {
		b.WriteString("\n  NO CYCLE")
	}
	if cached {
		if cacheSize != "" {
			fmt.Fprintf(&b, "\n  CACHE %s", cacheSize)
		} else {
			b.WriteString("\n  CACHE")
		}
	} else {
		b.WriteString("\n  NO CACHE")
	}
	b.WriteByte(';')
	return b.String()
}

func synthesizeSequenceDDL(s *session, schema, name string) (string, error) {
	rows, err := s.text(`
		SELECT t.name,
		       CAST(seq.precision AS VARCHAR(30)),
		       CAST(seq.scale AS VARCHAR(30)),
		       CAST(seq.start_value AS NVARCHAR(64)),
		       CAST(seq.increment AS NVARCHAR(64)),
		       CAST(seq.minimum_value AS NVARCHAR(64)),
		       CAST(seq.maximum_value AS NVARCHAR(64)),
		       CASE WHEN seq.is_cycling = 1 THEN '1' ELSE '0' END,
		       CASE WHEN seq.is_cached = 1 THEN '1' ELSE '0' END,
		       CAST(seq.cache_size AS VARCHAR(30))
		FROM sys.sequences seq
		JOIN sys.schemas sc ON sc.schema_id = seq.schema_id
		JOIN sys.types t ON t.user_type_id = seq.user_type_id
		WHERE sc.name = @p1 AND seq.name = @p2`,
		sql.Named("p1", schema), sql.Named("p2", name))
	if err != nil {
		return "", err
	}
	if len(rows) == 0 {
		return "", &DatabaseError{Code: "query", Message: fmt.Sprintf("sequence %s.%s not found", schema, name)}
	}
	r := rows[0]
	var prec, scale int64
	if p := parseInt64Ptr(r[1]); p != nil {
		prec = *p
	}
	if sc := parseInt64Ptr(r[2]); sc != nil {
		scale = *sc
	}
	return formatSequenceDDL(
		schema, name,
		formatColumnType(r[0].String, 0, prec, scale),
		strings.TrimSpace(r[3].String),
		strings.TrimSpace(r[4].String),
		strings.TrimSpace(r[5].String),
		strings.TrimSpace(r[6].String),
		r[7].String == "1",
		r[8].String == "1",
		strings.TrimSpace(r[9].String),
	), nil
}

func objectDDL(s *session, schema, name string) (string, error) {
	rows, err := s.text(`
		SELECT RTRIM(o.type), ISNULL(OBJECT_DEFINITION(o.object_id), '')
		FROM sys.objects o
		JOIN sys.schemas sc ON sc.schema_id = o.schema_id
		WHERE sc.name = @p1 AND o.name = @p2`, sql.Named("p1", schema), sql.Named("p2", name))
	if err != nil {
		return "", err
	}
	if len(rows) == 0 {
		return "", &DatabaseError{Code: "query", Message: fmt.Sprintf("object %s.%s not found", schema, name)}
	}
	objType := rows[0][0].String
	if objType == "U" {
		ddl, fks, err := synthesizeTableDDL(s, schema, name)
		if err != nil {
			return "", err
		}
		if fks != "" {
			return ddl + "\n\n" + fks, nil
		}
		return ddl, nil
	}
	def := strings.TrimSpace(rows[0][1].String)
	if def != "" {
		return def, nil
	}
	if objType == "SO" {
		return synthesizeSequenceDDL(s, schema, name)
	}
	return "", &DatabaseError{Code: "query", Message: fmt.Sprintf("DDL for %s.%s is unavailable", schema, name)}
}

func listObjects(s *session, schema string) ([]SchemaObject, error) {
	rows, err := s.text(`
		SELECT CASE RTRIM(o.type)
		         WHEN 'U'  THEN 'TABLE'
		         WHEN 'V'  THEN 'VIEW'
		         WHEN 'P'  THEN 'PROCEDURE'
		         WHEN 'FN' THEN 'FUNCTION'
		         WHEN 'IF' THEN 'FUNCTION'
		         WHEN 'TF' THEN 'FUNCTION'
		         WHEN 'TR' THEN 'TRIGGER'
		         WHEN 'SO' THEN 'SEQUENCE'
		         ELSE RTRIM(o.type)
		       END AS kind,
		       o.name
		FROM sys.objects o
		JOIN sys.schemas sc ON sc.schema_id = o.schema_id
		WHERE sc.name = @p1 AND o.type IN ('U', 'V', 'P', 'FN', 'IF', 'TF', 'TR', 'SO') AND o.is_ms_shipped = 0
		ORDER BY kind, o.name`, sql.Named("p1", schema))
	if err != nil {
		return nil, err
	}

	fkRows, err := s.text(`
		SELECT DISTINCT pt.name, rt.name
		FROM sys.foreign_keys fk
		JOIN sys.tables pt ON pt.object_id = fk.parent_object_id
		JOIN sys.schemas ps ON ps.schema_id = pt.schema_id
		JOIN sys.tables rt ON rt.object_id = fk.referenced_object_id
		JOIN sys.schemas rs ON rs.schema_id = rt.schema_id
		WHERE ps.name = @p1 AND rs.name = @p1 AND pt.name <> rt.name`, sql.Named("p1", schema))
	if err != nil {
		return nil, err
	}
	refs := map[string][]string{}
	for _, r := range fkRows {
		refs[r[0].String] = append(refs[r[0].String], r[1].String)
	}

	out := make([]SchemaObject, 0, len(rows))
	for _, r := range rows {
		kind, name := r[0].String, r[1].String
		objRefs := []string{}
		if kind == "TABLE" && len(refs[name]) > 0 {
			objRefs = refs[name]
		}
		out = append(out, SchemaObject{Kind: kind, Name: name, References: objRefs})
	}
	return out, nil
}

func exportDDL(s *session, schema, kind, name string) (ExportedDdl, error) {
	if strings.EqualFold(kind, "TABLE") {
		ddl, fks, err := synthesizeTableDDL(s, schema, name)
		if err != nil {
			return ExportedDdl{}, err
		}
		return ExportedDdl{DDL: ddl, ForeignKeys: fks}, nil
	}
	ddl, err := objectDDL(s, schema, name)
	if err != nil {
		return ExportedDdl{}, err
	}
	return ExportedDdl{DDL: ddl}, nil
}
