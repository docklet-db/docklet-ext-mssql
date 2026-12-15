# docklet-ext-mssql

[Docklet](https://github.com/docklet-db/docklet-app) 的独立 **Microsoft SQL Server** 数据库驱动。

纯 Go 实现（基于官方 [go-mssqldb](https://github.com/microsoft/go-mssqldb)），无需安装 ODBC 驱动、FreeTDS 或 CGo 运行时，跨 macOS / Windows / Linux 开箱即用。

## 支持特性

- **版本兼容**：Microsoft SQL Server 2012 – 2022 与 Azure SQL Database，支持命名实例（`host\INSTANCE`）及 TLS 加密连接。
- **元数据与对象浏览**：自动过滤内置角色模式，优先展示 `dbo` 与当前默认模式；完整读取表、视图、列类型（精确还原 `NVARCHAR(N)`/`(MAX)`/`DECIMAL(p,s)`）、主外键、索引、CHECK 约束、触发器、`MS_Description` 注释与存储统计。
- **安全查询与执行计划**：支持查询取消（`cancelQuery`）、手动事务提交/回滚（含 `COMMIT TRAN` / `ROLLBACK TRAN`）、T-SQL 读写安全护栏（拦截未确认的 DML/DDL、`SELECT ... INTO`、分号拼接与嵌套注释绕过），并透明支持 `EXPLAIN`（`SET SHOWPLAN_TEXT ON`）与 `EXPLAIN ANALYZE`（`SET STATISTICS PROFILE ON`）。
- **数据类型保真**：自动将 SQL Server `UNIQUEIDENTIFIER` 还原为标准 UUID 字符串、`DECIMAL`/`MONEY` 与 `SQL_VARIANT` 数值保留完整精度、非有限浮点安全序列化。

## 本地构建与测试

```sh
go vet ./...
go test -race -v ./...
./scripts/package.sh
```

## 安装到 Docklet

在 Docklet 中打开「设置 → 驱动」，点击「SQL Server」旁的 **下载安装** 即可手动按需安装（支持 SHA-256 校验与系统/手动代理）。

## License

[MIT](./LICENSE)
