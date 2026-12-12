// docklet-driver-mssql: Docklet's SQL Server driver, a pure-Go process Docklet
// starts and talks to over stdin/stdout NDJSON (protocol.go). Needs no ODBC or FreeTDS.
package main

import (
	"fmt"
	"os"
)

// DriverVersion must match manifest.json's version (verified by tests).
const DriverVersion = "0.1.0"

func main() {
	if err := Serve(NewMssqlDriver(), DriverVersion, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
