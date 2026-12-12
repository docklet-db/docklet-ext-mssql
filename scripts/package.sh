#!/bin/sh
# Builds the driver and lays it out as Docklet installs it:
#   dist/mssql/manifest.json + dist/mssql/docklet-driver-mssql(.exe)
# Optional arguments: GOOS GOARCH, else this machine.
set -eu
cd "$(dirname "$0")/.."
os="${1:-$(go env GOOS)}"
arch="${2:-$(go env GOARCH)}"
exe=docklet-driver-mssql
[ "$os" = windows ] && exe="$exe.exe"
rm -rf dist/mssql
mkdir -p dist/mssql
CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags="-s -w" -o "dist/mssql/$exe" .
cp manifest.json dist/mssql/
echo "$(pwd)/dist/mssql"
