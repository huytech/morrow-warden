$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$go = Join-Path $root ".toolchain/go/bin/go.exe"
$env:WARDEN_LISTEN = "127.0.0.1:9080"
$env:WARDEN_DATA_FILE = Join-Path $root "data/dev-warden.json"
$env:WARDEN_ADMIN_TOKEN = "dev-admin-token-change-me"
$env:WARDEN_ENROLLMENT_TOKEN = "dev-enrollment-token-change-me"
$env:WARDEN_WEB_ORIGIN = "http://localhost:3000"
$env:WARDEN_PUBLIC_URL = "http://127.0.0.1:9080"
& $go run ./cmd/control-plane
