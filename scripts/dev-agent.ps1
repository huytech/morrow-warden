$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$go = Join-Path $root ".toolchain/go/bin/go.exe"
$config = Join-Path $root "data/dev-agent.json"
New-Item -ItemType Directory -Force -Path (Split-Path $config) | Out-Null
if (-not (Test-Path $config)) {
  @"
{
  "serverUrl": "http://127.0.0.1:9080",
  "enrollmentToken": "dev-enrollment-token-change-me",
  "name": "Windows development agent",
  "applyEnabled": false,
  "interval": "10s",
  "protectedPorts": [22]
}
"@ | Set-Content -LiteralPath $config -Encoding Ascii
}
& $go run ./cmd/agent --config $config
