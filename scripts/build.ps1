# Builds bin\fespeed.exe: one self-contained GUI-subsystem binary with the
# Windows resources (icon, manifest) and the embedded wintun.dll.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1 [-Version 1.0.0] [-Test]
param(
    [string]$Version = "",
    [switch]$Test
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
. (Join-Path $PSScriptRoot "devenv.ps1")
$env:GOFLAGS = "-mod=readonly"

if (-not $Version) {
    $sha = (git rev-parse --short HEAD 2>$null)
    if (-not $sha) { $sha = "local" }
    $Version = "0.1.0-" + (Get-Date -Format "yyyyMMdd") + "-" + $sha
}

if ($Test) {
    go vet ./...
    if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
    go test ./...
    if ($LASTEXITCODE -ne 0) { throw "go test failed" }
}

# Windows resources: icon and manifest (asInvoker, per-monitor DPI, common controls v6).
go run ./tools/mkres -out cmd/fespeed/rsrc_windows_amd64.syso -version $Version
if ($LASTEXITCODE -ne 0) { throw "mkres failed" }

New-Item -ItemType Directory -Force -Path bin | Out-Null
$ldflags = "-s -w -H windowsgui -X main.build=$Version"
# "production" turns off WebView2 devtools and the default context menu in Wails.
go build -tags production -trimpath -ldflags $ldflags -o bin\fespeed.exe ./cmd/fespeed
if ($LASTEXITCODE -ne 0) { throw "go build failed" }

$exe = Get-Item bin\fespeed.exe
"built {0} ({1:N1} MB), version {2}" -f $exe.FullName, ($exe.Length / 1MB), $Version
