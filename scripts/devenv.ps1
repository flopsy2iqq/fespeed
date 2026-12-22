# Dot-source this file before any go command:  . .\scripts\devenv.ps1
# Set FESPEED_DEPS to keep the downloaded modules and the build cache in one
# folder outside the user profile; without it Go uses its own directories.
# scripts\devenv.local.ps1 (not in git) may set it for this machine.
$local = Join-Path $PSScriptRoot 'devenv.local.ps1'
if (Test-Path $local) { . $local }
if ($env:FESPEED_DEPS) {
    $env:GOMODCACHE = Join-Path $env:FESPEED_DEPS 'gomodcache'
    $env:GOCACHE    = Join-Path $env:FESPEED_DEPS 'gocache'
}
$env:GOTOOLCHAIN = 'local'
$env:CGO_ENABLED = '0'
$env:GOFLAGS = '-mod=readonly'  # use -mod=mod explicitly when changing dependencies
