<#
.SYNOPSIS
    Windows installer for the DinkyDB CLI & Web Studio suite (dinky-client.exe, dinky.exe, and dinky-web).
.DESCRIPTION
    Installs dinky-client.exe (and optionally dinky.exe plus companion .cmd shims including
    the dinky-web desktop Web UI launcher) into the user profile or Program Files, seeds a
    default TOML v1.1 client config if absent, and adds the bin directory to PATH idempotently.
.EXAMPLE
    .\install-windows.ps1
    .\install-windows.ps1 -Mode Client
    .\install-windows.ps1 -Mode Full -Scope Machine
    .\install-windows.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [ValidateSet("Full", "Client")]
    [string]$Mode = "Full",
    [ValidateSet("User", "Machine")]
    [string]$Scope = "User",
    [string]$BinDir = "",
    [switch]$NoPath,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

if ($Scope -eq "Machine") {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
    if (-not $isAdmin) {
        Write-Error "Machine-wide install requires an Administrator PowerShell window (or use default -Scope User)."
        exit 1
    }
    $installRoot = Join-Path $env:ProgramFiles "DinkyDB"
    $envTarget = [EnvironmentVariableTarget]::Machine
} else {
    $installRoot = Join-Path $env:LOCALAPPDATA "Programs\DinkyDB"
    $envTarget = [EnvironmentVariableTarget]::User
}
$installBin = Join-Path $installRoot "bin"

function Remove-FromPath([string]$Dir, [EnvironmentVariableTarget]$Target) {
    $cur = [Environment]::GetEnvironmentVariable("Path", $Target)
    if (-not $cur) { return }
    $parts = $cur -split ';' | Where-Object { $_ -and ($_.TrimEnd('\') -ine $Dir.TrimEnd('\')) }
    [Environment]::SetEnvironmentVariable("Path", ($parts -join ';'), $Target)
}

function Add-ToPath([string]$Dir, [EnvironmentVariableTarget]$Target) {
    $cur = [Environment]::GetEnvironmentVariable("Path", $Target)
    $parts = @()
    if ($cur) { $parts = $cur -split ';' | Where-Object { $_ } }
    if ($parts | Where-Object { $_.TrimEnd('\') -ieq $Dir.TrimEnd('\') }) { return }
    $next = if ($cur) { "$cur;$Dir" } else { $Dir }
    [Environment]::SetEnvironmentVariable("Path", $next, $Target)
}

if ($Uninstall) {
    Remove-FromPath $installBin $envTarget
    if (Test-Path $installRoot) {
        Remove-Item -Recurse -Force $installRoot
    }
    Write-Host "Uninstalled DinkyDB from $installRoot and removed PATH entry." -ForegroundColor Yellow
    exit 0
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Resolve-Path (Join-Path $scriptDir "..\..") -ErrorAction SilentlyContinue

function Resolve-Exe([string]$Name) {
    $candidates = @()
    if ($BinDir) { $candidates += (Join-Path $BinDir $Name) }
    $candidates += (Join-Path $scriptDir $Name)
    if ($repoRoot) {
        $candidates += (Join-Path $repoRoot "dist\windows-x86_64\$Name")
        $candidates += (Join-Path $repoRoot "target\x86_64-pc-windows-gnu\release\$Name")
        $candidates += (Join-Path $repoRoot "target\release\$Name")
    }
    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    throw "$Name not found. Place it next to install-windows.ps1 or pass -BinDir <path>."
}

New-Item -ItemType Directory -Force -Path $installBin | Out-Null

$clientSrc = Resolve-Exe "dinky-client.exe"
$clientDst = Join-Path $installBin "dinky-client.exe"
Copy-Item -Force $clientSrc $clientDst
Write-Host "Installed: $clientDst" -ForegroundColor Green

if ($Mode -eq "Full") {
    $dinkySrc = Resolve-Exe "dinky.exe"
    $dinkyDst = Join-Path $installBin "dinky.exe"
    Copy-Item -Force $dinkySrc $dinkyDst
    Write-Host "Installed: $dinkyDst" -ForegroundColor Green

    # Companion .cmd shims forwarding to dinky.exe (no Windows symlink privilege required)
    $wrappers = @{
        "dinkydump"    = "dump"
        "dinkyrestore" = "restore"
        "dinkybackup"  = "backup"
        "dinkyexport"  = "export"
        "dinkyadmin"   = "admin"
        "dinkycheck"   = "check"
        "dinkytop"     = "top"
        "dinkybench"   = "bench"
        "dinkydiff"    = "diff"
        "dinkykb"      = "kb"
        "dinkyd"       = "serve"
        "dinkysync"    = "sync"
        "dinkypax"     = "pax"
    }
    foreach ($kv in $wrappers.GetEnumerator()) {
        $shimPath = Join-Path $installBin "$($kv.Key).cmd"
        $shimBody = "@echo off`r`n`"%~dp0dinky.exe`" $($kv.Value) %*`r`n"
        Set-Content -Path $shimPath -Value $shimBody -Encoding Ascii -NoNewline
    }
    # dinky-web launcher: bare invocation opens the desktop browser (`web --open`), while explicit flags pass through
    $webShimPath = Join-Path $installBin "dinky-web.cmd"
    $webShimBody = "@echo off`r`nif `"%~1`"==`"`" (`r`n  `"%~dp0dinky.exe`" web --open`r`n) else (`r`n  `"%~dp0dinky.exe`" web %*`r`n)`r`n"
    Set-Content -Path $webShimPath -Value $webShimBody -Encoding Ascii -NoNewline
    Write-Host "Installed companion shims: $($wrappers.Keys -join ', '), dinky-web" -ForegroundColor Green
}

# Seed default TOML v1.1 client config if absent
$cfgDir = Join-Path $env:APPDATA "dinky-client"
$cfgDst = Join-Path $cfgDir "dinky-client.toml"
$cfgExample = if ($repoRoot) { Join-Path $repoRoot "config\dinky-client.example.toml" } else { Join-Path $scriptDir "dinky-client.example.toml" }
if (-not (Test-Path $cfgDst) -and (Test-Path $cfgExample)) {
    New-Item -ItemType Directory -Force -Path $cfgDir | Out-Null
    Copy-Item $cfgExample $cfgDst
    Write-Host "Seeded client config: $cfgDst" -ForegroundColor Cyan
}

if (-not $NoPath) {
    Add-ToPath $installBin $envTarget
    if (-not (($env:Path -split ';') | Where-Object { $_.TrimEnd('\') -ieq $installBin.TrimEnd('\') })) {
        $env:Path = "$env:Path;$installBin"
    }
    Write-Host "Added $installBin to $Scope PATH." -ForegroundColor Cyan
}

& $clientDst --version
if ($Mode -eq "Full") { & (Join-Path $installBin "dinky.exe") --version }
