<#
.SYNOPSIS
  Keeps the bundled queries identical to the Perception queries of the AI-Agent-Security-Hunting library.

.DESCRIPTION
  The console runs the .kql files in ./queries. They are a copy of queries/10-perception in AI-Agent-Security-Hunting, which the
  Perception auditing guide documents. -Check reports every file that differs, is missing, or exists only here, and exits
  with 1 when there is any. Without -Check the library's files are copied over the bundled ones, and bundled files the
  library no longer has are removed.

.EXAMPLE
  ./tools/Sync-Queries.ps1 -Library ../AI-Agent-Security-Hunting -Check

.EXAMPLE
  ./tools/Sync-Queries.ps1 -Library ../AI-Agent-Security-Hunting
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$Library,
    [switch]$Check
)

$ErrorActionPreference = 'Stop'
$source = Join-Path $Library 'queries/10-perception'
$target = Join-Path (Split-Path $PSScriptRoot -Parent) 'queries'
if (-not (Test-Path -LiteralPath $source)) { throw "No queries/10-perception folder under $Library." }

# Line endings differ between a checkout and the repository, so files are compared on their text with LF endings.
function Get-QueryText {
    param([string]$Path)
    (Get-Content -Raw -LiteralPath $Path) -replace "`r`n", "`n"
}

$theirs = @{}
foreach ($f in Get-ChildItem -LiteralPath $source -Filter '*.kql') { $theirs[$f.Name] = $f.FullName }
$ours = @{}
foreach ($f in Get-ChildItem -LiteralPath $target -Filter '*.kql') { $ours[$f.Name] = $f.FullName }

$differences = foreach ($name in @($theirs.Keys + $ours.Keys | Sort-Object -Unique)) {
    $state = if (-not $ours.ContainsKey($name)) { 'missing here' }
             elseif (-not $theirs.ContainsKey($name)) { 'not in the library' }
             elseif ((Get-QueryText $ours[$name]) -ne (Get-QueryText $theirs[$name])) { 'differs' }
    if ($state) { [pscustomobject]@{ Query = $name; State = $state } }
}

if ($Check) {
    if ($differences) { $differences | Format-Table -AutoSize | Out-Host; exit 1 }
    Write-Host "The $($ours.Count) bundled queries match the library." -ForegroundColor Green
    return
}

foreach ($d in $differences) {
    if ($d.State -eq 'not in the library') {
        if ($PSCmdlet.ShouldProcess($d.Query, 'Remove bundled query')) { Remove-Item -LiteralPath $ours[$d.Query] }
    } elseif ($PSCmdlet.ShouldProcess($d.Query, 'Copy from the library')) {
        Copy-Item -LiteralPath $theirs[$d.Query] -Destination (Join-Path $target $d.Query) -Force
    }
}
Write-Host ("{0} queries updated." -f @($differences).Count)
