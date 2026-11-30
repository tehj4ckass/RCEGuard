<#
.SYNOPSIS
    Renders the Sysmon configuration for one or more game clients from the template.

.DESCRIPTION
    Writes every line of sysmon/rceguard-sysmon.template.xml that holds a placeholder once per
    client, with the client path ({{CLIENT_IMAGE}}) or its folder ({{GAME_DIR}}) filled in, and
    writes the result. Needs no admin rights and changes nothing on the system, so it can be
    used to review the configuration before installing it.

.PARAMETER ClientPath
    Full paths of the monitored clients, e.g. D:\Games\Warmane\Wow.exe. One or more.

.PARAMETER OutFile
    Where the rendered configuration is written.

.PARAMETER AllowMissingClient
    Skips the check that the clients exist (for reviewing a configuration on another machine).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string[]] $ClientPath,
    [Parameter(Mandatory)] [string] $OutFile,
    [switch] $AllowMissingClient
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$clients = @()
foreach ($path in $ClientPath) {
    if (-not [IO.Path]::IsPathRooted($path)) {
        throw "ClientPath must be a full path, got '$path'."
    }
    if ([IO.Path]::GetExtension($path) -ne '.exe') {
        throw "ClientPath must point to an .exe, got '$path'."
    }
    if (-not $AllowMissingClient -and -not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Client not found: '$path'."
    }
    # Sysmon separates the values of "contains any" with ';' and the template is XML.
    if ($path -match '[;<>"{}]') {
        throw "ClientPath contains a character that is not supported (; < > `" { }): '$path'."
    }

    $image = [IO.Path]::GetFullPath($path)
    $gameDir = [IO.Path]::GetDirectoryName($image)
    if ([string]::IsNullOrEmpty($gameDir)) {
        throw "ClientPath has no parent folder: '$path'."
    }
    if (-not $gameDir.EndsWith('\')) { $gameDir += '\' }
    if (@($clients | Where-Object { [string]::Equals($_.Image, $image, [StringComparison]::OrdinalIgnoreCase) }).Count -eq 0) {
        $clients += [pscustomobject]@{ Image = $image; GameDir = $gameDir }
    }
}

$templatePath = Join-Path $PSScriptRoot '..\sysmon\rceguard-sysmon.template.xml'
$template = [IO.File]::ReadAllText($templatePath)

$escape = { param($value) [Security.SecurityElement]::Escape($value) }
# Two clients in one folder share the folder: its exclusions are written once.
$gameDirs = @($clients | ForEach-Object { $_.GameDir } | Sort-Object -Unique)
$lines = foreach ($line in ($template -split "`r?`n")) {
    if ($line.Contains('{{CLIENT_IMAGE}}')) {
        foreach ($client in $clients) { $line.Replace('{{CLIENT_IMAGE}}', (& $escape $client.Image)) }
    }
    elseif ($line.Contains('{{GAME_DIR}}')) {
        foreach ($dir in $gameDirs) { $line.Replace('{{GAME_DIR}}', (& $escape $dir)) }
    }
    else {
        $line
    }
}
$rendered = ($lines -join "`r`n")

if ($rendered -match '\{\{[A-Z_]+\}\}') {
    throw "Unresolved placeholder in the template: $($Matches[0])"
}
# Fail here rather than inside Sysmon if the result is not well-formed XML.
$null = [xml] $rendered

$outDir = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($OutFile))
if (-not (Test-Path -LiteralPath $outDir)) {
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
}
[IO.File]::WriteAllText($OutFile, $rendered, [Text.UTF8Encoding]::new($false))

Write-Host "Sysmon configuration for $($clients.Count) client(s) written to '$OutFile':"
foreach ($client in $clients) { Write-Host "  $($client.Image)" }
