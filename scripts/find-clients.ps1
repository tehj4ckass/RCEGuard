<#
.SYNOPSIS
    Lists the World of Warcraft clients installed on this machine and the command that installs
    RCEGuard for them.

.DESCRIPTION
    Searches the folders Battle.net installed the game to (from the uninstall entries in the
    registry) and every fixed drive down to a few folder levels for Wow.exe, Wow-64.exe,
    WowB.exe, WowT.exe and WowClassic*.exe. Needs no admin rights and changes nothing: it only
    lists folders and reads the version information of the files it finds.

    Clients that Battle.net installed (in a folder like _retail_ or _classic_) are marked: RCEGuard
    gives them a profile that only reports and never terminates the client.

.PARAMETER SearchPath
    Folders to search instead of all fixed drives. The Battle.net folders are searched anyway.

.PARAMETER Depth
    How many folder levels below a drive or a search path are looked at. Default 5
    (D:\Games\Servers\Warmane\Wow.exe is 3 levels deep).

.EXAMPLE
    .\scripts\find-clients.ps1

.EXAMPLE
    .\scripts\find-clients.ps1 -SearchPath 'D:\Games' -Depth 3
#>
[CmdletBinding()]
param(
    [string[]] $SearchPath,
    [ValidateRange(1, 12)] [int] $Depth = 5
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'ClientSearchTools.ps1')

$found = @(Find-GameClients -SearchPath $SearchPath -Depth $Depth)
Write-Host ''
if ($found.Count -eq 0) {
    Write-Host 'No game client found. Search other folders with -SearchPath, or deeper with -Depth.'
    return
}

$found | Format-Table -AutoSize Path, Kind, Version | Out-String -Width 300 | Write-Host
$paths = ($found | ForEach-Object { "'$($_.Path)'" }) -join ', '
Write-Host 'To watch all of them, run as administrator (or run install.ps1 without -ClientPath to choose):'
Write-Host "  .\scripts\install.ps1 -ClientPath $paths"
