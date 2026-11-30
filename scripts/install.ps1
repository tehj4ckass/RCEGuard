#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs RCEGuard: the Sysmon sensor for the game clients and the guard service that reacts to it.

.DESCRIPTION
    The script
      1. finds the game clients: the ones given with -ClientPath, or, without it, it searches
         the machine for installed World of Warcraft clients (scripts\find-clients.ps1 does the
         same without installing anything) and asks which of them to watch,
      2. creates C:\ProgramData\RCEGuard, writable by administrators only,
      3. renders the Sysmon configuration for these clients,
      4. installs Sysmon with it, or loads it into a Sysmon that RCEGuard installed earlier,
      5. with -BlockChildProcesses: tells Windows Exploit Protection that the clients may not
         start other programs (not for clients Battle.net installed),
      6. gives every client a profile in the configuration of the guard (see -Learning),
      7. copies the published guard service to C:\Program Files\RCEGuard and registers it as the
         Windows service 'RCEGuard': LocalSystem, automatic start, depends on Sysmon, restarted by
         Windows after a failure. Publish the service first with '.\build.ps1 -Publish'.
      8. copies the published tray application to C:\Program Files\RCEGuard Tray, lets Windows
         start it for every user at sign-in, and starts it now.

    Running the script again points the sensor at the clients chosen then and updates the
    service. -SkipService installs only the sensor.

    Profiles: without a configuration file the guard makes one profile per client itself. If
    there is a file (allowlists, notifications), the script keeps everything in it and only adds
    a profile for each client that has none, through 'RCEGuard.Service.exe --add-client'. A new
    profile starts in learning mode, because nothing is known yet about the servers that client
    talks to. A client Battle.net installed (in a folder like _retail_ or _classic_) also gets
    "reportOnly": it is watched and reported on, but never terminated, because its own launcher,
    crash reporter and anti-cheat would set off the rules. A profile is never removed by this
    script; one for a client the sensor no longer watches simply sees no events.

    Sysmon has one configuration per machine. If a Sysmon that RCEGuard did not install is
    already present, the script stops, because loading this configuration would replace the
    existing one. -ReplaceExistingConfig overrides that; the old rules are dumped to a text
    file first, but they cannot be restored automatically.

    Sysmon 15 sometimes fails to register its event manifest on recent Windows builds
    ("wevtutil.exe returned failure", exit code 13). The script then removes what the attempt
    left behind and tries once more; if that fails too, it leaves nothing behind and asks for a
    restart.

    Sysmon is not shipped with RCEGuard. Pass a Sysmon64.exe you downloaded from Microsoft
    with -SysmonPath, or let the script fetch it from download.sysinternals.com with
    -DownloadSysmon. Installing Sysmon requires accepting the Sysinternals licence terms
    (https://learn.microsoft.com/sysinternals/license-terms); confirm that with
    -AcceptSysmonEula.

.PARAMETER ClientPath
    Full paths of the game clients to watch. Without it the script searches the machine and asks.

.PARAMETER SearchPath
    Without -ClientPath: folders to search instead of all fixed drives (the folders Battle.net
    installed the game to are searched anyway).

.PARAMETER ServicePath
    Folder with the published service; default is artifacts\service of this repository.

.PARAMETER SkipService
    Installs only the sensor. A guard service that is already installed is kept and restarted.

.PARAMETER TrayPath
    Folder with the published tray application; default is artifacts\tray of this repository.

.PARAMETER SkipTray
    Does not install the tray application. One that is already installed stays as it is.

.PARAMETER BlockChildProcesses
    Turns on the Exploit Protection setting "Do not allow child processes" for the client: Windows
    then refuses when the client tries to start another program. Off unless asked for, because it
    can break things a client does on purpose (opening a link, a crash reporter, a launcher):
    try the client with it before relying on it. It applies from the next start of the client.
    Once turned on it stays on when the script is run again without the switch; turn it off with
    -AllowChildProcesses. uninstall.ps1 puts the setting back as it was.

.PARAMETER AllowChildProcesses
    Takes back what -BlockChildProcesses did: the setting goes back to what it was before.

.PARAMETER Learning
    For the first sessions: writes a configuration (appsettings.json in the data folder) with a
    profile per client, all in learning mode. RCEGuard then watches the clients and notes what
    they do, but terminates and blocks nothing; see "Learning mode" in the README. Only if there
    is no configuration yet (clients added to an existing one learn anyway). Learning mode is
    turned off again in that file or with the mode in the tray application.

.EXAMPLE
    .\install.ps1 -DownloadSysmon -AcceptSysmonEula
    Searches the machine for game clients, asks which to watch, and installs everything.

.EXAMPLE
    .\install.ps1 -ClientPath 'D:\Games\Warmane\Wow.exe' -DownloadSysmon -AcceptSysmonEula

.EXAMPLE
    .\install.ps1 -ClientPath 'D:\Games\Warmane\Wow.exe', 'C:\Program Files (x86)\World of Warcraft\_retail_\Wow.exe'
    Watches two clients; the second only reports (Battle.net).

.EXAMPLE
    .\install.ps1 -ClientPath 'C:\RCEGuardTest\Wow.exe'
    Points an already installed RCEGuard sensor at another client (e.g. the simulator).

.EXAMPLE
    .\install.ps1 -ClientPath 'D:\Games\Warmane\Wow.exe' -Learning
    Points RCEGuard at the game client and starts with learning mode.
#>
[CmdletBinding()]
param(
    [string[]] $ClientPath,
    [string[]] $SearchPath,
    [string] $SysmonPath,
    [switch] $DownloadSysmon,
    [switch] $AcceptSysmonEula,
    [switch] $ReplaceExistingConfig,
    [string] $ServicePath,
    [switch] $SkipService,
    [string] $TrayPath,
    [switch] $SkipTray,
    [switch] $BlockChildProcesses,
    [switch] $AllowChildProcesses,
    [switch] $Learning
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$dataDir = Join-Path $env:ProgramData 'RCEGuard'
$configPath = Join-Path $dataDir 'sysmon-config.xml'
$statePath = Join-Path $dataDir 'install-state.json'
$settingsPath = Join-Path $dataDir 'appsettings.json'
$sysmonUrl = 'https://download.sysinternals.com/files/Sysmon.zip'

. (Join-Path $PSScriptRoot 'SysmonTools.ps1')
. (Join-Path $PSScriptRoot 'GuardServiceTools.ps1')
. (Join-Path $PSScriptRoot 'ExploitProtectionTools.ps1')
. (Join-Path $PSScriptRoot 'TrayTools.ps1')
. (Join-Path $PSScriptRoot 'ClientSearchTools.ps1')

# Check this before anything on the machine is changed.
if ($null -eq (Get-InstalledSysmon)) {
    # Sysmon has to be installed. Without these the script would stop half way, after it had
    # already created the data folder (seen on 2026-11-15: a folder nothing removed again).
    if (-not $AcceptSysmonEula) {
        throw "Sysmon is not installed. Installing it requires -AcceptSysmonEula (https://learn.microsoft.com/sysinternals/license-terms)."
    }
    if ($SysmonPath -and $DownloadSysmon) {
        throw 'Use either -SysmonPath or -DownloadSysmon, not both.'
    }
    if (-not $SysmonPath -and -not $DownloadSysmon) {
        throw "Sysmon is not installed. Pass -SysmonPath <Sysmon64.exe> or -DownloadSysmon (downloads $sysmonUrl)."
    }
}
if ($BlockChildProcesses -and $AllowChildProcesses) {
    throw 'Use either -BlockChildProcesses or -AllowChildProcesses, not both.'
}
if ($Learning -and (Test-Path -LiteralPath $settingsPath)) {
    # Somebody wrote that file on purpose (allowlists, notifications): it is not this script's to change.
    throw "There is a configuration already ('$settingsPath'), and install.ps1 does not change it. To learn, set `"learning`": true in the profile of the client there and restart the service (Restart-Service RCEGuard). Run install.ps1 without -Learning to keep the configuration as it is."
}
if ($Learning -and $SkipService) {
    throw '-Learning is about the guard service; it cannot be combined with -SkipService.'
}
if (-not $SkipService) {
    # Not a param default: under 'powershell.exe -File' $PSScriptRoot is still empty in the param block.
    if (-not $ServicePath) { $ServicePath = Join-Path $PSScriptRoot '..\artifacts\service' }
    $ServicePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ServicePath)
    if (-not (Test-Path -LiteralPath (Join-Path $ServicePath $script:GuardExeName) -PathType Leaf)) {
        throw "No published service in '$ServicePath'. Publish it first with '.\build.ps1 -Publish' (no admin rights needed), or pass -SkipService to install only the sensor."
    }
}
if (-not $SkipTray) {
    if (-not $TrayPath) { $TrayPath = Join-Path $PSScriptRoot '..\artifacts\tray' }
    $TrayPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TrayPath)
    if (-not (Test-Path -LiteralPath (Join-Path $TrayPath $script:TrayExeName) -PathType Leaf)) {
        throw "No published tray application in '$TrayPath'. Publish it first with '.\build.ps1 -Publish' (no admin rights needed), or pass -SkipTray."
    }
}

# --- Which clients: given, or searched for and chosen. Before anything on the machine is changed. ---
$previousState = if (Test-Path -LiteralPath $statePath) { Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json } else { $null }
$watchedBefore = @()
if ($null -ne $previousState) {
    $watchedBefore = @(@(Get-StateValue $previousState 'clientPaths' @()) | ForEach-Object { [string] $_ } | Where-Object { $_ })
    if ($watchedBefore.Count -eq 0 -and [string] (Get-StateValue $previousState 'clientPath' '')) {
        $watchedBefore = @([string] $previousState.clientPath)
    }
}
if ($ClientPath) {
    $clients = @($ClientPath | ForEach-Object { [IO.Path]::GetFullPath($_) })
}
else {
    $found = @(Find-GameClients -SearchPath $SearchPath)
    # Clients watched so far that the search did not reach are offered as well.
    foreach ($path in $watchedBefore) {
        if ((Test-Path -LiteralPath $path -PathType Leaf) -and @($found | Where-Object { [string]::Equals($_.Path, $path, [StringComparison]::OrdinalIgnoreCase) }).Count -eq 0) {
            $found += [pscustomobject]@{ Path = $path; Kind = $(if (Test-BattleNetClient $path) { 'Battle.net' } else { 'standalone' }); Version = ''; Folder = Split-Path -Parent $path }
        }
    }
    if ($found.Count -eq 0) {
        throw 'No game client found. Name the clients with -ClientPath, or search other folders with -SearchPath.'
    }
    $clients = @(Select-GameClients $found $watchedBefore)
    if ($clients.Count -eq 0) {
        throw 'No client was chosen. Nothing was changed.'
    }
}
$unique = @()
foreach ($path in $clients) {
    if (@($unique | Where-Object { [string]::Equals($_, $path, [StringComparison]::OrdinalIgnoreCase) }).Count -eq 0) { $unique += $path }
}
$clients = $unique
foreach ($path in $clients) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Client not found: '$path'." }
}

function Assert-MicrosoftSigned([string] $path) {
    $signature = Get-AuthenticodeSignature -LiteralPath $path
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
        throw "'$path' is not a validly signed Microsoft binary (status: $($signature.Status)). Aborting."
    }
}

# --- 1. Data folder, writable by administrators and SYSTEM only -------------------------------
if (-not (Test-Path -LiteralPath $dataDir)) {
    New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
}
# Well-known SIDs instead of names, so this works on every Windows language.
& icacls.exe $dataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Could not set the access rights on '$dataDir'." }

$state = if (Test-Path -LiteralPath $statePath) {
    Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
} else {
    $null
}

# --- 2. Render the configuration ---------------------------------------------------------------
& (Join-Path $PSScriptRoot 'render-config.ps1') -ClientPath $clients -OutFile $configPath

# --- 3. Install Sysmon or update its configuration ---------------------------------------------
$installed = Get-InstalledSysmon
$sysmonInstalledByRceGuard = $false
$replacedForeignConfig = $false
# What 'sysmon -u' will leave behind later. uninstall.ps1 removes it only if this installation brought it.
$sysmonLogFileCreated = $false
$sysmonEulaKeyCreated = $false
$installedBySid = ''

if ($null -ne $installed) {
    $ours = $null -ne $state -and $state.sysmonInstalledByRceGuard
    if (-not $ours -and -not $ReplaceExistingConfig) {
        throw @"
Sysmon is already installed on this machine (service '$($installed.ServiceName)') and was not installed by RCEGuard.
Loading the RCEGuard configuration would replace its current rules.
Merge '$configPath' into your own configuration, or run again with -ReplaceExistingConfig.
"@
    }
    if (-not $ours) {
        $backup = Join-Path $dataDir ("sysmon-rules-before-rceguard-{0:yyyyMMdd-HHmmss}.txt" -f (Get-Date))
        Invoke-Sysmon $installed.Exe @('-c') | Set-Content -LiteralPath $backup -Encoding UTF8
        Write-Warning "Existing Sysmon rules dumped to '$backup'. They are replaced now and are not restored by uninstall.ps1."
        $replacedForeignConfig = $true
    }
    $sysmonInstalledByRceGuard = $ours
    if ($ours) {
        $sysmonLogFileCreated = [bool] (Get-StateValue $state 'sysmonLogFileCreated')
        $sysmonEulaKeyCreated = [bool] (Get-StateValue $state 'sysmonEulaKeyCreated')
        $installedBySid = [string] (Get-StateValue $state 'installedBySid' '')
    }
    Invoke-Sysmon $installed.Exe @('-c', $configPath) | Out-Null
    Write-Host "Sysmon configuration updated (service '$($installed.ServiceName)')."
}
else {
    # Whether Sysmon can be installed at all (licence, where to take it from) was checked at the top.
    $logFileBefore = Test-Path -LiteralPath $script:SysmonLogFile
    $eulaKeyBefore = Test-Path -LiteralPath $script:SysmonEulaKey
    $tempDir = $null
    try {
        if ($DownloadSysmon) {
            $tempDir = Join-Path ([IO.Path]::GetTempPath()) ("rceguard-sysmon-" + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $tempDir | Out-Null
            $zip = Join-Path $tempDir 'Sysmon.zip'
            Write-Host "Downloading $sysmonUrl ..."
            Invoke-WebRequest -Uri $sysmonUrl -OutFile $zip -UseBasicParsing
            Expand-Archive -LiteralPath $zip -DestinationPath $tempDir
            $SysmonPath = Join-Path $tempDir 'Sysmon64.exe'
        }
        if (-not (Test-Path -LiteralPath $SysmonPath -PathType Leaf)) {
            throw "Sysmon binary not found: '$SysmonPath'."
        }
        Assert-MicrosoftSigned $SysmonPath
        Install-SysmonWithRetry $SysmonPath $configPath
    }
    catch {
        # Nothing was installed: do not leave what the attempt wrote, nor the data folder of a sensor that does not exist.
        foreach ($problem in @(Remove-SysmonTraces (-not $logFileBefore) (-not $eulaKeyBefore))) { Write-Warning $problem }
        if (-not (Test-Path -LiteralPath $statePath)) {
            Remove-Item -LiteralPath $configPath -Force -ErrorAction SilentlyContinue
            if (@(Get-ChildItem -LiteralPath $dataDir -Force -ErrorAction SilentlyContinue).Count -eq 0) {
                Remove-Item -LiteralPath $dataDir -Force -ErrorAction SilentlyContinue
            }
        }
        throw
    }
    finally {
        if ($tempDir -and (Test-Path -LiteralPath $tempDir)) {
            Remove-Item -LiteralPath $tempDir -Recurse -Force
        }
    }

    $installed = Get-InstalledSysmon
    if ($null -eq $installed) { throw 'Sysmon reported success, but its service was not found afterwards.' }
    $sysmonInstalledByRceGuard = $true
    $sysmonLogFileCreated = -not $logFileBefore
    $sysmonEulaKeyCreated = -not $eulaKeyBefore
    # The licence note lies in the registry of the user who runs this script; only that user's uninstall removes it.
    $installedBySid = Get-CurrentUserSid
    Write-Host "Sysmon installed (service '$($installed.ServiceName)')."
}

# --- 4. Exploit Protection: the clients may not start other programs ---------------------------
# Without the switch the setting stays as the last run of this script left it.
$currentBlocks = Get-ChildProcessBlockList $state
$blockWanted =
    if ($BlockChildProcesses) { $true }
    elseif ($AllowChildProcesses) { $false }
    else { $currentBlocks.Count -gt 0 }
# Not for Battle.net clients: their launcher and crash reporter are child processes on purpose.
$blockClients = @($clients | Where-Object { -not (Test-BattleNetClient $_) })
if ($blockWanted) {
    foreach ($path in @($clients | Where-Object { Test-BattleNetClient $_ })) {
        Write-Host "Exploit Protection: not turned on for '$path' (installed by Battle.net, which starts helpers from the client)."
    }
}
$block = Update-ChildProcessBlocks $currentBlocks $blockClients $blockWanted

# --- 5. Remember what was done, for uninstall.ps1 and for the service --------------------------
# The service reads the client paths from this file when it starts, so it is written first.
$replaced = [bool] ($replacedForeignConfig -or ($null -ne $state -and $state.replacedForeignConfig))
function Write-InstallState([bool] $serviceInstalled) {
    [ordered]@{
        # The first client alone, as installations that watched one client wrote it; all of them in clientPaths.
        clientPath                = $clients[0]
        clientPaths               = @($clients)
        sysmonServiceName         = $installed.ServiceName
        sysmonExe                 = $installed.Exe
        sysmonInstalledByRceGuard = [bool] $sysmonInstalledByRceGuard
        sysmonLogFileCreated      = [bool] $sysmonLogFileCreated
        sysmonEulaKeyCreated      = [bool] $sysmonEulaKeyCreated
        installedBySid            = [string] $installedBySid
        replacedForeignConfig     = $replaced
        # The clients RCEGuard turned "Do not allow child processes" on for: Path, the setting before
        # (Before), and whether Windows had an Exploit Protection entry for it before (EntryBefore;
        # if not, the entry goes completely).
        childProcessBlocks        = @($block.Entries)
        serviceInstalled          = $serviceInstalled
        updatedUtc                = (Get-Date).ToUniversalTime().ToString('o')
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $statePath -Encoding UTF8
}

$existingService = Get-GuardService
$serviceIsOurs = $null -ne $existingService -and (Test-GuardServiceIsOurs $existingService)
Write-InstallState $serviceIsOurs

if (@($block.Problems).Count -gt 0) {
    # After the state was written: it says how far the change got, so the next run and uninstall.ps1 can go on from there.
    throw "The Exploit Protection setting could not be changed: $($block.Problems -join '; ')`nThe sensor is installed; the guard service was not touched. Fix the cause and run install.ps1 again."
}

Write-Host ''
Write-Host "RCEGuard sensor is active for $($clients.Count) client(s):"
foreach ($path in $clients) {
    $kind = if (Test-BattleNetClient $path) { 'Battle.net, report only' } else { 'standalone' }
    Write-Host "  $path ($kind)"
}

# --- 6. A profile for every client ---------------------------------------------------------------
# Before the service starts: it reads the configuration once, at its start. The service program
# does the editing ('--set-mode', '--add-client'): it keeps everything else in the file and checks the result.
$configExe = if (-not $SkipService) { Join-Path $ServicePath $script:GuardExeName } else { Join-Path $script:GuardInstallDir $script:GuardExeName }
$configArgs = @()
if ($Learning) {
    # There is no file yet (checked at the top): it is written from a profile per client, all learning.
    $configArgs = @('--set-mode', 'learning')
}
elseif (Test-Path -LiteralPath $settingsPath) {
    foreach ($path in $clients) { $configArgs += @('--add-client', $path) }
}
if ($configArgs.Count -gt 0) {
    if (-not $SkipService) {
        # The service is replaced in the next step anyway. Stopped now, the command does not restart
        # it, and the new service reads the new configuration once, when it starts.
        Stop-GuardService
    }
    if (Test-Path -LiteralPath $configExe -PathType Leaf) {
        & $configExe @configArgs
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Adding the profiles did not work out (exit code $LASTEXITCODE, see above). The clients without a profile are not judged by the guard until they have one."
        }
    }
    else {
        Write-Warning "'$configExe' was not found, so no profiles were added. The clients without a profile in '$settingsPath' are not judged by the guard."
    }
}

# --- 7. The guard service ----------------------------------------------------------------------
if (-not $SkipService) {
    Install-GuardService $ServicePath $installed.ServiceName $dataDir
    Write-InstallState $true
    Write-Host "RCEGuard service is running (Windows service '$script:GuardServiceName', LocalSystem, starts with Windows)."
    Write-Host "Its log: $(Join-Path $dataDir $script:GuardLogName)"
}
elseif ($serviceIsOurs) {
    # The service only reads the client path when it starts.
    Restart-GuardService $dataDir
    Write-Host 'RCEGuard service restarted with the new settings.'
}
else {
    Write-Host 'The guard service was not installed (-SkipService). Watch the events with: .\show-events.ps1 -Follow'
}

# --- 8. The tray application -------------------------------------------------------------------
if (-not $SkipTray) {
    Install-GuardTray $TrayPath
    Start-GuardTray
    Write-Host "RCEGuard tray application installed ('$script:TrayInstallDir'). It starts for every user at sign-in and was started now: look for the shield next to the clock."
}

# A look at the client files themselves; never a reason for the installation to fail.
foreach ($path in $clients) {
    try {
        . (Join-Path $PSScriptRoot 'ClientFileTools.ps1')
        $clientFile = Get-ClientFileInfo $path
        $writableCode = @($clientFile.WritableExecutable | ForEach-Object { $_.Name })
        if ($writableCode.Count -gt 0) {
            Write-Host ''
            Write-Host "Note: '$path' has a section that is both writable and executable ($($writableCode -join ', ')): code that gets written there can run." -ForegroundColor Yellow
            Write-Host "  '.\scripts\patch-client.ps1 -ClientPath <file> -CheckOnly' says more; see `"Patching the client`" in the README. RCEGuard does not change the file." -ForegroundColor Yellow
        }
    }
    catch { Write-Verbose "The client file '$path' could not be looked at: $($_.Exception.Message)" }
}

if ($Learning) {
    Write-Host ''
    Write-Host 'Learning mode is ON for every client.' -ForegroundColor Yellow
    Write-Host '  RCEGuard watches the clients and notes what they do. It terminates nothing and blocks nothing: the clients are NOT protected while this is on.' -ForegroundColor Yellow
    Write-Host "  After a session or two, look at what was noted: the button `"What was learned ...`" in the window of the tray application, or '$(Join-Path $script:GuardInstallDir $script:GuardExeName)' --learned" -ForegroundColor Yellow
    Write-Host "  Then put what you recognise into '$settingsPath', set `"learning`": false there and run: Restart-Service RCEGuard" -ForegroundColor Yellow
}
