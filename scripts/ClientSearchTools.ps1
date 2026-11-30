# Helpers that find installed World of Warcraft clients, shared by find-clients.ps1 and install.ps1.
# Dot-source this file; it does nothing by itself. Only reads: folder listings, the uninstall
# entries in the registry, and the version information in the header of a found file. No game
# client is started or opened for writing.

# File names of game clients: Wow.exe (all versions), Wow-64.exe (64-bit clients of some
# expansions), WowB/WowT (beta, test realm), WowClassic*.exe (Classic from Battle.net).
$script:ClientNamePattern = '^Wow(-64|B|T|Classic|ClassicB|ClassicT)?\.exe$'

# Folders that are never searched: Windows itself, recycle bins, package caches, profiles' AppData.
$script:SkippedFolders = @(
    'Windows', '$Recycle.Bin', 'System Volume Information', 'Recovery', 'PerfLogs', 'Config.Msi',
    'AppData', 'node_modules', '.git', 'WinSxS', 'Microsoft', 'Package Cache', 'WindowsApps'
)

function Test-BattleNetClient([string] $clientPath) {
    # Battle.net puts every flavour into a folder like _retail_, _classic_, _classic_era_, _ptr_.
    # Same rule as ClientKinds.IsBattleNet in the service.
    $folder = Split-Path -Leaf (Split-Path -Parent $clientPath)
    return $folder -match '^_[A-Za-z0-9_]*[A-Za-z0-9][A-Za-z0-9_]*_$'
}

function Get-BattleNetGameFolders {
    # Where Battle.net installed the game, from the uninstall entries in the registry.
    $keys = @(
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($key in $keys) {
        foreach ($entry in @(Get-ItemProperty -Path $key -ErrorAction SilentlyContinue)) {
            # Many entries lack one of the values; under strict mode a missing one must not be read.
            $name = if ($entry.PSObject.Properties['DisplayName']) { [string] $entry.DisplayName } else { '' }
            $location = if ($entry.PSObject.Properties['InstallLocation']) { [string] $entry.InstallLocation } else { '' }
            if ($name -like 'World of Warcraft*' -and $location -and (Test-Path -LiteralPath $location -PathType Container)) {
                $location.TrimEnd('\')
            }
        }
    }
}

function Find-ClientFiles([string] $root, [int] $depth) {
    # Walks the folders below $root up to $depth levels and returns the files that look like a
    # client. Folders that cannot be read, junctions and symbolic links are left out.
    $pending = New-Object System.Collections.Generic.Queue[object]
    $pending.Enqueue(@($root, 0))
    while ($pending.Count -gt 0) {
        $item = $pending.Dequeue()
        $folder = [string] $item[0]
        $level = [int] $item[1]
        try {
            foreach ($file in [IO.Directory]::GetFiles($folder, 'Wow*.exe')) {
                if ((Split-Path -Leaf $file) -match $script:ClientNamePattern) { $file }
            }
        }
        catch { continue }
        if ($level -ge $depth) { continue }
        try { $children = [IO.Directory]::GetDirectories($folder) } catch { continue }
        foreach ($child in $children) {
            $name = Split-Path -Leaf $child
            if ($script:SkippedFolders -contains $name) { continue }
            try {
                if (([IO.File]::GetAttributes($child) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            }
            catch { continue }
            $pending.Enqueue(@($child, ($level + 1)))
        }
    }
}

function Find-GameClients([string[]] $SearchPath, [int] $Depth = 5) {
    <#
        Returns the World of Warcraft clients on this machine, one object per file: Path, Kind
        ('Battle.net' or 'standalone'), Version (from the version information of the file, if it
        has one) and Folder. Searched: the folders Battle.net installed the game to, and every
        fixed drive (or $SearchPath instead) down to $Depth folder levels.
    #>
    $roots = @()
    if ($SearchPath) {
        $roots = @($SearchPath | ForEach-Object { [IO.Path]::GetFullPath($_) })
    }
    else {
        $roots = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady } | ForEach-Object { $_.RootDirectory.FullName })
    }

    $files = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
    # Battle.net folders first and a few levels deep: _retail_\Wow.exe lies right below them.
    foreach ($folder in @(Get-BattleNetGameFolders)) {
        foreach ($file in @(Find-ClientFiles $folder 2)) { [void] $files.Add($file) }
    }
    foreach ($root in $roots) {
        Write-Host "Searching $root (up to $Depth folder levels) ..."
        foreach ($file in @(Find-ClientFiles $root $Depth)) { [void] $files.Add($file) }
    }

    foreach ($file in ($files | Sort-Object)) {
        $version = ''
        try { $version = [string] [Diagnostics.FileVersionInfo]::GetVersionInfo($file).FileVersion } catch { }
        [pscustomobject]@{
            Path    = $file
            Kind    = if (Test-BattleNetClient $file) { 'Battle.net' } else { 'standalone' }
            Version = if ($version) { $version.Trim() } else { '' }
            Folder  = Split-Path -Parent $file
        }
    }
}

function Select-GameClients([object[]] $Found, [string[]] $Watched) {
    <#
        Shows the found clients with a number and asks which ones RCEGuard watches. Enter alone
        takes all of them. Clients RCEGuard watched so far are marked. Returns the chosen paths.
    #>
    if ($Found.Count -eq 0) { return @() }
    Write-Host ''
    Write-Host 'Game clients found:'
    for ($i = 0; $i -lt $Found.Count; $i++) {
        $client = $Found[$i]
        $mark = if ($Watched -contains $client.Path) { ' (watched so far)' } else { '' }
        $version = if ($client.Version) { ", version $($client.Version)" } else { '' }
        Write-Host ("  [{0}] {1}  ({2}{3}){4}" -f ($i + 1), $client.Path, $client.Kind, $version, $mark)
    }
    while ($true) {
        $answer = Read-Host 'Which of them should RCEGuard watch? Numbers separated by commas (e.g. 1,3), Enter for all, n for none'
        if ([string]::IsNullOrWhiteSpace($answer)) { return @($Found | ForEach-Object { $_.Path }) }
        if ($answer.Trim() -in @('n', 'N')) { return @() }
        $numbers = @($answer -split '[,; ]+' | Where-Object { $_ })
        $valid = @($numbers | Where-Object { $_ -match '^\d+$' -and [int] $_ -ge 1 -and [int] $_ -le $Found.Count })
        if ($valid.Count -eq $numbers.Count) {
            return @($valid | ForEach-Object { $Found[[int] $_ - 1].Path } | Select-Object -Unique)
        }
        Write-Host "Please give numbers between 1 and $($Found.Count)."
    }
}
