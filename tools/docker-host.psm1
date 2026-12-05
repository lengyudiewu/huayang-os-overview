#requires -Version 7.0
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:EngineHost = 'npipe:////./pipe/dockerDesktopLinuxEngine'

function Invoke-HostProbe {
    param([string]$Executable, [string[]]$Arguments, [int]$TimeoutMilliseconds = 4000)
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Executable
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($name in @('DOCKER_CONTEXT', 'DOCKER_HOST', 'DOCKER_TLS', 'DOCKER_TLS_VERIFY', 'DOCKER_CERT_PATH')) {
        $null = $start.Environment.Remove($name)
    }
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutMilliseconds)) {
            # Terminate only this short-lived probe, never Docker Desktop or a service.
            if (-not $process.HasExited) { $process.Kill() }
            return [pscustomobject]@{ TimedOut = $true; ExitCode = $null; Text = '' }
        }
        return [pscustomobject]@{
            TimedOut = $false
            ExitCode = $process.ExitCode
            Text = ($stdout.GetAwaiter().GetResult() + $stderr.GetAwaiter().GetResult()).Trim()
        }
    } finally { $process.Dispose() }
}

function Test-LocalEngine {
    param([string]$DockerPath, [int]$TimeoutMilliseconds = 4000)
    $result = Invoke-HostProbe $DockerPath @('--host', $script:EngineHost, 'version', '--format', '{{.Server.Os}}') $TimeoutMilliseconds
    if ($result.TimedOut -or $result.ExitCode -ne 0) { return $false }
    if ($result.Text -ne 'linux') { throw 'The local Docker endpoint did not identify itself as a Linux engine.' }
    return $true
}

function Get-DesktopProcesses {
    # An existing runtime belongs to the host, not to this project. Never terminate it.
    Get-Process -Name 'Docker Desktop', 'com.docker.backend', 'com.docker.proxy', 'com.docker.build', 'dockerd', 'vpnkit' -ErrorAction SilentlyContinue
}

function Wait-LocalEngine {
    param([string]$DockerPath)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($timer.ElapsedMilliseconds -lt 120000) {
        $remaining = 120000 - [int]$timer.ElapsedMilliseconds
        if (Test-LocalEngine $DockerPath ([Math]::Max(1, [Math]::Min(4000, $remaining)))) { return }
        $remaining = 120000 - [int]$timer.ElapsedMilliseconds
        if ($remaining -gt 0) { Start-Sleep -Milliseconds ([Math]::Min(1500, $remaining)) }
    }
    throw 'Docker did not become ready within 120 seconds. No repeated start, process termination, WSL reset or additional recovery was attempted.'
}

function Assert-RegularAncestors {
    param([string]$Path)
    $cursor = [IO.Path]::GetFullPath($Path)
    while ($cursor) {
        if (Test-Path -LiteralPath $cursor) {
            $item = Get-Item -LiteralPath $cursor -Force
            if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw "Docker runtime path is not an ordinary directory: $cursor"
            }
        }
        $cursor = Split-Path $cursor -Parent
    }
}

function Test-RedirectedRuntimePath {
    param([string]$Path)
    $redirected = $false
    $cursor = [IO.Path]::GetFullPath($Path)
    while ($cursor) {
        if (Test-Path -LiteralPath $cursor) {
            $item = Get-Item -LiteralPath $cursor -Force
            if (-not $item.PSIsContainer) { throw "Docker runtime path is not a directory: $cursor" }
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { $redirected = $true }
        }
        $cursor = Split-Path $cursor -Parent
    }
    return $redirected
}

function Get-RuntimeSpecs {
    if (-not $env:LOCALAPPDATA) { throw 'LOCALAPPDATA is missing.' }
    $localRoot = [IO.Path]::GetFullPath($env:LOCALAPPDATA)
    @(
        [pscustomobject]@{ Path = Join-Path $localRoot 'Docker/run'; Names = @('dockerEthernetVfkit', 'dockerInference', 'userAnalyticsOtlpHttp.sock') }
        [pscustomobject]@{ Path = Join-Path $localRoot 'docker-secrets-engine'; Names = @('engine.sock') }
    )
}

function Get-RuntimeSnapshot {
    param($Spec)
    $path = [IO.Path]::GetFullPath($Spec.Path)
    Assert-RegularAncestors $path
    if (-not (Test-Path -LiteralPath $path)) {
        return [pscustomobject]@{ Path = $path; Stale = $false; Fingerprint = 'absent' }
    }
    $directory = Get-Item -LiteralPath $path -Force
    $signature = @("$($directory.CreationTimeUtc.Ticks):$($directory.LastWriteTimeUtc.Ticks)")
    $stale = $false
    foreach ($entry in @(Get-ChildItem -LiteralPath $path -Force | Sort-Object Name)) {
        if ($entry.Name -cnotin $Spec.Names -or $entry.PSIsContainer -or
            -not ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $entry.Length -ne 0) {
            throw "Unexpected content in Docker runtime directory; left untouched: $path"
        }
        $result = Invoke-HostProbe (Join-Path $env:SystemRoot 'System32/fsutil.exe') @('reparsepoint', 'query', $entry.FullName)
        if ($result.TimedOut) { throw "Docker endpoint inspection timed out; left untouched: $path" }
        if ($result.ExitCode -eq 0 -and $result.Text -match '(?i)0x80000023\b') {
            $kind = 'AF_UNIX'
        } elseif ($result.ExitCode -ne 0 -and $result.Text -match '(?<!\d)1920(?!\d)') {
            $kind = 'stale-1920'
            $stale = $true
        } else {
            throw "Docker endpoint has an unrecognized state; left untouched: $path"
        }
        $signature += "$($entry.Name):$($entry.Attributes):$($entry.Length):$($entry.CreationTimeUtc.Ticks):$($entry.LastWriteTimeUtc.Ticks):$kind"
    }
    [pscustomobject]@{ Path = $path; Stale = $stale; Fingerprint = $signature -join '|' }
}

function Assert-DesktopStopped {
    param([string]$DockerPath)
    if (@(Get-DesktopProcesses).Count -gt 0 -or (Test-LocalEngine $DockerPath)) {
        throw 'Docker became active during preflight. Stopped without further directory changes; run Up again to reuse it.'
    }
}

function Preserve-RuntimeDirectory {
    param([string]$Path)
    # Only called for one of the two fixed paths, after inspecting BOTH directories.
    Assert-RegularAncestors $Path
    $parent = Split-Path $Path -Parent
    $name = (Split-Path $Path -Leaf) + '.huayang-os-before-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $savedPath = [IO.Path]::GetFullPath((Join-Path $parent $name))
    if ((Split-Path $savedPath -Parent) -ne $parent -or (Test-Path -LiteralPath $savedPath)) {
        throw 'Docker endpoint preservation destination is invalid or already exists.'
    }
    Rename-Item -LiteralPath $Path -NewName $name -ErrorAction Stop
    Write-Host "Preserved Docker runtime directory: $savedPath"
    if ((Test-Path -LiteralPath $Path) -or -not (Test-Path -LiteralPath $savedPath)) {
        throw 'Docker runtime directory changed during preservation. No overwrite or rollback attempted.'
    }
    # No Force: if another program recreates the path, stop instead of overwriting it.
    New-Item -ItemType Directory -Path $Path -ErrorAction Stop | Out-Null
}

function Start-Desktop {
    param([string]$Executable)
    Start-Process -FilePath $Executable -WindowStyle Hidden | Out-Null
}

function Get-DesktopExecutable {
    param([string]$DockerPath)
    # Docker Desktop keeps its CLI in <installation>/resources/bin, including
    # installations made with the official custom installation-directory option.
    $binDirectory = Split-Path $DockerPath -Parent
    $resourcesDirectory = Split-Path $binDirectory -Parent
    $candidates = @()
    if ((Split-Path $binDirectory -Leaf) -eq 'bin' -and
        (Split-Path $resourcesDirectory -Leaf) -eq 'resources') {
        $candidates += Join-Path (Split-Path $resourcesDirectory -Parent) 'Docker Desktop.exe'
    }
    $candidates += Join-Path $env:ProgramFiles 'Docker/Docker/Docker Desktop.exe'
    foreach ($candidate in ($candidates | Select-Object -Unique)) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
    throw 'Docker Desktop executable was not found beside its CLI or at the default installation location. No installation or upgrade was attempted.'
}

function Start-HuayangDockerEngine {
    [CmdletBinding()]
    param([switch]$NoRuntimeRecovery)
    if (-not $IsWindows) { throw 'This startup entry supports the local Windows Docker Desktop instance only.' }
    $dockerPath = (Get-Command docker.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $mutex = [Threading.Mutex]::new($false, 'Local\HuayangOS.DockerStart')
    $acquired = $false
    try {
        try { $acquired = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $acquired = $true }
        if (-not $acquired) { throw 'Another HuayangOS Docker startup is already in progress.' }
        if (Test-LocalEngine $dockerPath) {
            Write-Host 'Local Docker Linux engine is ready; reusing it.'
            return
        }
        if (@(Get-DesktopProcesses).Count -gt 0) {
            Write-Host 'Docker Desktop is already running; waiting for the local engine.'
            Wait-LocalEngine $dockerPath
            return
        }
        $desktopPath = Get-DesktopExecutable $dockerPath
        if ($NoRuntimeRecovery) {
            # Automatic login may start/reuse Desktop, but never inherits the
            # historical manual Up path's shared endpoint-directory repair.
            Assert-DesktopStopped $dockerPath
            Write-Host 'Starting Docker Desktop once without shared runtime recovery.'
            Start-Desktop $desktopPath
            Wait-LocalEngine $dockerPath
            return
        }
        $specs = @(Get-RuntimeSpecs)
        $redirectedPaths = @($specs | Where-Object { Test-RedirectedRuntimePath $_.Path })
        if ($redirectedPaths.Count -gt 0) {
            # Existing host redirects are not ours to migrate or repair. Let
            # Desktop use its established layout without any endpoint recovery.
            Assert-DesktopStopped $dockerPath
            Write-Host 'Existing Docker runtime directory redirect detected; starting Desktop once without directory recovery.'
            Start-Desktop $desktopPath
            Wait-LocalEngine $dockerPath
            return
        }
        $snapshots = @($specs | ForEach-Object { Get-RuntimeSnapshot $_ })
        Assert-DesktopStopped $dockerPath
        # Validate the complete plan again before the first mutation.
        for ($i = 0; $i -lt $specs.Count; $i++) {
            if ((Get-RuntimeSnapshot $specs[$i]).Fingerprint -cne $snapshots[$i].Fingerprint) {
                throw 'Docker runtime directory changed during preflight; left untouched.'
            }
        }
        for ($i = 0; $i -lt $specs.Count; $i++) {
            if (-not $snapshots[$i].Stale) { continue }
            Assert-DesktopStopped $dockerPath
            if ((Get-RuntimeSnapshot $specs[$i]).Fingerprint -cne $snapshots[$i].Fingerprint) {
                throw 'Docker runtime directory changed before preservation; stopped without further changes.'
            }
            Preserve-RuntimeDirectory $snapshots[$i].Path
        }
        Assert-DesktopStopped $dockerPath
        Write-Host 'Starting Docker Desktop once; waiting for the local engine.'
        Start-Desktop $desktopPath
        Wait-LocalEngine $dockerPath
    } finally {
        if ($acquired) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}

Export-ModuleMember -Function Start-HuayangDockerEngine
