#requires -Version 7.0
[CmdletBinding()]
param(
    [ValidateSet('Init', 'Check', 'Pull', 'Up', 'Ensure', 'Status', 'Stop', 'Restart', 'RecoverHost')]
    [string]$Action = 'Check',
    [ValidateSet('frontend', 'app', 'docreader', 'postgres', 'redis', 'litellm', 'workbench')]
    [string]$PullService,
    [ValidateSet('workbench', 'app')]
    [string]$RestartService,
    [ValidateSet('workbench', 'app', 'frontend')]
    [string]$UpService,
    [ValidateRange(1,3660)][int]$CliStopTimeoutSeconds = 120,
    [string]$MaintenanceOperation,
    [switch]$MaintenanceDrainOnly,
    [scriptblock]$LifecycleProgress,
    [string]$ExpectedWorkRoot
)

$ErrorActionPreference = 'Stop'
if ($MaintenanceDrainOnly -and ($Action -ne 'Stop' -or -not $MaintenanceOperation)) {
    throw 'MaintenanceDrainOnly requires the addressed maintenance Stop action.'
}
if (($ExpectedWorkRoot -and $Action -notin @('Ensure','RecoverHost')) -or
    ($Action -eq 'RecoverHost' -and -not $ExpectedWorkRoot)) {
    throw 'Automatic lifecycle actions require the watched instance.'
}
$hostPathContext = @{}
try {
# Bounded validators omit profile paths. Resolve only these existing Windows
# folders for this lifecycle invocation; never inherit credentials or all env.
foreach ($entry in @(
    @{Name='USERPROFILE'; Folder=[Environment+SpecialFolder]::UserProfile},
    @{Name='ProgramFiles'; Folder=[Environment+SpecialFolder]::ProgramFiles}
)) {
    $originalPathContext = [Environment]::GetEnvironmentVariable($entry.Name, 'Process')
    if ([string]::IsNullOrWhiteSpace($originalPathContext)) {
        $knownFolderPath = [Environment]::GetFolderPath($entry.Folder)
        if (-not [IO.Path]::IsPathFullyQualified($knownFolderPath) -or
            -not [IO.Directory]::Exists($knownFolderPath)) {
            throw "Existing Windows path context is unavailable: $($entry.Name)"
        }
        $hostPathContext[$entry.Name] = $originalPathContext
        [Environment]::SetEnvironmentVariable($entry.Name, $knownFolderPath, 'Process')
    }
}
if ($PullService -and $Action -ne 'Pull') { throw 'PullService is only supported with Action Pull.' }
if (($Action -eq 'Restart') -ne [bool]$RestartService) { throw 'Restart requires an explicit RestartService (workbench or app).' }
if ($UpService -and $Action -ne 'Up') { throw 'UpService is only supported with Action Up.' }
$frameworkRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$pythonExe = (Get-Command python.exe -CommandType Application | Select-Object -First 1).Source
$previousOutputEncoding = [Console]::OutputEncoding
try {
    # Python emits UTF-8 explicitly. A hidden Windows process can otherwise
    # decode native stdout using the legacy code page and corrupt Chinese paths.
    [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $configJson = & $pythonExe -B -X utf8 (Join-Path $frameworkRoot 'src/huayang_os/config.py') --root $frameworkRoot
    $configExitCode = $LASTEXITCODE
} finally {
    [Console]::OutputEncoding = $previousOutputEncoding
}
if ($configExitCode -ne 0) { throw 'Instance configuration is invalid.' }
$instanceEnvironment = $configJson | ConvertFrom-Json -AsHashtable
$WorkRoot = $instanceEnvironment.HUAYANG_WORK_ROOT
if ($ExpectedWorkRoot -and [IO.Path]::GetFullPath($ExpectedWorkRoot) -ne [IO.Path]::GetFullPath($WorkRoot)) {
    throw 'The watched framework instance changed.'
}
$envFile = $instanceEnvironment.HUAYANG_ENV_FILE
$composeFile = Join-Path $frameworkRoot 'deploy/compose.yaml'
$defaultInstance = Get-Content -LiteralPath (Join-Path $frameworkRoot 'deploy/instance.example.json') -Raw | ConvertFrom-Json -AsHashtable
$defaultWorkRoot = [IO.Path]::GetFullPath((Join-Path $frameworkRoot $defaultInstance.work_root))
$defaultInstancePath = Join-Path $defaultWorkRoot 'config/instance.json'
if (Test-Path -LiteralPath $defaultInstancePath) {
    $defaultOverride = Get-Content -LiteralPath $defaultInstancePath -Raw | ConvertFrom-Json -AsHashtable
    if ($defaultOverride.ContainsKey('work_root')) { $defaultWorkRoot = [IO.Path]::GetFullPath((Join-Path $frameworkRoot $defaultOverride.work_root)) }
}
if (((Test-Path -LiteralPath (Join-Path $defaultWorkRoot 'config/maintenance-window.json')) -or
     (Test-Path -LiteralPath (Join-Path $defaultWorkRoot 'config/native-ingress-activation.json'))) -and
    [IO.Path]::GetFullPath($WorkRoot) -ne $defaultWorkRoot) {
    throw 'Current default instance owns maintenance; a different override cannot bypass its lifecycle gate.'
}

function Select-HuayangWorkbenchCompose {
    param([string]$FrameworkRoot,[string]$WorkRoot,[string]$ActiveDeploymentPath,[string]$PythonPath)
    if ($ActiveDeploymentPath) { return $null }
    if (Test-Path -LiteralPath (Join-Path $WorkRoot 'config/native-ingress-activation.json')) {
        $check = 'import sys,json; sys.path.insert(0,sys.argv[1]); from huayang_os.config import RuntimeConfig; from huayang_os.weknora_production import activated_ingress_deployment; r=RuntimeConfig.load(sys.argv[2]); print(json.dumps({"path":str(activated_ingress_deployment(r))},ensure_ascii=True))'
        $resolved = & $PythonPath -B -X utf8 -c $check (Join-Path $FrameworkRoot 'src') $FrameworkRoot
        if ($LASTEXITCODE -ne 0) { throw 'Acknowledged ingress activation failed identity validation.' }
        return ($resolved | ConvertFrom-Json -AsHashtable).path
    }
    # One immutable compatibility snapshot, used only before acknowledged first
    # activation. Ordinary Ensure/Up must never consume the new port layout.
    $legacy = Join-Path $FrameworkRoot 'deploy/workbench.pre-maintenance.compose.yaml'
    if (Test-Path -LiteralPath $legacy) {
        if ((Get-FileHash -LiteralPath $legacy -Algorithm SHA256).Hash.ToLowerInvariant() -ne
            'f9fce0d49b45d27c0edfb58470c5f8c402fbcaa8ec0b323ff69b00f570598616') { throw 'Pending deployment snapshot changed; refuse implicit migration.' }
        return $legacy
    }
    if (Test-Path -LiteralPath (Join-Path $FrameworkRoot 'deploy/native-maintenance.nginx.conf')) {
        throw 'Pending deployment snapshot missing; activation was not acknowledged.'
    }
    return (Join-Path $FrameworkRoot 'deploy/workbench.compose.yaml')
}
function New-HuayangUpgradeMountOverlay {
    param([string]$FrameworkRoot,[string]$WorkRoot)
    $upgradeConfig=Join-Path $WorkRoot 'config/weknora-upgrade.json'
    if (-not (Test-Path -LiteralPath $upgradeConfig)) { return $null }
    # Add only public identities and the existing host handoff/state subtree.
    # Never change the immutable pre-maintenance deployment or mount all config.
    $component=Get-Item -LiteralPath (Join-Path $WorkRoot 'maintenance') -Force
    while ($component) {
        if ($component.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked upgrade runtime mount parent is forbidden.' }
        $component=$component.Parent
    }
    $publicSelection=Join-Path $WorkRoot 'maintenance/effective-deployment'
    if ((Test-Path -LiteralPath $publicSelection) -and ((Get-Item -LiteralPath $publicSelection -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Linked effective deployment projection is forbidden.' }
    New-Item -ItemType Directory -Path $publicSelection -Force | Out-Null
    $specs=@(
        @{Source=(Join-Path $FrameworkRoot 'upstream/weknora.lock.json');Target='/opt/huayang/upstream/weknora.lock.json';Kind='Leaf';ReadOnly=$true},
        @{Source=$upgradeConfig;Target='/data/config/weknora-upgrade.json';Kind='Leaf';ReadOnly=$true},
        @{Source=(Join-Path $WorkRoot 'maintenance/auto-upgrade');Target='/data/maintenance/auto-upgrade';Kind='Container';ReadOnly=$false},
        @{Source=$publicSelection;Target='/data/maintenance-effective';Kind='Container';ReadOnly=$true}
    )
    $selector=Join-Path $WorkRoot 'config/maintenance-deployment.json'
    $mounts=@(foreach ($spec in $specs) {
        $source=[IO.Path]::GetFullPath($spec.Source)
        if (-not (Test-Path -LiteralPath $source -PathType $spec.Kind)) { throw 'Required upgrade runtime mount source is missing or has the wrong type.' }
        $component=Get-Item -LiteralPath $source -Force
        while ($component) {
            if ($component.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked upgrade runtime mount source is forbidden.' }
            $component=if ($component -is [IO.DirectoryInfo]) { $component.Parent } else { $component.Directory }
        }
        @{type='bind';source=$source.Replace('\','/');target=$spec.Target;read_only=$spec.ReadOnly;bind=@{create_host_path=$false}}
    })
    $publishedSelection=Join-Path $publicSelection 'maintenance-deployment.json'
    if (Test-Path -LiteralPath $selector) {
        if (-not (Test-Path -LiteralPath $selector -PathType Leaf) -or ((Get-Item -LiteralPath $selector -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Effective deployment source must be an existing regular file.' }
        $selectionTemp=$publishedSelection+'.'+[Guid]::NewGuid().ToString('N')+'.tmp'
        [IO.File]::WriteAllBytes($selectionTemp,[IO.File]::ReadAllBytes($selector))
        [IO.File]::Move($selectionTemp,$publishedSelection,$true)
    } elseif (Test-Path -LiteralPath $publishedSelection) { throw 'Public effective deployment projection has no original selector.' }
    $overlay=Join-Path $WorkRoot 'maintenance/auto-upgrade/workbench-runtime.compose.json'
    $temporary=$overlay+'.'+[Guid]::NewGuid().ToString('N')+'.tmp'
    try {
        $json=@{services=@{workbench=@{volumes=$mounts;environment=@{HUAYANG_EFFECTIVE_DEPLOYMENT_PATH='/data/maintenance-effective/maintenance-deployment.json'}}}} | ConvertTo-Json -Depth 8
        [IO.File]::WriteAllText($temporary,$json,[Text.UTF8Encoding]::new($false))
        [IO.File]::Move($temporary,$overlay,$true)
    } finally {
        if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
    }
    return $overlay
}

if ($Action -eq 'Init' -and (Test-Path -LiteralPath (Join-Path $WorkRoot 'config/maintenance-window.json'))) {
    throw 'Existing maintenance window forbids reinitializing instance configuration.'
}

function Test-HuayangCliHeartbeat([string]$HeartbeatPath) {
    try {
        if (-not (Test-Path -LiteralPath $HeartbeatPath -PathType Leaf)) { return $false }
        $heartbeat = Get-Content -LiteralPath $HeartbeatPath -Raw | ConvertFrom-Json -AsHashtable
        if ($heartbeat.phase -notin @('idle','running','recovering') -or -not ($heartbeat.worker_id -is [string]) -or
            -not $heartbeat.worker_id -or -not ($heartbeat.pid -is [long] -or $heartbeat.pid -is [int]) -or
            $heartbeat.pid -le 0 -or $heartbeat.pid -gt [int]::MaxValue) { return $false }
        $at = [DateTimeOffset]::Parse($heartbeat.at, [Globalization.CultureInfo]::InvariantCulture)
        $age = ([DateTimeOffset]::UtcNow - $at).TotalSeconds
        if ($age -lt 0 -or $age -gt 45) { return $false }
        $workerProcess = Get-Process -Id ([int]$heartbeat.pid) -ErrorAction Stop
        if ($workerProcess.HasExited -or $workerProcess.StartTime.ToUniversalTime() -gt $at.UtcDateTime.AddSeconds(2)) { return $false }
        return $true
    } catch { return $false }
}

function Invoke-HuayangCliStart([string]$PythonPath, [string]$EntryPath, [string]$ConfigPath,
                                [switch]$AutomaticRecovery) {
    $startArguments=@('--config',$ConfigPath,'start')
    if ($AutomaticRecovery) { $startArguments+='--automatic' }
    $cliStartOutput = & $PythonPath -B -X utf8 $EntryPath @startArguments
    if ($LASTEXITCODE -ne 0) { throw 'CLI worker start failed; framework readiness was not confirmed.' }
    $started = $cliStartOutput | ConvertFrom-Json -AsHashtable
    if ($started.status -in @('automatic_recovery_stopped','automatic_recovery_deferred')) {
        return $started.status
    }
    if (-not $started.pid) { throw 'CLI start did not return a process identity; health was not confirmed.' }
}

function Ensure-HuayangCliWorker {
    param([string]$FrameworkRoot, [string]$WorkRoot,
          [ValidateRange(1,60)][int]$StartupTimeoutSeconds = 30,
          [switch]$AutomaticRecovery)
    $configPath = Join-Path $WorkRoot 'config/cli-worker.json'
    if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) { return }
    $workerConfig = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json -AsHashtable
    if (-not ($workerConfig.engineering_bridge.enabled -is [bool]) -or
        $workerConfig.engineering_bridge.enabled -ne $true) { return }
    $queueRoot = [IO.Path]::GetFullPath((Join-Path $WorkRoot 'cli-worker'))
    if (-not [IO.Path]::IsPathFullyQualified($workerConfig.state_dir) -or
        [IO.Path]::GetFullPath($workerConfig.state_dir) -ne $queueRoot) {
        throw 'Enabled CLI worker queue does not match this instance work root; no worker started.'
    }
    $projectPython = Join-Path $FrameworkRoot '.venv/Scripts/python.exe'
    $cliEntry = Join-Path $FrameworkRoot 'tools/cli_worker.py'
    if (-not (Test-Path -LiteralPath $projectPython -PathType Leaf) -or
        -not (Test-Path -LiteralPath $cliEntry -PathType Leaf)) {
        throw 'Configured framework Python or CLI entry is missing; no fallback interpreter was used.'
    }
    $heartbeatPath = Join-Path $queueRoot 'worker.json'
    if (Test-HuayangCliHeartbeat $heartbeatPath) {
        Write-Output 'CLI engineering worker is ready; existing live worker reused.'
        return
    }
    # An existing unavailable worker still owns its queue. Wait for readiness
    # without spawning a competitor or treating database contention as ready.
    $currentStatus = Get-HuayangCliStatus $WorkRoot
    if (-not $currentStatus.process_alive) {
        $startArguments=@{PythonPath=$projectPython; EntryPath=$cliEntry; ConfigPath=$configPath}
        if ($AutomaticRecovery) { $startArguments.AutomaticRecovery=$true }
        $startResult=Invoke-HuayangCliStart @startArguments
        if ($startResult -eq 'automatic_recovery_stopped') {
            Write-Output 'Explicit CLI stop intent kept this host worker stopped.'
            return
        }
    }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        if (Test-HuayangCliHeartbeat $heartbeatPath) {
            Write-Output 'CLI engineering worker is ready; fresh heartbeat and live process verified.'
            return
        }
        Start-Sleep -Milliseconds 250
    } while ($timer.Elapsed.TotalSeconds -lt $StartupTimeoutSeconds)
    throw 'CLI worker health was not confirmed within the startup bound.'
}

function Get-HuayangCliStatus([string]$WorkRoot) {
    $heartbeatPath = Join-Path $WorkRoot 'cli-worker/worker.json'
    $configPath = Join-Path $WorkRoot 'config/cli-worker.json'
    $configured = Test-Path -LiteralPath $configPath -PathType Leaf
    $enabled = $false
    if ($configured) {
        $workerConfig = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json -AsHashtable
        $queueRoot = [IO.Path]::GetFullPath((Join-Path $WorkRoot 'cli-worker'))
        if (-not [IO.Path]::IsPathFullyQualified($workerConfig.state_dir) -or
            [IO.Path]::GetFullPath($workerConfig.state_dir) -ne $queueRoot) { throw 'CLI queue mapping differs from this instance.' }
        $enabled = $workerConfig.engineering_bridge.enabled -eq $true
    }
    $heartbeat = $null
    if (Test-Path -LiteralPath $heartbeatPath -PathType Leaf) {
        $heartbeat = Get-Content -LiteralPath $heartbeatPath -Raw | ConvertFrom-Json -AsHashtable
    }
    $processAlive=$false
    if ($heartbeat) {
        try {
            $process=Get-Process -Id ([int]$heartbeat.pid) -ErrorAction Stop
            $at=[DateTimeOffset]::Parse($heartbeat.at, [Globalization.CultureInfo]::InvariantCulture)
            $processAlive=(-not $process.HasExited -and $process.StartTime.ToUniversalTime() -le $at.UtcDateTime.AddSeconds(2))
        } catch { $processAlive=$false }
    }
    $supervisor=$null; $supervisorAlive=$false
    $supervisorPath=Join-Path $WorkRoot 'cli-worker/supervisor.json'
    if (Test-Path -LiteralPath $supervisorPath -PathType Leaf) {
        $supervisor=Get-Content -LiteralPath $supervisorPath -Raw | ConvertFrom-Json -AsHashtable
        try {
            $process=Get-Process -Id ([int]$supervisor.pid) -ErrorAction Stop
            $started=[DateTimeOffset]::Parse($supervisor.started_at,[Globalization.CultureInfo]::InvariantCulture)
            $supervisorAlive=(-not $process.HasExited -and $process.StartTime.ToUniversalTime() -le $started.UtcDateTime.AddSeconds(2))
        } catch { $supervisorAlive=$false }
    }
    return @{ configured=$configured; enabled=$enabled; heartbeat=$heartbeat; supervisor=$supervisor;
              supervisor_process_alive=$supervisorAlive; process_alive=$processAlive; ready=(Test-HuayangCliHeartbeat $heartbeatPath) }
}

function Invoke-HuayangCliStop([string]$FrameworkRoot, [string]$ConfigPath, [string]$WorkerId) {
    $python = Join-Path $FrameworkRoot '.venv/Scripts/python.exe'
    $entry = Join-Path $FrameworkRoot 'tools/cli_worker.py'
    $output = & $python -B -X utf8 $entry --config $ConfigPath stop --worker-id $WorkerId
    if ($LASTEXITCODE -ne 0) { throw 'CLI graceful stop request failed; containers preserved.' }
    return ($output | ConvertFrom-Json -AsHashtable)
}

function Stop-HuayangCliWorker {
    param([string]$FrameworkRoot, [string]$WorkRoot, [int]$TimeoutSeconds=120)
    $status = Get-HuayangCliStatus $WorkRoot
    $owner = $status.heartbeat
    if ($status.supervisor_process_alive -and $status.supervisor.status -in @('starting','running','backoff','child_exited')) {
        $supervisorId=$status.supervisor.supervisor_id
        $python=Join-Path $FrameworkRoot '.venv/Scripts/python.exe'
        $entry=Join-Path $FrameworkRoot 'tools/cli_worker.py'
        $output=& $python -B -X utf8 $entry --config (Join-Path $WorkRoot 'config/cli-worker.json') stop --supervisor-id $supervisorId
        if ($LASTEXITCODE -ne 0) { throw 'CLI supervisor stop intent failed; containers preserved.' }
        $result=$output | ConvertFrom-Json -AsHashtable
        if ($result.status -notin @('stop_requested','stopped') -or $result.supervisor_id -ne $supervisorId) {
            throw 'CLI supervisor changed during stop; containers preserved.'
        }
        $timer=[Diagnostics.Stopwatch]::StartNew()
        do {
            $current=Get-HuayangCliStatus $WorkRoot
            if ($current.supervisor.supervisor_id -ne $supervisorId) { throw 'CLI supervisor changed while stopping; containers preserved.' }
            if ($current.process_alive -and $current.heartbeat.worker_id -ne $owner.worker_id) {
                throw 'CLI owner changed while stopping; containers preserved.'
            }
            if ($current.supervisor.status -eq 'stopped') {
                if ($current.process_alive) { throw 'CLI worker is still running or saving; containers preserved.' }
                if ($status.process_alive -and ($current.heartbeat.worker_id -ne $owner.worker_id -or $current.heartbeat.phase -ne 'stopped')) {
                    throw 'CLI exited without its saved stop receipt; containers preserved.'
                }
                return
            }
            if (-not $current.supervisor_process_alive) { throw 'CLI supervisor exited without a saved stop receipt; containers preserved.' }
            Start-Sleep -Milliseconds 100
        } while ($timer.Elapsed.TotalSeconds -lt $TimeoutSeconds)
        throw 'CLI supervisor is still saving or finishing; stop timed out and containers were preserved.'
    }
    if (-not $owner -or $owner.phase -eq 'stopped') { return }
    # Even a stale live owner must be addressed by its recorded identity. Never
    # infer that a long-running model request has finished from heartbeat age.
    try { $ownerProcess = Get-Process -Id ([int]$owner.pid) -ErrorAction Stop } catch { return }
    $at = [DateTimeOffset]::Parse($owner.at, [Globalization.CultureInfo]::InvariantCulture)
    if ($ownerProcess.StartTime.ToUniversalTime() -gt $at.UtcDateTime.AddSeconds(2)) { return }
    if (-not $status.configured -or -not $owner.worker_id) { throw 'Live CLI owner cannot be safely addressed; containers preserved.' }
    $result = Invoke-HuayangCliStop $FrameworkRoot (Join-Path $WorkRoot 'config/cli-worker.json') $owner.worker_id
    if ($result.status -notin @('stop_requested','stopped') -or $result.worker_id -ne $owner.worker_id) {
        throw 'CLI owner changed during stop; containers preserved.'
    }
    Write-Output 'Waiting for the addressed CLI worker to persist its task and stop.'
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $current = (Get-HuayangCliStatus $WorkRoot).heartbeat
        if ($current.worker_id -ne $owner.worker_id) { throw 'CLI owner changed while stopping; containers preserved.' }
        if ($current.phase -eq 'stopped') { return }
        $live = Get-Process -Id ([int]$owner.pid) -ErrorAction SilentlyContinue
        if (-not $live -or $live.StartTime -ne $ownerProcess.StartTime) {
            throw 'CLI exited without a saved stop receipt; containers preserved for recovery.'
        }
        Start-Sleep -Milliseconds 250
    } while ($timer.Elapsed.TotalSeconds -lt $TimeoutSeconds)
    throw 'CLI task is still finishing or saving; stop timed out and project containers were preserved.'
}

function Invoke-HuayangCompose {
    param([string]$DockerPath, [string[]]$ComposeArguments, [string[]]$Arguments,
          [int]$TimeoutSeconds=15)
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName=$DockerPath
    $start.UseShellExecute=$false
    $start.CreateNoWindow=$true
    $start.RedirectStandardOutput=$true
    $start.RedirectStandardError=$true
    $start.StandardOutputEncoding=[Text.UTF8Encoding]::new($false)
    $start.StandardErrorEncoding=[Text.UTF8Encoding]::new($false)
    foreach ($arg in @($ComposeArguments) + @($Arguments)) { $start.ArgumentList.Add($arg) }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $stdout=$process.StandardOutput.ReadToEndAsync()
        $stderr=$process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            # Only the short-lived Docker client is terminated. Engine and all
            # framework containers retain their existing state.
            if (-not $process.HasExited) { $process.Kill() }
            throw "Docker Compose $($Arguments[0]) client timed out; runtime was preserved."
        }
        $output=$stdout.GetAwaiter().GetResult()
        $errors=$stderr.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0) { throw "Docker Compose $($Arguments[0]) failed (exit $($process.ExitCode)): $($errors.Trim())" }
        if ($output.Trim()) { return $output.Trim() -split '\r?\n' }
    } finally { $process.Dispose() }
}

function Repair-HuayangRebootLocks([string]$WorkRoot) {
    $work = [IO.Path]::GetFullPath($WorkRoot)
    $root = [IO.Path]::GetFullPath((Join-Path $work 'knowledge-flow'))
    if ([IO.Path]::GetDirectoryName($root) -ne $work) { throw 'Knowledge state path left the instance work root.' }
    if (-not (Test-Path -LiteralPath $root -PathType Container)) { return }
    # Never follow any junction/symlink in the instance ownership chain.
    $cursor=$root
    while ($cursor) {
        $item=Get-Item -LiteralPath $cursor -Force
        if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Knowledge lock recovery refused a redirected instance directory.'
        }
        $cursor=Split-Path $cursor -Parent
    }
    $boot=(Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime()
    $locks=@(Get-ChildItem -LiteralPath $root -Directory -Force | Where-Object { $_.Name -like '*.lock.exclusive' })
    if ($locks.Count -gt 100) { throw 'Knowledge lock recovery exceeds its bounded directory inventory.' }
    foreach ($item in $locks) {
        $path=[IO.Path]::GetFullPath($item.FullName)
        if ([IO.Path]::GetDirectoryName($path) -ne $root -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $item.CreationTimeUtc -ge $boot -or $item.LastWriteTimeUtc -ge $boot) { continue }
        if (@([IO.Directory]::EnumerateFileSystemEntries($path)).Count) { continue }
        $current=Get-Item -LiteralPath $path -Force
        if (($current.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $current.CreationTimeUtc -ne $item.CreationTimeUtc -or $current.LastWriteTimeUtc -ne $item.LastWriteTimeUtc -or
            $current.CreationTimeUtc -ge $boot -or $current.LastWriteTimeUtc -ge $boot -or
            @([IO.Directory]::EnumerateFileSystemEntries($path)).Count) { continue }
        try {
            # Nonrecursive deletion is atomic and fails if an owner appeared.
            [IO.Directory]::Delete($path, $false)
            Write-Output ('Recovered pre-boot empty knowledge lock: ' + $item.Name)
        } catch [IO.IOException] {
            Write-Output ('Knowledge lock changed during recovery; retained: ' + $item.Name)
        }
    }
}

function Get-HuayangContainerRows {
    param([string]$DockerPath, [string[]]$ComposeArguments)
    $raw = @(Invoke-HuayangCompose $DockerPath $ComposeArguments @('ps','--all','--format','json'))
    # Compose versions emit either a JSON array or one object per line.
    if ($raw.Count -and ($raw -join '').TrimStart().StartsWith('[')) {
        return @((($raw -join "`n") | ConvertFrom-Json -AsHashtable))
    }
    if ($raw.Count) { return @($raw | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json -AsHashtable }) }
    return @()
}

function Ensure-HuayangContainers {
    param([string]$DockerPath, [string[]]$ComposeArguments,
          [ValidateRange(1,180)][int]$ReadinessTimeoutSeconds=180)
    $services = @(Invoke-HuayangCompose $DockerPath $ComposeArguments @('config','--services'))
    if (-not $services.Count) { throw 'No configured framework services were found.' }
    $rows = @(Get-HuayangContainerRows $DockerPath $ComposeArguments)
    $pending = @()
    foreach ($service in $services) {
        $existing = @($rows | Where-Object { $_.Service -eq $service })
        if ($existing.Count -gt 1) { throw "Ambiguous framework service identity: $service" }
        if (-not $existing.Count -or $existing[0].State -in @('exited','created')) { $pending += $service }
        elseif ($existing[0].State -ne 'running') { throw "Framework service requires manual recovery: $service" }
    }
    if ($pending.Count) {
        # Preserve existing containers/configuration. Only missing/stopped service
        # identities are submitted; healthy neighbours are never recreated.
        Invoke-HuayangCompose $DockerPath $ComposeArguments (@('up','-d','--no-build','--pull','never','--no-recreate','--no-deps','--wait','--wait-timeout',"$ReadinessTimeoutSeconds") + $pending) -TimeoutSeconds ($ReadinessTimeoutSeconds + 15)
    }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $rows = @(Get-HuayangContainerRows $DockerPath $ComposeArguments)
        $ready = $true
        foreach ($service in $services) {
            $existing = @($rows | Where-Object { $_.Service -eq $service })
            if ($existing.Count -ne 1 -or $existing[0].State -ne 'running' -or
                $existing[0].Health -notin @($null,'','healthy')) { $ready=$false }
        }
        if ($ready) { Write-Output 'Framework containers are ready; running services reused.'; return }
        Start-Sleep -Milliseconds 500
    } while ($timer.Elapsed.TotalSeconds -lt $ReadinessTimeoutSeconds)
    throw 'Framework container readiness timed out; running services were not restarted.'
}

function Set-PrivateAccess([string]$Path, [bool]$Directory) {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        throw 'This local bootstrap uses Windows file permissions; configure equivalent private permissions before using another host.'
    }
    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = if ($Directory) {
        [System.Security.AccessControl.DirectorySecurity]::new()
    } else {
        [System.Security.AccessControl.FileSecurity]::new()
    }
    $acl.SetOwner($currentUser)
    $acl.SetAccessRuleProtection($true, $false)
    $inheritance = if ($Directory) {
        [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    } else {
        [System.Security.AccessControl.InheritanceFlags]::None
    }
    foreach ($sid in @($currentUser, [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18'), [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))) {
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            $sid, [System.Security.AccessControl.FileSystemRights]::FullControl,
            $inheritance, [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

if ($Action -eq 'Init') {
    $configDirectory = Split-Path $envFile -Parent
    New-Item -ItemType Directory -Path $configDirectory -Force | Out-Null
    Set-PrivateAccess $configDirectory $true
    if (Test-Path -LiteralPath $envFile) {
        Set-PrivateAccess $envFile $false
        Write-Output 'Existing instance configuration preserved; private access applied and no keys changed.'
        return
    }
    $template = Get-Content -LiteralPath (Join-Path $frameworkRoot 'deploy/weknora.env.example') -Raw
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        foreach ($secretName in @('DB_PASSWORD', 'REDIS_PASSWORD', 'JWT_SECRET', 'SYSTEM_AES_KEY')) {
            $byteCount = if ($secretName -eq 'SYSTEM_AES_KEY') { 16 } else { 32 }
            $randomBytes = New-Object byte[] $byteCount
            $rng.GetBytes($randomBytes)
            $value = [BitConverter]::ToString($randomBytes).Replace('-', '').ToLowerInvariant()
            $template = $template.Replace("__${secretName}__", $value)
        }
    } finally {
        $rng.Dispose()
    }
    New-Item -ItemType Directory -Path (Join-Path $WorkRoot 'weknora/files') -Force | Out-Null
    # CreateNew prevents a concurrent initialization from replacing existing keys.
    $fileStream = [System.IO.File]::Open($envFile, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)
    try {
        $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($template)
        $fileStream.Write($bytes, 0, $bytes.Length)
    } finally {
        $fileStream.Dispose()
    }
    Set-PrivateAccess $envFile $false
    Write-Output 'Private instance configuration created. No services started and no model called.'
    return
}

if ($Action -ne 'RecoverHost') {
    if (-not (Test-Path -LiteralPath $envFile)) {
        throw 'Instance configuration is missing. Run tools/core.ps1 -Action Init first.'
    }
    if ((Get-Content -LiteralPath $envFile -Raw) -match '__[A-Z_]+__') {
        throw 'Instance configuration still contains placeholders.'
    }
    $dockerExe = (Get-Command docker.exe -CommandType Application | Select-Object -First 1).Source
}
$dockerVariables = @('DOCKER_CONTEXT', 'DOCKER_HOST', 'DOCKER_TLS', 'DOCKER_TLS_VERIFY', 'DOCKER_CERT_PATH')
$previousEnvironment = @{}
$lifecycleMutex = $null
$mutexHeld = $false
foreach ($name in @($instanceEnvironment.Keys) + $dockerVariables) {
    $previousEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}
try {
    if ($Action -in @('Ensure','Up','Stop','Restart','RecoverHost')) {
        $identity = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($frameworkRoot.ToLowerInvariant())))
        $lifecycleMutex = [Threading.Mutex]::new($false, ('Local\HuayangOS-Framework-' + $identity))
        try { $mutexHeld=$lifecycleMutex.WaitOne(30000) } catch [Threading.AbandonedMutexException] { $mutexHeld=$true }
        if (-not $mutexHeld) { throw 'Another framework lifecycle action is still active; no competing action was run.' }
    }
    foreach ($name in $instanceEnvironment.Keys) { [Environment]::SetEnvironmentVariable($name, $instanceEnvironment[$name], 'Process') }
    foreach ($name in $dockerVariables) { [Environment]::SetEnvironmentVariable($name, $null, 'Process') }
    # Maintenance is a frozen single-instance deployment, never an arbitrary
    # caller-supplied -f path. Keep ordinary login/Ensure out of a closed window.
    $activeDeploymentPath = $null
    $maintenanceGatePath = Join-Path $WorkRoot 'config/maintenance-window.json'
    $maintenanceSelectionPath = Join-Path $WorkRoot 'config/maintenance-deployment.json'
    if (Test-Path -LiteralPath $maintenanceGatePath) {
        $gate = Get-Content -LiteralPath $maintenanceGatePath -Raw | ConvertFrom-Json -AsHashtable
        $selectedInstancePath = if ($env:HUAYANG_INSTANCE_FILE) { [IO.Path]::GetFullPath((Join-Path $frameworkRoot $env:HUAYANG_INSTANCE_FILE)) }
            elseif (Test-Path -LiteralPath $defaultInstancePath) { $defaultInstancePath }
            else { Join-Path $frameworkRoot 'deploy/instance.example.json' }
        if ($gate.schema_version -ne 1 -or $gate.framework_root -ne $frameworkRoot -or
            [IO.Path]::GetFullPath($gate.work_root) -ne [IO.Path]::GetFullPath($WorkRoot) -or
            $gate.maintenance_id -notmatch '^[a-z0-9][a-z0-9-]{7,79}$' -or
            $gate.manifest_sha256 -notmatch '^[0-9a-f]{64}$' -or
            [IO.Path]::GetFullPath($gate.instance_file) -ne [IO.Path]::GetFullPath($selectedInstancePath) -or
            -not (Test-Path -LiteralPath $gate.instance_file -PathType Leaf) -or
            (Get-FileHash -LiteralPath $gate.instance_file -Algorithm SHA256).Hash.ToLowerInvariant() -ne $gate.instance_sha256 -or
            (Get-FileHash -LiteralPath (Join-Path $frameworkRoot 'upstream/weknora.lock.json') -Algorithm SHA256).Hash.ToLowerInvariant() -ne $gate.source_lock_sha256) {
            throw 'Maintenance gate does not match this exact instance; no lifecycle change.'
        }
        if ($gate.state -ne 'committed') {
            if ($gate.state -ne 'maintenance_closed') { throw 'Maintenance outcome is unknown; inspect original receipt.' }
            if ($Action -in @('Ensure','Up','Restart','Pull','Init','RecoverHost') -or
                ($Action -eq 'Stop' -and $MaintenanceOperation -ne $gate.maintenance_id)) {
                throw 'Instance maintenance window is closed; ordinary lifecycle dispatch is blocked.'
            }
        } else {
            if (-not (Test-Path -LiteralPath $maintenanceSelectionPath -PathType Leaf)) { throw 'Committed deployment selection is missing.' }
            $selection = Get-Content -LiteralPath $maintenanceSelectionPath -Raw | ConvertFrom-Json -AsHashtable
            foreach ($key in @('schema_version','framework_root','work_root','maintenance_id','manifest_sha256',
                              'instance_file','instance_sha256','source_lock_sha256','deployment_path','deployment_sha256','state')) {
                if ($selection[$key] -ne $gate[$key]) { throw 'Committed deployment selector differs from its original gate.' }
            }
            foreach ($key in @('effective_release','effective_commit')) {
                if (-not $selection[$key] -or $selection[$key] -ne $gate[$key]) { throw 'Effective runtime identity is incomplete.' }
            }
            $effectiveCheck = 'import sys,json; sys.path.insert(0,sys.argv[1]); from huayang_os.config import RuntimeConfig; from huayang_os.weknora_maintenance import read_json; from huayang_os.weknora_production import effective_runtime_images; r=RuntimeConfig.load(sys.argv[2]); l=read_json(r.root/"upstream/weknora.lock.json"); effective_runtime_images(r,{x["service"]:x["reference"] for x in l["runtime_images"]}); print("effective-runtime-verified")'
            $effectiveResult = & $pythonExe -B -X utf8 -c $effectiveCheck (Join-Path $frameworkRoot 'src') $frameworkRoot
            if ($LASTEXITCODE -ne 0 -or $effectiveResult -ne 'effective-runtime-verified') { throw 'Committed effective runtime failed shared validation.' }
            $activeDeploymentPath = [IO.Path]::GetFullPath($selection.deployment_path)
            $ownedDeploymentRoot = [IO.Path]::GetFullPath((Join-Path $WorkRoot ('maintenance/'+$selection.maintenance_id))) + [IO.Path]::DirectorySeparatorChar
            if (-not $activeDeploymentPath.StartsWith($ownedDeploymentRoot,[StringComparison]::OrdinalIgnoreCase) -or
                -not (Test-Path -LiteralPath $activeDeploymentPath -PathType Leaf) -or
                (Get-FileHash -LiteralPath $activeDeploymentPath -Algorithm SHA256).Hash.ToLowerInvariant() -ne $selection.deployment_sha256) {
                throw 'Committed maintenance deployment changed or escaped this instance.'
            }
            $component = Get-Item -LiteralPath $activeDeploymentPath
            while ($component -and $component.FullName -ne [IO.Path]::GetFullPath($WorkRoot)) {
                if (($component.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Linked maintenance deployment path is forbidden.' }
                if ($component -is [IO.DirectoryInfo]) { $component = $component.Parent }
                else { $component = $component.Directory }
                if (-not $component) { break }
            }
        }
    } elseif ((Test-Path -LiteralPath $maintenanceSelectionPath) -or $MaintenanceOperation) {
        throw 'Stale maintenance deployment/operation has no matching current gate.'
    }
    $hostStopPath=Join-Path $WorkRoot 'framework-service/host-stopped'
    if ($ExpectedWorkRoot -and (Test-Path -LiteralPath $hostStopPath)) {
        if ($LifecycleProgress) { & $LifecycleProgress 'host_stop_requested' }
        return
    }
    if ($Action -eq 'Stop' -and -not $MaintenanceOperation) {
        [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($hostStopPath)) | Out-Null
        [IO.File]::Open($hostStopPath,[IO.FileMode]::OpenOrCreate).Dispose()
    }
    if ($Action -eq 'RecoverHost') {
        if ($LifecycleProgress) { & $LifecycleProgress 'host_cli_starting' }
        Ensure-HuayangCliWorker -FrameworkRoot $frameworkRoot -WorkRoot $WorkRoot -AutomaticRecovery
        if ($LifecycleProgress) { & $LifecycleProgress 'host_cli_checked' }
        return
    }
    $composeArgs = @('--host', 'npipe:////./pipe/dockerDesktopLinuxEngine', 'compose', '--project-name', 'huayang-os', '--env-file', $envFile, '-f', $composeFile)
    # Enable the installed workbench/gateway extension with the same lifecycle.
    if (Test-Path -LiteralPath (Join-Path $WorkRoot 'config/gateway.env')) {
        $selectedWorkbench = Select-HuayangWorkbenchCompose $frameworkRoot $WorkRoot $activeDeploymentPath $pythonExe
        if ($selectedWorkbench -and (Test-Path -LiteralPath (Join-Path $WorkRoot 'config/native-ingress-activation.json'))) {
            $activeDeploymentPath = $selectedWorkbench
        } elseif ($selectedWorkbench) { $composeArgs += @('-f', $selectedWorkbench) }
    }
    if ($activeDeploymentPath) {
        # A complete resolved model avoids Compose list-merging old bind mounts
        # or ports into the selected independent recovery resources.
        $composeArgs = @('--host','npipe:////./pipe/dockerDesktopLinuxEngine','compose','--project-name','huayang-os','-f',$activeDeploymentPath)
    }
    if (Test-Path -LiteralPath (Join-Path $WorkRoot 'config/gateway.env')) {
        $upgradeMounts=New-HuayangUpgradeMountOverlay $frameworkRoot $WorkRoot
        if ($upgradeMounts) { $composeArgs+=@('-f',$upgradeMounts) }
    }
    switch ($Action) {
        'Check' { $actionArgs = @('config', '--quiet') }
        'Pull' {
            $actionArgs = @('pull', '--policy', 'missing')
            if ($PullService) { $actionArgs += $PullService }
        }
        'Up' {
            # Reject broken project configuration before touching the host runtime.
            & $dockerExe @composeArgs config --quiet
            if ($LASTEXITCODE -ne 0) { throw "Docker Compose configuration failed (exit $LASTEXITCODE)." }
            if ($UpService -and -not (Test-Path -LiteralPath (Join-Path $WorkRoot 'config/gateway.env'))) {
                throw 'Scoped workbench recreation requires the existing workbench extension configuration.'
            }
            Import-Module (Join-Path $PSScriptRoot 'docker-host.psm1') -Force
            Start-HuayangDockerEngine
            $actionArgs = @('up', '-d', '--no-build', '--pull', 'never', '--wait', '--wait-timeout', '180')
            if ($UpService) { $actionArgs += @('--no-deps', '--force-recreate', $UpService) }
        }
        'Ensure' {
            if (-not $ExpectedWorkRoot -and (Test-Path -LiteralPath $hostStopPath)) {
                [IO.File]::Delete($hostStopPath)
            }
            Repair-HuayangRebootLocks $WorkRoot
            # Host supervision is local; individual operations retain their own
            # pause, authorization, budget and network admission gates.
            if ($LifecycleProgress) { & $LifecycleProgress 'host_cli_starting' }
            if ($ExpectedWorkRoot) {
                Ensure-HuayangCliWorker -FrameworkRoot $frameworkRoot -WorkRoot $WorkRoot -AutomaticRecovery
            } else {
                Ensure-HuayangCliWorker -FrameworkRoot $frameworkRoot -WorkRoot $WorkRoot
            }
            if ($LifecycleProgress) { & $LifecycleProgress 'host_cli_checked' }
            Invoke-HuayangCompose $dockerExe $composeArgs @('config','--quiet')
            Import-Module (Join-Path $PSScriptRoot 'docker-host.psm1') -Force
            if ($LifecycleProgress) { & $LifecycleProgress 'engine_wait' }
            Start-HuayangDockerEngine -NoRuntimeRecovery
            if ($LifecycleProgress) { & $LifecycleProgress 'containers_wait' }
            Ensure-HuayangContainers $dockerExe $composeArgs
            if ($LifecycleProgress) { & $LifecycleProgress 'ready' }
            return
        }
        'Status' {
            # Read-only status must still expose CLI state when Docker is offline.
            Get-HuayangCliStatus $WorkRoot | ConvertTo-Json -Depth 8
            $actionArgs = @('ps', '--all')
        }
        'Restart' { $actionArgs = @('restart', '--no-deps', '--timeout', '30', $RestartService) }
        'Stop' {
            Stop-HuayangCliWorker -FrameworkRoot $frameworkRoot -WorkRoot $WorkRoot -TimeoutSeconds $CliStopTimeoutSeconds
            if ($MaintenanceDrainOnly) { return }
            $actionArgs = @('stop')
        }
    }
    & $dockerExe @composeArgs @actionArgs
    if ($LASTEXITCODE -ne 0) { throw "Docker Compose $Action failed (exit $LASTEXITCODE)." }
    if ($Action -eq 'Up' -and -not $UpService) {
        if (Test-Path -LiteralPath $hostStopPath) { [IO.File]::Delete($hostStopPath) }
        Ensure-HuayangCliWorker -FrameworkRoot $frameworkRoot -WorkRoot $WorkRoot
    }
} finally {
    foreach ($name in $previousEnvironment.Keys) { [Environment]::SetEnvironmentVariable($name, $previousEnvironment[$name], 'Process') }
    if ($mutexHeld) { $lifecycleMutex.ReleaseMutex() }
    if ($lifecycleMutex) { $lifecycleMutex.Dispose() }
}
} finally {
    foreach ($name in $hostPathContext.Keys) {
        if ($null -eq $hostPathContext[$name]) {
            [Environment]::SetEnvironmentVariable($name, [NullString]::Value, 'Process')
        } else {
            [Environment]::SetEnvironmentVariable($name, $hostPathContext[$name], 'Process')
        }
    }
}
