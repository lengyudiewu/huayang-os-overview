#requires -Version 7.0
[CmdletBinding()]
param()

# Read-only checks for this local instance. No account, asset or model is created.
$ErrorActionPreference = 'Stop'
$frameworkRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$pythonPath = (Get-Command python.exe -CommandType Application | Select-Object -First 1).Source
$runtimeJson = @'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
sys.path.insert(0, str(root / 'src'))
from huayang_os.config import RuntimeConfig
from huayang_os.weknora_maintenance import file_hash, read_json, require
from huayang_os.weknora_production import (
    PENDING_COMPOSE_SHA256, activated_ingress_deployment, effective_runtime_images,
)

cfg = RuntimeConfig.load(root)
config = cfg.work_root / 'config'
legacy = root / 'deploy/workbench.pre-maintenance.compose.yaml'
layout = 'base'
if (config / 'maintenance-window.json').exists() or (config / 'maintenance-deployment.json').exists():
    lock = read_json(root / 'upstream/weknora.lock.json')
    _, selected = effective_runtime_images(cfg, {row['service']: row['reference'] for row in lock['runtime_images']})
    require(selected is not None, 'base_check_maintenance_window_not_committed')
    layout = 'native'
elif (config / 'gateway.env').exists():
    if activated_ingress_deployment(cfg) is not None:
        layout = 'native'
    elif legacy.exists():
        require(file_hash(legacy) == PENDING_COMPOSE_SHA256, 'pending_compatibility_snapshot_changed')
        layout = 'compatibility'
    else:
        require(not (root / 'deploy/native-maintenance.nginx.conf').exists(), 'native_ingress_activation_unacknowledged')
        layout = 'native'
print(json.dumps({'work_root': str(cfg.work_root), 'docker_host': cfg.docker_host,
                  'bind_host': cfg.bind_host, 'ports': cfg.ports, 'ingress_layout': layout,
                  'urls': {name: cfg.url(name) for name in ('frontend', 'api')}}))
'@ | & $pythonPath -B -X utf8 - $frameworkRoot
if ($LASTEXITCODE -ne 0) { throw 'Instance configuration is invalid.' }
$runtime = $runtimeJson | ConvertFrom-Json
$workRoot = $runtime.work_root
$envFile = Join-Path $workRoot 'config/weknora.env'
$dockerPath = (Get-Command docker.exe -CommandType Application | Select-Object -First 1).Source

function Invoke-DockerCheck {
    param([string]$Label, [string[]]$Arguments, [string]$InputText = '')
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $dockerPath
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.RedirectStandardInput = $true
    foreach ($name in @('DOCKER_CONTEXT', 'DOCKER_HOST', 'DOCKER_TLS', 'DOCKER_TLS_VERIFY', 'DOCKER_CERT_PATH')) {
        $null = $start.Environment.Remove($name)
    }
    $start.ArgumentList.Add('--host')
    $start.ArgumentList.Add($runtime.docker_host)
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if ($InputText) { $process.StandardInput.Write($InputText + "`n") }
        $process.StandardInput.Close()
        if (-not $process.WaitForExit(20000)) {
            $process.Kill()
            throw "$Label timed out after 20 seconds. No service changes were requested."
        }
        $output = $stdout.GetAwaiter().GetResult()
        $null = $stderr.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0) {
            # Do not echo native command arguments or potentially private diagnostics.
            throw "$Label failed (exit $($process.ExitCode)). Inspect this project's service status and redacted logs."
        }
        return $output.Trim()
    } finally {
        $process.Dispose()
    }
}

function Require([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Require-PublishedPorts($Name, $Bindings, $Layout, $Ports, $BindHost) {
    $expected = @{}
    if ($Name -eq 'frontend') {
        $expected['80/tcp'] = $Ports.frontend
        if ($Layout -ne 'base') { $expected['4000/tcp'] = $Ports.gateway }
        if ($Layout -eq 'native') {
            $expected['8081/tcp'] = $Ports.api
            $expected['8082/tcp'] = $Ports.workbench
        }
    }
    if ($Name -eq 'app' -and $Layout -ne 'native') { $expected['8080/tcp'] = $Ports.api }

    $properties = @($Bindings.PSObject.Properties | Where-Object { $null -ne $_ })
    Require ($properties.Count -eq $expected.Count) "$Name has unexpected published ports."
    foreach ($property in $properties) {
        $actual = @($property.Value)
        Require ($actual.Count -eq 1 -and $actual[0].HostIp -eq $BindHost) "$Name must listen only on the configured loopback address."
        Require ($expected.ContainsKey($property.Name) -and
            [string]$actual[0].HostPort -eq [string]$expected[$property.Name]) "$Name has unexpected host ports or container targets."
    }
}

Require ([Net.IPAddress]::IsLoopback([Net.IPAddress]::Parse($runtime.bind_host))) 'This local baseline requires a loopback bind_host; external publication is outside its scope.'

# Check the actual Windows permissions, including files created after setup.
# A successful setup process alone does not prove that Set-Acl took effect.
$currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$privateSids = @($currentSid, 'S-1-5-18', 'S-1-5-32-544')
$privateDirectories = @(Join-Path $workRoot 'config')
if (Test-Path -LiteralPath (Join-Path $workRoot 'config/gateway.env')) {
    $privateDirectories += Join-Path $workRoot 'credentials'
}
foreach ($directory in $privateDirectories) {
    $directoryAcl = Get-Acl -LiteralPath $directory
    Require $directoryAcl.AreAccessRulesProtected 'A private directory still inherits access from its parent.'
    $privateItems = @(Get-Item -LiteralPath $directory) + @(Get-ChildItem -LiteralPath $directory -Force -File)
    foreach ($item in $privateItems) {
        $acl = Get-Acl -LiteralPath $item.FullName
        $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object AccessControlType -EQ 'Allow')
        Require ($rules.Count -gt 0) 'A private file or directory has no expected access rules.'
        Require (@($rules | Where-Object { $_.IdentityReference.Value -notin $privateSids }).Count -eq 0) 'A private file or directory grants access outside the configured principals.'
    }
}

$null = Invoke-DockerCheck 'Docker engine' @('version', '--format', '{{.Server.Version}}')
$names = @('frontend', 'app', 'docreader', 'postgres', 'redis')
$containers = @()
foreach ($name in $names) {
    $format = '{"name":"{{.Name}}","project":"{{index .Config.Labels "com.docker.compose.project"}}","state":"{{.State.Status}}","health":"{{if .State.Health}}{{.State.Health.Status}}{{else}}not-defined{{end}}","ports":{{json .HostConfig.PortBindings}},"mounts":{{json .Mounts}},"networks":{{json .NetworkSettings.Networks}}}'
    $item = Invoke-DockerCheck "$name container" @('inspect', "huayang-os-$name", '--format', $format) | ConvertFrom-Json
    Require ($item.project -eq 'huayang-os') "$name is not owned by the huayang-os project."
    Require ($item.state -eq 'running') "$name is not running."
    if ($name -in @('app', 'docreader', 'postgres')) {
        Require ($item.health -eq 'healthy') "$name has not passed its Docker healthcheck."
    }
    $expectedNetworks = @('huayang-os-core')
    $workbenchInstalled = $runtime.ingress_layout -ne 'base'
    if ($workbenchInstalled -and $name -in @('frontend', 'app', 'postgres')) {
        $expectedNetworks += 'huayang-os-models'
    }
    $actualNetworks = @($item.networks.PSObject.Properties.Name)
    Require (@(Compare-Object ($expectedNetworks | Sort-Object) ($actualNetworks | Sort-Object)).Count -eq 0) "$name has unexpected network membership."
    Require-PublishedPorts $name $item.ports $runtime.ingress_layout $runtime.ports $runtime.bind_host
    $containers += $item
}

$appMount = @($containers[1].mounts | Where-Object Destination -EQ '/data/files')
Require ($appMount.Count -eq 1 -and $appMount[0].Type -eq 'bind' -and $appMount[0].RW) 'The original-file directory must be a writable bind mount.'
$actualFiles = $appMount[0].Source.Replace('\', '/').TrimEnd('/') -replace '^/run/desktop/mnt/host/([a-z])/', '$1:/'
$expectedFiles = [IO.Path]::GetFullPath((Join-Path $workRoot 'weknora/files')).Replace('\', '/').TrimEnd('/')
Require ($actualFiles -eq $expectedFiles) 'The original-file mount points outside this instance work directory.'
foreach ($volume in @(@{Index=3;Name='huayang-os-postgres-data';Destination='/var/lib/postgresql/data'}, @{Index=4;Name='huayang-os-redis-data';Destination='/data'})) {
    $mount = @($containers[$volume.Index].mounts | Where-Object Destination -EQ $volume.Destination)
    Require ($mount.Count -eq 1 -and $mount[0].Type -eq 'volume' -and $mount[0].Name -eq $volume.Name) 'A data service does not use its dedicated project volume.'
}

$health = Invoke-RestMethod ($runtime.urls.api + '/health') -TimeoutSec 10
Require ($health.status -eq 'ok') 'The app health endpoint did not report ok.'
$page = Invoke-WebRequest ($runtime.urls.frontend + '/') -TimeoutSec 10
Require ($page.StatusCode -eq 200 -and $page.Content -match '<div\s+id="app"') 'The frontend entry page is unavailable.'
$authConfig = Invoke-RestMethod ($runtime.urls.frontend + '/api/v1/auth/config') -TimeoutSec 10
Require ($authConfig.success -eq $true) 'The frontend-to-app API route failed.'

$privateConfig = @{}
foreach ($line in Get-Content -LiteralPath $envFile) {
    if ($line -match '^([A-Z_]+)=(.*)$') { $privateConfig[$matches[1]] = $matches[2] }
}
Require ([bool]$privateConfig.DB_USER -and [bool]$privateConfig.DB_NAME -and [bool]$privateConfig.REDIS_PASSWORD) 'Required instance configuration is missing.'
$sql = "SELECT json_build_object('database',current_database(),'public_tables',(SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE'),'users_present',to_regclass('public.users') IS NOT NULL,'knowledge_bases_present',to_regclass('public.knowledge_bases') IS NOT NULL,'extensions',(SELECT json_agg(extname) FROM pg_extension));"
$database = Invoke-DockerCheck 'PostgreSQL read-only query' @('exec', '-e', 'PGOPTIONS=-c default_transaction_read_only=on', 'huayang-os-postgres', 'psql', '-U', $privateConfig.DB_USER, '-d', $privateConfig.DB_NAME, '-At', '-v', 'ON_ERROR_STOP=1', '-c', $sql) | ConvertFrom-Json
Require ($database.database -eq $privateConfig.DB_NAME -and $database.users_present -and $database.knowledge_bases_present -and $database.public_tables -gt 0) 'The expected application database structure is missing.'
Require ('vector' -in $database.extensions -and 'pg_search' -in $database.extensions) 'The selected retrieval database extensions are missing.'
$redis = Invoke-DockerCheck 'Redis authenticated PING' @('exec', '-i', 'huayang-os-redis', 'sh', '-c', 'IFS= read -r REDISCLI_AUTH; export REDISCLI_AUTH; exec redis-cli PING') $privateConfig.REDIS_PASSWORD
Require ($redis -eq 'PONG') 'Redis authenticated PING failed.'
$noAuth = Invoke-DockerCheck 'Redis unauthenticated PING' @('exec', 'huayang-os-redis', 'redis-cli', 'PING')
Require ($noAuth -match 'NOAUTH') 'Redis did not reject an unauthenticated request.'
$null = Invoke-DockerCheck 'Docreader gRPC health' @('exec', 'huayang-os-docreader', 'grpc_health_probe', '-addr=localhost:50051')
$privateConfig.Clear()

[ordered]@{
    checked_at = (Get-Date).ToString('o')
    scope = 'Five base services; read-only checks; no model calls or asset writes'
    services = @($containers | Select-Object name, state, health)
    frontend_http = 200
    frontend_api_proxy = 'passed'
    app_health = 'ok'
    database = $database
    redis_authenticated_ping = 'PONG'
    redis_unauthenticated_request = 'rejected'
    docreader_grpc = 'SERVING'
    storage_and_loopback_ports = 'passed'
    private_configuration_access = 'passed'
    excludes = @('account login', 'model calls', 'asset lifecycle', 'backup restore', 'host reboot')
} | ConvertTo-Json -Depth 5
