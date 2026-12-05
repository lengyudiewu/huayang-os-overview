#requires -Version 7.0
[CmdletBinding()]
param(
    [ValidateSet('Ensure','Status','Stop','RecoverHost')][string]$Action='Ensure',
    [string]$ExpectedWorkRoot
)
$ErrorActionPreference='Stop'
$frameworkRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$projectPython=Join-Path $frameworkRoot '.venv/Scripts/python.exe'
if (-not (Test-Path -LiteralPath $projectPython -PathType Leaf)) { throw 'Framework Python is missing.' }
# Process-local approved paths only; no machine PATH, credentials or startup registration is changed.
$previousPath=$env:PATH
$previousEncoding=[Console]::OutputEncoding
$logPath=$null
$exitCode=1
$progressState=@{stage='lifecycle_starting'}
try {
    $env:PATH=@((Split-Path $projectPython -Parent),$PSHOME,
        (Join-Path $env:SystemRoot 'System32'),$env:SystemRoot,$env:PATH) -join ';'
    [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
    $json=& $projectPython -B -X utf8 (Join-Path $frameworkRoot 'src/huayang_os/config.py') --root $frameworkRoot
    if ($LASTEXITCODE -ne 0) { throw 'Framework instance configuration is invalid.' }
    $config=$json | ConvertFrom-Json -AsHashtable
    if ($ExpectedWorkRoot -and [IO.Path]::GetFullPath($ExpectedWorkRoot) -ne [IO.Path]::GetFullPath($config.HUAYANG_WORK_ROOT)) {
        throw 'The watched framework instance changed.'
    }
    $statusRoot=Join-Path $config.HUAYANG_WORK_ROOT 'framework-service'
    New-Item -ItemType Directory -Path $statusRoot -Force | Out-Null
    $runId=[Guid]::NewGuid().ToString('N')
    $logPath=Join-Path $statusRoot ($runId+'.log')
    $statusPath=Join-Path $statusRoot $(if ($Action -eq 'RecoverHost') { 'last-host-recovery.json' } else { 'last-run.json' })
    @{run_id=$runId; action=$Action; phase='starting'; stage=$progressState.stage; at=[DateTimeOffset]::UtcNow.ToString('o'); pid=$PID} |
        ConvertTo-Json -Compress | Set-Content -LiteralPath $statusPath -Encoding utf8
    $reportStage = {
        param([string]$Stage)
        $progressState.stage=$Stage
        @{run_id=$runId; action=$Action; phase='starting'; stage=$Stage;
          at=[DateTimeOffset]::UtcNow.ToString('o'); pid=$PID} |
            ConvertTo-Json -Compress | Set-Content -LiteralPath $statusPath -Encoding utf8
    }.GetNewClosure()
    if ($Action -eq 'Ensure' -and -not $ExpectedWorkRoot) {
        $pythonw=Join-Path (Split-Path $projectPython -Parent) 'pythonw.exe'
        $watcher=Join-Path $frameworkRoot 'tools/framework-login.pyw'
        if ((Test-Path -LiteralPath $pythonw -PathType Leaf) -and (Test-Path -LiteralPath $watcher -PathType Leaf)) {
            # Python restricts inherited Windows handles to these three NUL streams.
            $launchWatch=@'
import subprocess
import sys

pythonw, watcher, root = sys.argv[1:]
subprocess.Popen([pythonw, "-B", "-X", "utf8", watcher, "--watch-only"], cwd=root,
                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                 close_fds=True, creationflags=subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP)
'@
            & $projectPython -B -X utf8 -c $launchWatch $pythonw $watcher $frameworkRoot
            if ($LASTEXITCODE -ne 0) { throw 'The Windows host watcher could not be launched.' }
        }
    }
    # Every invocation uses the same core lifecycle mutex and component identities.
    $arguments=@{Action=$Action; LifecycleProgress=$reportStage}
    if ($ExpectedWorkRoot) { $arguments.ExpectedWorkRoot=$ExpectedWorkRoot }
    & (Join-Path $frameworkRoot 'tools/core.ps1') @arguments *>&1 |
        ForEach-Object { $_ | Out-String | Add-Content -LiteralPath $logPath -Encoding utf8; Write-Output $_ }
    if (-not $?) { throw 'Framework lifecycle did not finish successfully.' }
    $exitCode=0
    @{run_id=$runId; action=$Action; phase='completed'; stage=$progressState.stage; at=[DateTimeOffset]::UtcNow.ToString('o'); pid=$PID} |
        ConvertTo-Json -Compress | Set-Content -LiteralPath $statusPath -Encoding utf8
} catch {
    if ($logPath) {
        $_.Exception.Message | Add-Content -LiteralPath $logPath -Encoding utf8
        @{run_id=$runId; action=$Action; phase='failed'; stage=$progressState.stage; at=[DateTimeOffset]::UtcNow.ToString('o'); pid=$PID;
          reason=$_.Exception.Message} | ConvertTo-Json -Compress | Set-Content -LiteralPath $statusPath -Encoding utf8
    }
    Write-Error $_ -ErrorAction Continue
} finally {
    $env:PATH=$previousPath
    [Console]::OutputEncoding=$previousEncoding
}
exit $exitCode
