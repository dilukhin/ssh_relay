$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$marker = Join-Path $env:USERPROFILE 'ssh-relay-60-result.txt'
$name = 'ssh-relay-windows-job-60-probe'

function Get-TaskFolder {
    $scheduler = New-Object -ComObject 'Schedule.Service'
    $scheduler.Connect()
    $scheduler.GetFolder('\')
}

if ($Mode -ne 'start') {
    $task = $null
    try {
        $folder = Get-TaskFolder
        $task = $folder.GetTask($name)
    } catch {
        # Отсутствующее или недоступное задание не мешает наблюдать процесс WMI.
    }
    if ($Mode -eq 'cleanup') {
        if ($task) {
            if ($task.State -eq 4) { $task.Stop(0) }
            $folder.DeleteTask($name, 0)
        }
        Remove-Item -LiteralPath $marker -ErrorAction SilentlyContinue
        exit 0
    }
    $receipt = if (Test-Path -LiteralPath $marker) { Get-Content -LiteralPath $marker -Raw }
    $state = if ($task) { $task.State }
    $lastResult = if ($task) { $task.LastTaskResult }
    @{ state = $state; last_result = $lastResult; process_receipt = $receipt } | ConvertTo-Json -Compress
    exit 0
}

$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$program = Join-Path $PSHOME 'powershell.exe'
$command = 'Start-Sleep -Seconds 4; [IO.File]::WriteAllText((Join-Path $env:USERPROFILE "ssh-relay-60-result.txt"), "exit=7"); exit 7'
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
$arguments = "-NoProfile -NonInteractive -EncodedCommand $encoded"
try {
    $scheduler = New-Object -ComObject 'Schedule.Service'
    $scheduler.Connect()
    $definition = $scheduler.NewTask(0)
    $action = $definition.Actions.Create(0)
    $action.Path = $program
    $action.Arguments = $arguments
    # TASK_CREATE и TASK_LOGON_S4U. Запись и уровень прав остаются прежними.
    $folder = $scheduler.GetFolder('\')
    $task = $folder.RegisterTaskDefinition($name, $definition, 2, $identity.Name, $null, 2)
} catch {
    $taskError = $_.Exception.Message
    try {
        $created = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
            CommandLine = ('"' + $program + '" ' + $arguments)
        }
        @{
            method = 'Win32_Process'
            started = ($created.ReturnValue -eq 0)
            return_value = $created.ReturnValue
            s4u_error = $taskError
        } | ConvertTo-Json -Compress
    } catch {
        $wmiError = $_.Exception.Message
        $process = Start-Process -FilePath $program -ArgumentList $arguments -WindowStyle Hidden -PassThru
        @{
            method = 'Start-Process'
            started = $true
            process_id = $process.Id
            s4u_error = $taskError
            wmi_error = $wmiError
        } | ConvertTo-Json -Compress
    }
    exit 0
}
try {
    $task.Run($null) | Out-Null
    @{ method = 'S4U'; started = $true } | ConvertTo-Json -Compress
} catch {
    @{ method = 'S4U'; started = $false; outcome = 'unknown'; error = $_.Exception.Message } | ConvertTo-Json -Compress
}
