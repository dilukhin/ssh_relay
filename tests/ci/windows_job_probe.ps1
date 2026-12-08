$ErrorActionPreference = 'Stop'
$marker = Join-Path $env:USERPROFILE 'ssh-relay-60-result.txt'
$name = 'ssh-relay-windows-job-60-probe'
if ($Mode -eq 'cleanup') {
    $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    if ($task) {
        Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
    }
    Remove-Item -LiteralPath $marker -ErrorAction SilentlyContinue
    exit 0
}
if ($Mode -eq 'observe') {
    $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    $receipt = if (Test-Path -LiteralPath $marker) { Get-Content -LiteralPath $marker -Raw }
    $state = 'absent'
    $lastResult = $null
    if ($task) {
        $state = [string]$task.State
        $lastResult = (Get-ScheduledTaskInfo -TaskName $name).LastTaskResult
    }
    [pscustomobject]@{
        state = $state
        last_result = $lastResult
        process_receipt = $receipt
    } | ConvertTo-Json -Compress
    exit 0
}

# Используем только временную учётную запись стенда и безвредную команду.
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$program = Join-Path $PSHOME 'powershell.exe'
$command = 'Start-Sleep -Seconds 4; [IO.File]::WriteAllText((Join-Path $env:USERPROFILE "ssh-relay-60-result.txt"), "exit=7"); exit 7'
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
$arguments = "-NoProfile -NonInteractive -EncodedCommand $encoded"
$principal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType S4U -RunLevel Limited
$action = New-ScheduledTaskAction -Execute $program -Argument $arguments
try {
    Register-ScheduledTask -TaskName $name -Action $action -Principal $principal | Out-Null
    Start-ScheduledTask -TaskName $name
    [pscustomobject]@{ method = 'S4U'; started = $true } | ConvertTo-Json -Compress
} catch {
    $taskError = $_.Exception.Message
    if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
        @{ method = 'S4U'; started = $false; outcome = 'unknown'; s4u_error = $taskError } | ConvertTo-Json -Compress
        exit 0
    }
    try {
        $created = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
            CommandLine = ('"' + $program + '" ' + $arguments)
        }
        [pscustomobject]@{
            method = 'Win32_Process'
            started = ($created.ReturnValue -eq 0)
            return_value = $created.ReturnValue
            s4u_error = $taskError
        } | ConvertTo-Json -Compress
    } catch {
        [pscustomobject]@{
            method = 'Win32_Process'
            started = $false
            s4u_error = $taskError
            wmi_error = $_.Exception.Message
        } | ConvertTo-Json -Compress
    }
}
