$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Требуется одноразовый Windows-исполнитель GitHub' }
$root = Join-Path $env:RUNNER_TEMP 'ssh-relay-native-target'
$binary = Join-Path $env:WINDIR 'System32/OpenSSH/sshd.exe'
if (!(Test-Path $binary)) {
    Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' | Out-Null
}
if (!(Test-Path $binary)) { throw 'OpenSSH Server отсутствует' }
New-Item -ItemType Directory -Path $root | Out-Null
$account = 'relaytest57'
$password = 'aB9!' + [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
Write-Output "::add-mask::$password"
New-LocalUser -Name $account -Password (ConvertTo-SecureString $password -AsPlainText -Force) | Out-Null
$sid = (Get-LocalUser -Name $account).SID.Value
$service = Get-CimInstance Win32_Service -Filter "Name='sshd'"
$createdService = $false
$configuredService = $false
$stoppedOriginal = $false
$startTime = Get-Date
$taskName = 'SshRelay60-' + [guid]::NewGuid().ToString('N')
$installedTask = $false
$taskLog = 'Microsoft-Windows-TaskScheduler/Operational'
$restoreTaskLog = $false
$restoreBatchLogon = $false

function Set-TestBatchLogon($members) {
    $inf = Join-Path $root 'batch-logon.inf'
    @(
        '[Unicode]'
        'Unicode=yes'
        '[Version]'
        'signature="$CHICAGO$"'
        'Revision=1'
        '[Privilege Rights]'
        "SeBatchLogonRight = $members"
    ) | Set-Content -LiteralPath $inf -Encoding unicode
    & secedit /configure /db (Join-Path $root 'batch-logon.sdb') /cfg $inf /overwrite /areas USER_RIGHTS /quiet
    if ($LASTEXITCODE -ne 0) { throw 'Не удалось настроить право пакетного входа Windows' }
}
try {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
    $listener.Stop()
    $key = Join-Path $root 'host_ed25519'
    $PSNativeCommandArgumentPassing = 'Standard'
    & (Join-Path (Split-Path $binary) 'ssh-keygen.exe') -q -t ed25519 -N '' -f $key
    if ($LASTEXITCODE -ne 0) { throw 'Не удалось создать испытательный ключ узла' }
    # OpenSSH под SYSTEM принимает только права SYSTEM и Administrators на ключ узла.
    $acl = Get-Acl -LiteralPath $key
    $acl.SetSecurityDescriptorSddlForm('D:P(A;;FA;;;SY)(A;;FA;;;BA)', [System.Security.AccessControl.AccessControlSections]::Access)
    Set-Acl -LiteralPath $key -AclObject $acl
    & icacls $key /setowner '*S-1-5-32-544' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Не удалось назначить Administrators владельцем ключа узла' }

    $config = Join-Path $root 'sshd_config'
    @(
        "Port $port"
        'ListenAddress 127.0.0.1'
        ('HostKey "' + $key.Replace('\', '/') + '"')
        'LogLevel VERBOSE'
        'PasswordAuthentication yes'
        'PubkeyAuthentication no'
        "AllowUsers $account"
        'Subsystem sftp sftp-server.exe'
    ) | Set-Content -Path $config -Encoding ascii

    $serviceCommand = '"' + $binary + '" -f "' + $config + '"'
    if ($null -eq $service) {
        New-Service -Name sshd -BinaryPathName $serviceCommand -StartupType Manual | Out-Null
        $createdService = $true
    } else {
        if ($service.State -eq 'Running') {
            $ports = @(Get-NetTCPConnection -OwningProcess $service.ProcessId -State Listen -ErrorAction SilentlyContinue |
                Select-Object -ExpandProperty LocalPort -Unique)
            $active = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
                Where-Object { $ports -contains $_.LocalPort }
            if ($active) { throw 'На испытательном узле есть действующие SSH-соединения' }
            Stop-Service sshd
            $stoppedOriginal = $true
        } elseif ($service.State -ne 'Stopped') {
            throw "Служба sshd в переходном состоянии $($service.State)"
        }
        $change = Invoke-CimMethod -InputObject $service -MethodName Change -Arguments @{PathName = $serviceCommand}
        if ($change.ReturnValue -ne 0) { throw "Не удалось задать конфигурацию sshd: $($change.ReturnValue)" }
        $configuredService = $true
    }
    Start-Service sshd
    $env:RELAY_TEST_TARGET_PORT = $port
    $env:RELAY_TEST_TARGET_ACCOUNT = $account
    $env:RELAY_TEST_TARGET_PASSWORD = $password
    $env:RELAY_TEST_TARGET_HOSTKEY = "$key.pub"
    $env:PYTHONIOENCODING = "utf-8"
    if ($env:RELAY_WINDOWS_JOB_PROBE -eq '1') {
        if (!(Get-WinEvent -ListLog $taskLog).IsEnabled) {
            & wevtutil sl $taskLog /e:true
            if ($LASTEXITCODE -ne 0) { throw 'Не удалось включить журнал Планировщика' }
            $restoreTaskLog = $true
        }
        # Меняется только право пакетного входа одноразовой учётной записи.
        $policy = Join-Path $root 'user-rights.inf'
        & secedit /export /cfg $policy /areas USER_RIGHTS /quiet
        if ($LASTEXITCODE -ne 0) { throw 'Не удалось прочитать исходные права пользователей' }
        $batchLine = Get-Content -LiteralPath $policy | Where-Object { $_ -match '^SeBatchLogonRight\s*=' }
        $originalBatch = if ($batchLine) { ($batchLine -split '=', 2)[1].Trim() } else { '' }
        $batchMembers = @($originalBatch, "*$sid") | Where-Object { $_ }
        Set-TestBatchLogon ($batchMembers -join ',')
        $restoreBatchLogon = $true

        $jobRoot = Join-Path $root 'scheduled-worker'
        $spool = Join-Path $jobRoot 'spool'
        New-Item -ItemType Directory -Path $spool | Out-Null
        $acl = Get-Acl -LiteralPath $jobRoot
        $acl.SetSecurityDescriptorSddlForm(
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;$sid)",
            [System.Security.AccessControl.AccessControlSections]::Access
        )
        Set-Acl -LiteralPath $jobRoot -AclObject $acl
        & icacls $root /grant "*${sid}:(RX)" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Не удалось разрешить доступ к каталогу стенда' }
        & icacls $spool /grant "*${sid}:(OI)(CI)(M)" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Не удалось разрешить запись в испытательную очередь' }
        $worker = Join-Path $jobRoot 'ssh_relay_windows_worker.py'
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../../ssh_relay_windows_worker.py') -Destination $worker
        $python = (Get-Command python.exe).Source
        @{
            ok = @($python, '-I', '-c', 'print(42)')
            slow = @($python, '-I', '-c', 'import time; time.sleep(10); print("x"*300000); print("done")')
            fail = @($python, '-I', '-c', 'import time; time.sleep(10); raise SystemExit(7)')
            longer = @($python, '-I', '-c', 'import time; time.sleep(90)')
        } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $jobRoot 'jobs.json') -Encoding utf8
        $action = New-ScheduledTaskAction -Execute $python -Argument ('-I "' + $worker + '" serve')
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 4) `
            -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
        Register-ScheduledTask -TaskName $taskName -Action $action -Settings $settings `
            -User "$env:COMPUTERNAME\$account" -Password $password -RunLevel Limited | Out-Null
        $installedTask = $true
        $env:RELAY_WINDOWS_WORKER = $worker
        $env:RELAY_WINDOWS_TASK = $taskName
        $env:RELAY_WINDOWS_JOB_SPOOL = $spool
        $env:RELAY_WINDOWS_JOB_SID = $sid
    }
    python tests/ci/windows_ssh_target.py
    if ($LASTEXITCODE -ne 0) { throw 'Приёмка Windows OpenSSH Server завершилась ошибкой' }
} catch {
    if ($installedTask) {
        Get-ScheduledTaskInfo -TaskName $taskName | Select-Object LastRunTime, LastTaskResult
        Get-WinEvent -FilterHashtable @{LogName = $taskLog; StartTime = $startTime} -ErrorAction SilentlyContinue |
            Where-Object { $_.Message -like "*$taskName*" } | Select-Object -First 12 Id, Message | Format-List
    }
    Get-WinEvent -FilterHashtable @{LogName = 'OpenSSH/Operational'; StartTime = $startTime} -MaxEvents 15 -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty Message
    throw
} finally {
    if ($installedTask) {
        Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    }
    if ($restoreBatchLogon) { Set-TestBatchLogon $originalBatch }
    if ($restoreTaskLog) { & wevtutil sl $taskLog /e:false }
    if ($createdService -or $configuredService) { Stop-Service sshd -ErrorAction SilentlyContinue }
    if ($createdService) { Remove-Service sshd }
    if ($configuredService) {
        $restore = Invoke-CimMethod -InputObject $service -MethodName Change -Arguments @{PathName = $service.PathName}
        if ($restore.ReturnValue -ne 0) { throw "Не удалось вернуть путь службы sshd: $($restore.ReturnValue)" }
    }
    try {
        $profile = Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"
        if ($profile) {
            try {
                $profile | Remove-CimInstance -ErrorAction Stop
            } catch {
                # Служба профилей может удерживать файлы после выхода. Исполнитель
                # одноразовый, поэтому остаток уходит вместе с виртуальной машиной.
                Write-Warning "Профиль испытательной записи удалится с виртуальной машиной GitHub: $($_.Exception.Message)"
            }
        }
    } finally {
        if ($stoppedOriginal) { Start-Service sshd }
        Remove-LocalUser -Name $account
        Remove-Item -LiteralPath $root -Recurse -Force
        if ((Get-LocalUser -Name $account -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $root)) {
            throw 'Не удалены испытательная учётная запись или каталог стенда'
        }
        Write-Output 'Испытательная учётная запись и каталог стенда удалены.'
    }
}
