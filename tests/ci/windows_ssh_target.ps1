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
    python tests/ci/windows_ssh_target.py
    if ($LASTEXITCODE -ne 0) { throw 'Приёмка Windows OpenSSH Server завершилась ошибкой' }
} catch {
    Get-WinEvent -FilterHashtable @{LogName = 'OpenSSH/Operational'; StartTime = $startTime} -MaxEvents 15 -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty Message
    throw
} finally {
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
