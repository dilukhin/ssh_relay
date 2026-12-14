param([Parameter(Mandatory)][string]$Spool)

$ErrorActionPreference = 'Stop'
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
if ($principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Испытательный исполнитель должен работать с обычными правами'
}

function Write-Receipt($name, $receipt) {
    $path = Join-Path $Spool "$name.json"
    $temp = "$path.tmp"
    $receipt | ConvertTo-Json -Compress | Set-Content -LiteralPath $temp -Encoding ascii
    Move-Item -LiteralPath $temp -Destination $path -Force
}

Write-Receipt 'ready' @{ sid = $identity.User.Value }
foreach ($name in 'ok', 'fail') {
    $request = Join-Path $Spool "$name.request"
    $deadline = [DateTime]::UtcNow.AddSeconds(90)
    while (!(Test-Path -LiteralPath $request)) {
        if ([DateTime]::UtcNow -ge $deadline) { throw "Не получен испытательный запрос $name" }
        Start-Sleep -Milliseconds 150
    }
    # Запросы только выбирают один из двух фиксированных сценариев. Их содержимое игнорируется.
    $expected = if ($name -eq 'ok') { 0 } else { 7 }
    $delay = if ($name -eq 'ok') { 0 } else { 12 }
    Write-Receipt $name @{ state = 'running'; sid = $identity.User.Value }
    $code = '$ErrorActionPreference = "Stop"; Start-Sleep -Seconds ' + $delay + '; exit ' + $expected
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
    & (Join-Path $PSHOME 'powershell.exe') -NoProfile -NonInteractive -EncodedCommand $encoded
    $exitCode = $LASTEXITCODE
    Write-Receipt $name @{ state = 'completed'; sid = $identity.User.Value; exit_code = $exitCode }
}

# Одноразовый опыт: данные из файлов никогда не становятся командами.
$deadline = [DateTime]::UtcNow.AddSeconds(90)
while (!(Test-Path -LiteralPath (Join-Path $Spool 'cancel.request'))) {
    if ([DateTime]::UtcNow -ge $deadline) { throw 'Не получен запрос на опыт отмены' }
    Start-Sleep -Milliseconds 150
}
$instance = [guid]::NewGuid().ToString('N')
$program = Join-Path $PSHOME 'powershell.exe'
$arguments = '-NoProfile -NonInteractive -Command "Start-Sleep -Seconds 90"'
$other = [Diagnostics.Process]::Start($program, $arguments)
$owned = $null
try {
    $owned = [Diagnostics.Process]::Start($program, $arguments)
    # Сохраняем дескриптор своего процесса до получения запроса отмены.
    $null = $owned.Handle
    $null = $other.Handle
    $stop = Join-Path $Spool ("stop-" + $instance + ".request")
    Write-Receipt 'cancel' @{ state = 'running'; sid = $identity.User.Value; instance = $instance }
    $deadline = [DateTime]::UtcNow.AddSeconds(65)
    while (!(Test-Path -LiteralPath $stop)) {
        if ($owned.HasExited -or [DateTime]::UtcNow -ge $deadline) { throw 'Не подтверждена адресная отмена' }
        Start-Sleep -Milliseconds 150
    }
    $owned.Kill()
    if (!$owned.WaitForExit(5000) -or $other.HasExited) { throw 'Нарушена изоляция отмены' }
    Write-Receipt 'cancel' @{ state = 'stopped'; sid = $identity.User.Value; instance = $instance; other_alive = $true }
} finally {
    foreach ($child in @($owned, $other)) {
        if ($null -ne $child) {
            if (!$child.HasExited) { $child.Kill(); $null = $child.WaitForExit(5000) }
            $child.Dispose()
        }
    }
}
