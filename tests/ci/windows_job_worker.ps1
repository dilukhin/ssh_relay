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
