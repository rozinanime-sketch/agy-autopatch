<#
.SYNOPSIS
    Установщик agpatch.exe и автопатча для Windows (без Python и Git Bash).
.EXAMPLE
    irm https://raw.githubusercontent.com/rozinanime-sketch/agy-autopatch/master/install.ps1 | iex
.EXAMPLE
    .\install.ps1 -NoAutostart
.EXAMPLE
    .\install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [switch]$Uninstall,
    [switch]$NoAutostart
)

$ErrorActionPreference = "Stop"

$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\agpatch"
$ExePath = Join-Path $InstallDir "agpatch.exe"
$ReleaseUrl = if ($env:AGPATCH_EXE_URL) {
    $env:AGPATCH_EXE_URL
} else {
    "https://github.com/rozinanime-sketch/agy-autopatch/releases/latest/download/agpatch.exe"
}

if ($Uninstall) {
    foreach ($task in @("agpatch", "agpatch-hourly")) {
        schtasks /Delete /F /TN $task 2>$null | Out-Null
    }
    if (Test-Path $ExePath) {
        Remove-Item -Force $ExePath
    }
    Write-Host "agpatch удалён из $ExePath и задач Планировщика."
    exit 0
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$LocalExe = if ($PSScriptRoot) { Join-Path $PSScriptRoot "agpatch.exe" } else { "" }
if ($LocalExe -and (Test-Path $LocalExe)) {
    Copy-Item -Force $LocalExe $ExePath
} else {
    Write-Host "Скачиваю agpatch.exe..."
    $TmpExe = "$ExePath.tmp"
    Invoke-WebRequest -Uri $ReleaseUrl -OutFile $TmpExe -UseBasicParsing
    Move-Item -Force $TmpExe $ExePath
}
Write-Host "Установлен патчер: $ExePath"

# Добавляем в пользовательский PATH, если ещё не там
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
$Parts = if ($UserPath) { $UserPath -split ";" | Where-Object { $_ } } else { @() }
if ($Parts -notcontains $InstallDir) {
    $NewPath = (($Parts + $InstallDir) -join ";")
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
    $env:Path = "$env:Path;$InstallDir"
    Write-Host "Добавлено в пользовательский PATH: $InstallDir"
}

& $ExePath --all --check
if ($LASTEXITCODE -ne 0) {
    Write-Warning "Патчер не нашёл площадки (проверьте вывод выше)."
    if (-not $NoAutostart) {
        Write-Warning "Автопатч НЕ настроен, чтобы не трогать файлы наугад."
        exit 1
    }
}

& $ExePath --all

if ($NoAutostart) {
    Write-Host "Автозапуск не настраивался (-NoAutostart)."
    exit 0
}

$Cmd = "`"$ExePath`" --all --quiet"
schtasks /Create /F /TN "agpatch" /SC ONLOGON /RL LIMITED /TR $Cmd | Out-Null
schtasks /Create /F /TN "agpatch-hourly" /SC HOURLY /RL LIMITED /TR $Cmd | Out-Null

Write-Host "Готово. Задачи Планировщика: agpatch (при входе) и agpatch-hourly (раз в час)."
Write-Host "Проверка: agpatch --status"
