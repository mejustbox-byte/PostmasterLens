<#
  Сборка PostmasterLens.exe из PostmasterLens.ps1.
  Запускать в Windows PowerShell 5.1 (не PowerShell 7):
      powershell -ExecutionPolicy Bypass -File .\Build-Exe.ps1
  Используется компилятор C#, который входит в Windows (.NET Framework 4.x): интернет и сторонние утилиты не нужны.
  Скрипт встраивается в exe как ресурс; хэши скрипта и exe печатаются и пишутся в build_info.txt.
  Перед сборкой прогоняется самопроверка (-SelfTest): при ошибках exe не собирается.
#>
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Нужен Windows PowerShell 5.1 (powershell.exe), а не PowerShell 7 (pwsh).' }

$ps1 = Join-Path $root 'PostmasterLens.ps1'
$cs = Join-Path $root 'launcher\Launcher.cs'
$out = Join-Path $root 'PostmasterLens.exe'
$csc = Join-Path ([Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()) 'csc.exe'
if (-not (Test-Path $csc)) { throw "Не найден компилятор: $csc" }
$sma = [psobject].Assembly.Location

Write-Host 'Самопроверка скрипта...' -ForegroundColor Cyan
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $ps1 -SelfTest
if ($LASTEXITCODE -ne 0) { throw 'Самопроверка не пройдена — exe не собран.' }

Write-Host "Компиляция: $csc" -ForegroundColor Cyan
$cscArgs = @('/nologo', '/target:winexe', '/optimize+', '/platform:anycpu', "/out:$out",
    "/reference:$sma", '/reference:System.Windows.Forms.dll', '/reference:System.Core.dll',
    "/resource:$ps1,PostmasterLens.ps1", $cs)
& $csc @cscArgs
if ($LASTEXITCODE -ne 0) { throw "csc завершился с кодом $LASTEXITCODE" }

$h1 = (Get-FileHash $ps1 -Algorithm SHA256).Hash
$h2 = (Get-FileHash $out -Algorithm SHA256).Hash
$info = @(
    "Сборка:  $(Get-Date -Format 'dd.MM.yyyy HH:mm:ss')  $env:USERDOMAIN\$env:USERNAME  $env:COMPUTERNAME"
    "Скрипт:  $h1  PostmasterLens.ps1"
    "EXE:     $h2  PostmasterLens.exe"
)
$info | Set-Content (Join-Path $root 'build_info.txt') -Encoding UTF8
$info | ForEach-Object { Write-Host $_ -ForegroundColor Green }
Write-Host 'Готово. Если СЗИ/AppLocker блокирует неподписанный exe — подпишите его корпоративным сертификатом (Set-AuthenticodeSignature) или запускайте PostmasterLens.cmd.' -ForegroundColor Yellow
