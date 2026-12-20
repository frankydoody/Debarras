# Assemble dist/Debarras.ps1 à partir de src/ (Scanner + page + moteur).
#   powershell -ExecutionPolicy Bypass -File .\build.ps1 -Version 1.1.1
param([string]$Version = '1.1.1')
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$utf8 = New-Object Text.UTF8Encoding $false

$engine = [IO.File]::ReadAllText((Join-Path $root 'src\Engine.ps1'), $utf8)
if ($engine -match '</script' -or $engine -match '<!--') { throw 'Engine.ps1 ne doit contenir ni « </script » ni « <!-- ».' }
$report = [IO.File]::ReadAllText((Join-Path $root 'src\report.html'), $utf8)
if (([regex]::Matches($report, '__ENGINE__')).Count -ne 1) { throw 'report.html doit contenir __ENGINE__ une seule fois.' }
$report = $report.Replace('__ENGINE__', $engine)
$b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($report))

$scanner = [IO.File]::ReadAllText((Join-Path $root 'src\Scanner.ps1'), $utf8)
$scanner = $scanner.Replace('__REPORT_B64__', $b64).Replace('__VERSION__', $Version)
$scanner = $scanner -replace "`r?`n", "`r`n"

$dist = Join-Path $root 'dist'
New-Item -ItemType Directory -Force -Path $dist | Out-Null
[IO.File]::WriteAllText((Join-Path $dist 'Debarras.ps1'), $scanner, (New-Object Text.UTF8Encoding $true))
$cmd = "@echo off`r`nchcp 65001 >nul`r`npowershell.exe -NoProfile -ExecutionPolicy Bypass -File `"%~dp0Debarras.ps1`" %*`r`n"
[IO.File]::WriteAllText((Join-Path $dist 'Debarras.cmd'), $cmd, (New-Object Text.ASCIIEncoding))
Write-Host "dist\Debarras.ps1 v$Version prêt." -ForegroundColor Green
