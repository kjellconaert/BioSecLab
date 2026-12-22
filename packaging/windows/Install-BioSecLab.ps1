#requires -Version 5.1
<#
.SYNOPSIS
  Installs BioSecLab for the current Windows user and creates shortcuts.
.DESCRIPTION
  Copies this folder to %LOCALAPPDATA%\Programs\BioSecLab (no administrator
  rights are needed), then creates Desktop and Start Menu shortcuts that start
  BioSecLab.exe. Application data stays in %LOCALAPPDATA%\BioSecLab\data.
#>
[CmdletBinding()]
param(
    [switch]$NoLaunch
)

$ErrorActionPreference = 'Stop'

$source = Split-Path -Parent $MyInvocation.MyCommand.Path
$installDir = Join-Path $env:LOCALAPPDATA 'Programs\BioSecLab'
$exe = Join-Path $installDir 'BioSecLab.exe'

if (-not (Test-Path (Join-Path $source 'BioSecLab.exe'))) {
    throw 'BioSecLab.exe was not found next to Install-BioSecLab.ps1. Extract the full zip first.'
}
if (-not (Test-Path (Join-Path $source 'runtime\python\python.exe'))) {
    throw 'The runtime folder is missing. Extract the full zip first.'
}

$sourceFull = [System.IO.Path]::GetFullPath($source).TrimEnd('\')
$installFull = [System.IO.Path]::GetFullPath($installDir).TrimEnd('\')

if ($sourceFull -ne $installFull) {
    Write-Host "Installing BioSecLab to $installFull ..."
    if (Test-Path $installFull) {
        Remove-Item -LiteralPath $installFull -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path $installFull | Out-Null
    Copy-Item -Path (Join-Path $sourceFull '*') -Destination $installFull -Recurse -Force
}

$shell = New-Object -ComObject WScript.Shell
$shortcutTargets = @(
    (Join-Path ([Environment]::GetFolderPath('Desktop')) 'BioSecLab.lnk'),
    (Join-Path ([Environment]::GetFolderPath('Programs')) 'BioSecLab.lnk')
)
foreach ($shortcutPath in $shortcutTargets) {
    $shortcut = $shell.CreateShortcut($shortcutPath)
    $shortcut.TargetPath = $exe
    $shortcut.WorkingDirectory = $installFull
    $shortcut.IconLocation = "$exe,0"
    $shortcut.Description = 'BioSecLab local workbench'
    $shortcut.Save()
    Write-Host "Created shortcut: $shortcutPath"
}

Write-Host ''
Write-Host 'BioSecLab is installed for this user.'
Write-Host "Start it from the Desktop or Start Menu shortcut, or run: $exe"
Write-Host "Application data is stored in $env:LOCALAPPDATA\BioSecLab\data"
Write-Host 'OpenSSL is not bundled. Install OpenSSL and set BIOSECLAB_GATE_SIGNING_EXECUTABLE to its openssl.exe path to export signed Gate manifests.'

if (-not $NoLaunch) {
    Start-Process -FilePath $exe -WorkingDirectory $installFull
}
