#requires -Version 5.1
<#
.SYNOPSIS
  Builds the BioSecLab Windows x64 portable package.
.DESCRIPTION
  Run from a source checkout on Windows x64 with uv installed. The script
  builds the wheel and frontend, prepares a standalone CPython 3.13 runtime
  with the locked Windows dependencies, compiles the BioSecLab.exe launcher
  from launcher.c when a C compiler is available, and writes:
    release\windows\BioSecLab-<version>-windows-x64-portable.zip
  The resulting package runs without Python or Node.js installed and does not
  need administrator rights. Binaries are not code-signed (Windows code
  signing needs a paid certificate; the Microsoft Store signs MSIX packages).
.NOTES
  Optional environment:
    BIOSECLAB_WINDOWS_COMPILER  full path to gcc.exe, clang.exe, or cl.exe
#>
[CmdletBinding()]
param(
    [string]$OutputDir = '',
    [string]$PythonVersion = '3.13'
)

$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (-not $OutputDir) {
    $OutputDir = Join-Path $repoRoot 'release\windows'
}

function Invoke-Checked {
    param([string]$Label, [scriptblock]$Command)
    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "$Label failed with exit code $LASTEXITCODE."
    }
}

$pyproject = Get-Content (Join-Path $repoRoot 'pyproject.toml') -Raw
$match = [regex]::Match($pyproject, '(?m)^version = "([^"]+)"')
if (-not $match.Success) {
    throw 'Could not read the version from pyproject.toml.'
}
$version = $match.Groups[1].Value
$packageName = "BioSecLab-$version-windows-x64"

if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    throw 'uv is required. Install it from https://docs.astral.sh/uv/'
}
if (-not (Test-Path (Join-Path $repoRoot 'frontend\dist\index.html'))) {
    if (-not (Get-Command bun -ErrorAction SilentlyContinue)) {
        throw 'frontend\dist is missing and Bun is not installed. Install Bun or build the frontend first.'
    }
    Write-Host '==> Building the web frontend'
    Push-Location (Join-Path $repoRoot 'frontend')
    try {
        Invoke-Checked 'bun install' { bun install --frozen-lockfile }
        Invoke-Checked 'bun run build' { bun run build }
    }
    finally {
        Pop-Location
    }
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$OutputDir = (Resolve-Path $OutputDir).Path
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("bioseclab-win-build-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $work | Out-Null
try {
    Write-Host "==> Building BioSecLab $version for Windows x64"

    Write-Host '==> Building the Python wheel and requirements'
    $distDir = Join-Path $work 'dist'
    New-Item -ItemType Directory -Force -Path $distDir | Out-Null
    Push-Location $repoRoot
    try {
        Invoke-Checked 'uv build' { uv build --wheel --out-dir $distDir }
        Invoke-Checked 'uv export' {
            uv export --frozen --no-dev --no-hashes --no-emit-project -o (Join-Path $work 'requirements.txt')
        }
    }
    finally {
        Pop-Location
    }
    $wheel = Get-ChildItem -Path $distDir -Filter 'bioseclab-*.whl' | Select-Object -First 1
    if (-not $wheel) {
        throw 'The built wheel was not found.'
    }

    Write-Host '==> Preparing the standalone Python runtime'
    Invoke-Checked 'uv python install' { uv python install $PythonVersion }
    $pythonRoot = (& uv python dir).Trim()
    $runtimeSrc = Get-ChildItem -Path $pythonRoot -Directory -Filter "cpython-$PythonVersion*" |
        Sort-Object Name -Descending | Select-Object -First 1
    if (-not $runtimeSrc -or -not (Test-Path (Join-Path $runtimeSrc.FullName 'python.exe'))) {
        throw "Python $PythonVersion runtime was not found under $pythonRoot."
    }

    $stage = Join-Path $work $packageName
    $runtimeDir = Join-Path $stage 'runtime\python'
    New-Item -ItemType Directory -Force -Path $runtimeDir | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $stage 'app') | Out-Null
    Write-Host '==> Copying the Python runtime'
    Copy-Item -Path (Join-Path $runtimeSrc.FullName '*') -Destination $runtimeDir -Recurse -Force

    Write-Host '==> Installing BioSecLab and Windows dependencies into the package'
    $runtimePython = Join-Path $runtimeDir 'python.exe'
    Invoke-Checked 'uv pip install requirements' {
        uv pip install --python $runtimePython --break-system-packages --no-deps -r (Join-Path $work 'requirements.txt')
    }
    Invoke-Checked 'uv pip install wheel' {
        uv pip install --python $runtimePython --break-system-packages --no-deps --reinstall $wheel.FullName
    }

    # Remove build-only and unused runtime content to keep the package small.
    $removable = @(
        'tcl', 'include', 'libs', 'BUILD', 'Scripts',
        'Lib\test', 'Lib\idlelib', 'Lib\tkinter', 'Lib\turtledemo', 'Lib\ensurepip'
    )
    foreach ($relative in $removable) {
        $target = Join-Path $runtimeDir $relative
        if (Test-Path $target) {
            Remove-Item -LiteralPath $target -Recurse -Force
        }
    }
    Get-ChildItem -Path (Join-Path $runtimeDir 'Lib\site-packages') -Filter 'pip*' -ErrorAction SilentlyContinue |
        Remove-Item -Recurse -Force
    Get-ChildItem -Path (Join-Path $runtimeDir 'Lib\site-packages') -Directory -Filter '__pycache__' -Recurse -ErrorAction SilentlyContinue |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

    Write-Host '==> Building the BioSecLab.exe launcher'
    $launcherSource = Join-Path $PSScriptRoot 'launcher.c'
    $launcherTarget = Join-Path $stage 'BioSecLab.exe'
    $compiled = $false
    $envCompiler = $env:BIOSECLAB_WINDOWS_COMPILER
    $gccCandidates = @()
    if ($envCompiler) { $gccCandidates += $envCompiler }
    $gccCandidates += @('gcc', 'C:\msys64\ucrt64\bin\gcc.exe', 'C:\msys64\mingw64\bin\gcc.exe')
    $gcc = $null
    foreach ($candidate in $gccCandidates) {
        $resolved = Get-Command $candidate -ErrorAction SilentlyContinue
        if ($resolved) { $gcc = $resolved.Source; break }
    }
    if ($gcc) {
        $previousPath = $env:PATH
        $env:PATH = "$(Split-Path -Parent $gcc);$previousPath"
        Push-Location $work
        try {
            Invoke-Checked 'gcc launcher' {
                & $gcc -O2 -Wall -Wextra -municode -o $launcherTarget $launcherSource
            }
        }
        finally {
            Pop-Location
            $env:PATH = $previousPath
        }
        $compiled = $true
    }
    elseif (Get-Command cl -ErrorAction SilentlyContinue) {
        Push-Location $work
        try {
            Invoke-Checked 'cl launcher' {
                & cl /nologo /O2 /W4 $launcherSource "/Fe:$launcherTarget"
            }
        }
        finally {
            Pop-Location
        }
        if (Test-Path $launcherTarget) { $compiled = $true }
    }
    if (-not $compiled) {
        throw 'No C compiler found. Install MSVC build tools, MSYS2 gcc, or set BIOSECLAB_WINDOWS_COMPILER.'
    }

    Write-Host '==> Assembling the package'
    foreach ($name in @('Install-BioSecLab.cmd', 'Install-BioSecLab.ps1', 'Start-BioSecLab.cmd', 'README-WINDOWS.txt')) {
        Copy-Item -Path (Join-Path $PSScriptRoot $name) -Destination $stage -Force
    }
    Copy-Item -Path (Join-Path $repoRoot 'frontend\dist') -Destination (Join-Path $stage 'app\frontend') -Recurse -Force

    $zipPath = Join-Path $OutputDir "$packageName-portable.zip"
    if (Test-Path $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    # Create entries with forward slashes so the zip extracts correctly with
    # tools other than Windows Explorer.
    $zip = [System.IO.Compression.ZipFile]::Open(
        $zipPath,
        [System.IO.Compression.ZipArchiveMode]::Create
    )
    try {
        $prefixLength = $work.TrimEnd('\').Length + 1
        Get-ChildItem -Path $stage -Recurse -File | ForEach-Object {
            $entryName = $_.FullName.Substring($prefixLength).Replace('\', '/')
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $zip,
                $_.FullName,
                $entryName,
                [System.IO.Compression.CompressionLevel]::Optimal
            ) | Out-Null
        }
    }
    finally {
        $zip.Dispose()
    }
    $hash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host '==> Done'
    Write-Host "    $zipPath"
    Write-Host "    SHA-256: $hash"
}
finally {
    if (Test-Path $work) {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}
