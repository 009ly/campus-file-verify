param(
    [switch]$SkipGui,
    [switch]$SkipCredential,
    [switch]$Clean,
    [string]$DistPath = "dist",
    [string]$BuildPath = "build"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$python = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    $python = "python"
}
if ([System.IO.Path]::IsPathRooted($DistPath)) {
    $dist = [System.IO.Path]::GetFullPath($DistPath)
} else {
    $dist = [System.IO.Path]::GetFullPath((Join-Path $root $DistPath))
}
if ([System.IO.Path]::IsPathRooted($BuildPath)) {
    $build = [System.IO.Path]::GetFullPath($BuildPath)
} else {
    $build = [System.IO.Path]::GetFullPath((Join-Path $root $BuildPath))
}

if ($Clean) {
    # Only remove build output folders; never touch data/, demo-data/, or user files.
    foreach ($target in @($dist, $build)) {
        $resolved = [System.IO.Path]::GetFullPath($target)
        $rootResolved = [System.IO.Path]::GetFullPath($root)
        if (-not $resolved.StartsWith($rootResolved, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "Refusing to clean a path outside the project: $resolved"
        }
        if (Test-Path -LiteralPath $resolved) {
            Remove-Item -LiteralPath $resolved -Recurse -Force
        }
    }
}

New-Item -ItemType Directory -Force -Path $dist | Out-Null
New-Item -ItemType Directory -Force -Path $build | Out-Null

$common = @(
    "--noconfirm",
    "--clean",
    "--onedir",
    "--copy-metadata", "mclbn256",
    "--hidden-import", "mclbn256",
    "--hidden-import", "mclbn256.mclbn256",
    "--collect-submodules", "campus_file_verify",
    "--distpath", $dist
)

if (-not $SkipGui) {
    $work = Join-Path $build "gui-work"
    $spec = Join-Path $build "gui-spec"
    New-Item -ItemType Directory -Force -Path $spec | Out-Null
    & $python -m PyInstaller @common `
        --name "CampusFileVerify" `
        --windowed `
        --workpath $work `
        --specpath $spec `
        (Join-Path $root "app.py")
    if ($LASTEXITCODE -ne 0) {
        throw "GUI executable build failed (exit code $LASTEXITCODE)."
    }
    $gui = Join-Path $dist "CampusFileVerify\CampusFileVerify.exe"
    if (-not (Test-Path $gui)) {
        throw "GUI build output not found: $gui"
    }
    Write-Host "GUI build complete: $gui"
}

if (-not $SkipCredential) {
    $work = Join-Path $build "credential-work"
    $spec = Join-Path $build "credential-spec"
    New-Item -ItemType Directory -Force -Path $spec | Out-Null
    & $python -m PyInstaller @common `
        --name "cfv-credential" `
        --console `
        --workpath $work `
        --specpath $spec `
        (Join-Path $root "credential_app.py")
    if ($LASTEXITCODE -ne 0) {
        throw "Credential CLI build failed (exit code $LASTEXITCODE)."
    }
    $credential = Join-Path $dist "cfv-credential\cfv-credential.exe"
    if (-not (Test-Path $credential)) {
        throw "Credential CLI build output not found: $credential"
    }
    Write-Host "Credential CLI build complete: $credential"
}

foreach ($file in @("README.md", "LICENSE", "THIRD_PARTY_NOTICES.md")) {
    $source = Join-Path $root $file
    if (Test-Path -LiteralPath $source) {
        Copy-Item -LiteralPath $source -Destination $dist -Force
    }
}
Write-Host "Build output directory: $dist"
