param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("aa", "sender", "receiver")]
    [string]$Role,
    [switch]$CheckOnly
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$data = Join-Path $root "demo-data-v040\$Role"
$distribution = Join-Path $root "demo-data-v040\distribution"

if (-not (Test-Path -LiteralPath $data)) {
    throw "Demo data not found. Run scripts\generate_demo.cmd first: $data"
}

$arguments = @(
    "--data-dir", $data,
    "--distribution-dir", $distribution
)

$exe = Join-Path $root "dist\CampusFileVerify\CampusFileVerify.exe"
$venvPython = Join-Path $root ".venv\Scripts\python.exe"

if ($CheckOnly) {
    Write-Host "Demo role: $Role"
    Write-Host "Data directory: $data"
    Write-Host "Distribution directory: $distribution"
    if (Test-Path -LiteralPath $exe) {
        Write-Host "Would start packaged application: $exe"
    } elseif (Test-Path -LiteralPath $venvPython) {
        Write-Host "Would start source application: $venvPython -m campus_file_verify"
    } else {
        Write-Host "Would start: python -m campus_file_verify"
    }
    exit 0
}

if (Test-Path -LiteralPath $exe) {
    Start-Process -FilePath $exe -ArgumentList $arguments -WorkingDirectory $root
    Write-Host "Started packaged application: $exe"
} elseif (Test-Path -LiteralPath $venvPython) {
    & $venvPython -m campus_file_verify @arguments
} else {
    & python -m campus_file_verify @arguments
}
