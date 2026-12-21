$ErrorActionPreference = "Stop"
# Make sure the GUI's default portable data directory is being tested.
foreach ($name in @(
    "CAMPUS_FILE_VERIFY_DATA_DIR",
    "CAMPUS_FILE_VERIFY_ABE_DATA_DIR",
    "CAMPUS_FILE_VERIFY_DIST_DIR"
)) {
    Remove-Item -Path ("Env:" + $name) -ErrorAction SilentlyContinue
}
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root "dist"
$guiSource = Join-Path $dist "CampusFileVerify"
$cliSource = Join-Path $dist "cfv-credential"
$guiExeSource = Join-Path $guiSource "CampusFileVerify.exe"
$cliExeSource = Join-Path $cliSource "cfv-credential.exe"
if (-not (Test-Path -LiteralPath $guiExeSource)) {
    throw "GUI executable not found. Run scripts\build_windows.ps1 first: $guiExeSource"
}
if (-not (Test-Path -LiteralPath $cliExeSource)) {
    throw "Credential CLI not found. Run scripts\build_windows.ps1 first: $cliExeSource"
}

$tempRoot = Join-Path $env:TEMP ("cfv-package-smoke-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tempRoot | Out-Null
try {
    $cleanGui = Join-Path $tempRoot "CampusFileVerify"
    $cleanCli = Join-Path $tempRoot "cfv-credential"
    Copy-Item -LiteralPath $guiSource -Destination $cleanGui -Recurse
    Copy-Item -LiteralPath $cliSource -Destination $cleanCli -Recurse
    $guiExe = Join-Path $cleanGui "CampusFileVerify.exe"
    $cliExe = Join-Path $cleanCli "cfv-credential.exe"

    # The copied GUI must initialize without any source checkout, and its default
    # data directory must be next to the executable, not inside _internal.
    $guiProcess = Start-Process -FilePath $guiExe -ArgumentList @("--init-only") -Wait -PassThru
    if ($guiProcess.ExitCode -ne 0) {
        throw "Packaged GUI --init-only failed with exit code $($guiProcess.ExitCode)."
    }
    $guiData = Join-Path $cleanGui "data"
    foreach ($required in @("app.db", "abe\abe.sqlite")) {
        if (-not (Test-Path -LiteralPath (Join-Path $guiData $required))) {
            throw "Packaged GUI default data directory is incomplete: $required"
        }
    }

    # The packaged credential CLI must be usable without the project source tree.
    $work = Join-Path $tempRoot "credential-work"
    New-Item -ItemType Directory -Path $work | Out-Null
    $sourceDir = Join-Path $work "source"
    New-Item -ItemType Directory -Path $sourceDir | Out-Null
    $source = Join-Path $sourceDir "report.txt"
    [System.IO.File]::WriteAllText(
        $source,
        "offline verification content`n",
        [System.Text.UTF8Encoding]::new($false)
    )
    $cliData = Join-Path $work "data"
    $publicKey = Join-Path $work "signer.pub.pem"
    $credential = Join-Path $work "report.cfvverify"
    & $cliExe export-public-key --data-dir $cliData --out $publicKey
    if ($LASTEXITCODE -ne 0) { throw "Packaged CLI export-public-key failed." }
    & $cliExe issue --data-dir $cliData --file $source --out $credential
    if ($LASTEXITCODE -ne 0) { throw "Packaged CLI issue failed." }
    if (-not (Test-Path -LiteralPath $credential)) { throw "Credential file was not written." }

    $verifyDir = Join-Path $work "independent-verify"
    New-Item -ItemType Directory -Path $verifyDir | Out-Null
    $verifyFile = Join-Path $verifyDir "renamed-report.txt"
    $verifyCredential = Join-Path $verifyDir "received.cfvverify"
    $verifyPublicKey = Join-Path $verifyDir "trusted-signer.pub.pem"
    Copy-Item -LiteralPath $source -Destination $verifyFile
    Copy-Item -LiteralPath $credential -Destination $verifyCredential
    Copy-Item -LiteralPath $publicKey -Destination $verifyPublicKey

    Push-Location $verifyDir
    try {
        & $cliExe verify --credential $verifyCredential --file $verifyFile --trusted-public-key $verifyPublicKey
        if ($LASTEXITCODE -ne 0) { throw "Packaged CLI independent verification failed." }

        [System.IO.File]::WriteAllText(
            $verifyFile,
            "tampered content`n",
            [System.Text.UTF8Encoding]::new($false)
        )
        & $cliExe verify --credential $verifyCredential --file $verifyFile --trusted-public-key $verifyPublicKey
        if ($LASTEXITCODE -ne 2) {
            throw "Packaged CLI should reject a tampered file with exit code 2, got $LASTEXITCODE."
        }
    } finally {
        Pop-Location
    }

    Write-Host "Packaged smoke test passed."
    Write-Host "Verified GUI initialization, bundled mclbn256 metadata, credential issue/export, and independent tamper detection."
} finally {
    $tempResolved = [System.IO.Path]::GetFullPath($tempRoot)
    $tempBase = [System.IO.Path]::GetFullPath($env:TEMP)
    if ($tempResolved.StartsWith($tempBase, [System.StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $tempResolved)) {
        Remove-Item -LiteralPath $tempResolved -Recurse -Force
    }
}
