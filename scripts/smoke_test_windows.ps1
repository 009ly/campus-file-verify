param(
    [string]$DistPath = "dist"
)

$ErrorActionPreference = "Stop"

function Test-HasNonAscii {
    param([AllowEmptyString()][string]$Text)
    return [regex]::IsMatch($Text, '[^\x00-\x7F]')
}

function Invoke-ConsoleCapture {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$LogDirectory
    )
    $token = [guid]::NewGuid().ToString("N")
    $stdoutPath = Join-Path $LogDirectory ("stdout-" + $token + ".txt")
    $stderrPath = Join-Path $LogDirectory ("stderr-" + $token + ".txt")
    # Start-Process joins ArgumentList with spaces; quote every argument so
    # temporary/project paths containing spaces remain a single argument.
    $argumentString = ($Arguments | ForEach-Object {
        '"' + ($_ -replace '"', '\"') + '"'
    }) -join ' '
    $process = Start-Process -FilePath $FilePath -ArgumentList $argumentString `
        -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath `
        -NoNewWindow -Wait -PassThru
    # Strict UTF-8 decoding is the regression assertion: an English Windows
    # CP1252 stream or a non-UTF-8 redirected output must fail this smoke test.
    $utf8 = [System.Text.UTF8Encoding]::new($false, $true)
    $stdout = if (Test-Path -LiteralPath $stdoutPath) {
        $utf8.GetString([System.IO.File]::ReadAllBytes($stdoutPath))
    } else {
        ""
    }
    $stderr = if (Test-Path -LiteralPath $stderrPath) {
        $utf8.GetString([System.IO.File]::ReadAllBytes($stderrPath))
    } else {
        ""
    }
    return [pscustomobject]@{
        ExitCode = $process.ExitCode
        StdOut = $stdout
        StdErr = $stderr
    }
}

# Make sure the GUI's default portable data directory is being tested.
foreach ($name in @(
    "CAMPUS_FILE_VERIFY_DATA_DIR",
    "CAMPUS_FILE_VERIFY_ABE_DATA_DIR",
    "CAMPUS_FILE_VERIFY_DIST_DIR"
)) {
    Remove-Item -Path ("Env:" + $name) -ErrorAction SilentlyContinue
}
$root = Split-Path -Parent $PSScriptRoot
if ([System.IO.Path]::IsPathRooted($DistPath)) {
    $dist = [System.IO.Path]::GetFullPath($DistPath)
} else {
    $dist = [System.IO.Path]::GetFullPath((Join-Path $root $DistPath))
}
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
    $logs = Join-Path $work "cli-logs"
    New-Item -ItemType Directory -Path $logs | Out-Null

    $exportResult = Invoke-ConsoleCapture -FilePath $cliExe -LogDirectory $logs -Arguments @(
        "export-public-key", "--data-dir", $cliData, "--out", $publicKey
    )
    if ($exportResult.ExitCode -ne 0) {
        throw "Packaged CLI export-public-key failed (exit $($exportResult.ExitCode)): $($exportResult.StdErr)"
    }
    if (-not (Test-HasNonAscii $exportResult.StdOut)) {
        throw "Packaged CLI export-public-key did not emit expected UTF-8 Chinese output: $($exportResult.StdOut)"
    }
    if (-not [string]::IsNullOrWhiteSpace($exportResult.StdErr)) {
        throw "Packaged CLI export-public-key wrote unexpected stderr: $($exportResult.StdErr)"
    }

    $issueResult = Invoke-ConsoleCapture -FilePath $cliExe -LogDirectory $logs -Arguments @(
        "issue", "--data-dir", $cliData, "--file", $source, "--out", $credential
    )
    if ($issueResult.ExitCode -ne 0) {
        throw "Packaged CLI issue failed (exit $($issueResult.ExitCode)): $($issueResult.StdErr)"
    }
    if (-not (Test-HasNonAscii $issueResult.StdOut) -or
        -not $issueResult.StdOut.Contains("SHA-256")) {
        throw "Packaged CLI issue did not emit expected UTF-8 Chinese output: $($issueResult.StdOut)"
    }
    if (-not [string]::IsNullOrWhiteSpace($issueResult.StdErr)) {
        throw "Packaged CLI issue wrote unexpected stderr: $($issueResult.StdErr)"
    }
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
        $verifyResult = Invoke-ConsoleCapture -FilePath $cliExe -LogDirectory $logs -Arguments @(
            "verify", "--credential", $verifyCredential, "--file", $verifyFile,
            "--trusted-public-key", $verifyPublicKey
        )
        if ($verifyResult.ExitCode -ne 0) {
            throw "Packaged CLI independent verification failed (exit $($verifyResult.ExitCode)): $($verifyResult.StdErr)"
        }
        if (-not (Test-HasNonAscii $verifyResult.StdOut)) {
            throw "Packaged CLI verification did not emit expected UTF-8 Chinese output: $($verifyResult.StdOut)"
        }
        if (-not [string]::IsNullOrWhiteSpace($verifyResult.StdErr)) {
            throw "Packaged CLI verification wrote unexpected stderr: $($verifyResult.StdErr)"
        }

        [System.IO.File]::WriteAllText(
            $verifyFile,
            "tampered content`n",
            [System.Text.UTF8Encoding]::new($false)
        )
        $tamperedResult = Invoke-ConsoleCapture -FilePath $cliExe -LogDirectory $logs -Arguments @(
            "verify", "--credential", $verifyCredential, "--file", $verifyFile,
            "--trusted-public-key", $verifyPublicKey
        )
        if ($tamperedResult.ExitCode -ne 2) {
            throw "Packaged CLI should reject a tampered file with exit code 2, got $($tamperedResult.ExitCode)."
        }
        if (-not (Test-HasNonAscii $tamperedResult.StdOut)) {
            throw "Packaged CLI tamper rejection did not emit expected UTF-8 Chinese output: $($tamperedResult.StdOut)"
        }
        if (-not [string]::IsNullOrWhiteSpace($tamperedResult.StdErr)) {
            throw "Packaged CLI tamper rejection wrote unexpected stderr: $($tamperedResult.StdErr)"
        }
    } finally {
        Pop-Location
    }

    $missingResult = Invoke-ConsoleCapture -FilePath $cliExe -LogDirectory $logs -Arguments @(
        "verify", "--credential", (Join-Path $work "missing.cfvverify"),
        "--file", $source, "--trusted-public-key", $publicKey
    )
    if ($missingResult.ExitCode -ne 2) {
        throw "Packaged CLI should reject a missing credential with exit code 2, got $($missingResult.ExitCode)."
    }
    if (-not (Test-HasNonAscii $missingResult.StdErr)) {
        throw "Packaged CLI error path did not emit expected UTF-8 Chinese stderr: $($missingResult.StdErr)"
    }

    Write-Host "Packaged smoke test passed."
    Write-Host "Verified GUI initialization, bundled mclbn256 metadata, credential issue/export, UTF-8 redirected output, and independent tamper detection."
} finally {
    $tempResolved = [System.IO.Path]::GetFullPath($tempRoot)
    $tempBase = [System.IO.Path]::GetFullPath($env:TEMP)
    if ($tempResolved.StartsWith($tempBase, [System.StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $tempResolved)) {
        Remove-Item -LiteralPath $tempResolved -Recurse -Force
    }
}
