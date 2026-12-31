<#
.SYNOPSIS
Checks that glorfindel recognises the standard antivirus test file, and
optionally your own samples, and writes a report.

.DESCRIPTION
Added 2026-12-31 (Claude; asked for by alvonellos). Read
docs/testing/vm-detection.md first. Use your own samples only inside a virtual
machine that you can roll back. The script never runs a sample.

Exit codes: 0 everything was recognised, 1 something was missed, 2 the test
could not be done.

.EXAMPLE
.\vm-detection.ps1 -Glorfindel .\glorfindel.exe -Offline

.EXAMPLE
.\vm-detection.ps1 -Glorfindel .\glorfindel.exe -Samples D:\samples
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Glorfindel,
    # A folder with your own samples.
    [string] $Samples,
    [string] $Report = 'vm-detection-report.md',
    # Send nothing. The test file is recognised from a local list instead.
    [switch] $Offline,
    # Keep asking for this long when the free key's limit is reached.
    [int] $WaitMinutes = 0
)

$ErrorActionPreference = 'Stop'
$work = Join-Path ([IO.Path]::GetTempPath()) ('glorfindel-test-' + [guid]::NewGuid())
$data = Join-Path $work 'data'
$files = Join-Path $work 'files'
$rows = New-Object System.Collections.Generic.List[string]
$missed = 0
$blocked = 0
$program = ''

function Invoke-Glorfindel {
    $output = & $program --data-dir $data @args
    [pscustomobject]@{ Code = $LASTEXITCODE; Text = @($output) }
}

function Add-Result([string] $Name, [string] $Result, [string] $Detail) {
    # A file name must not be able to break the table.
    $safe = $Name -replace '[|`\r\n]', '_'
    $rows.Add("| ``$safe`` | $Result | $Detail |")
    Write-Host "$Result  $safe  $Detail"
}

# Looks one file up in the scan results and judges the answer.
function Test-File([string] $Path, [string] $Name, [string] $Sha256) {
    $found = Invoke-Glorfindel lookup $Path
    $line = $found.Text | Where-Object { $_ -match '^\s+sha256\s+([0-9a-f]{64})' } | Select-Object -First 1
    if ($found.Code -ne 0 -or -not $line) {
        Add-Result $Name 'MISSED' 'not found by the scan'
        $script:missed++
        return
    }
    $actual = ([regex]::Match($line, '[0-9a-f]{64}')).Value
    if ($Sha256 -and $actual -ne $Sha256) {
        Add-Result $Name 'MISSED' "wrong hash $actual"
        $script:missed++
        return
    }
    $verdicts = @($found.Text | Where-Object { $_ -match '^\s+verdict\s' } | ForEach-Object { $_.Trim() -replace '[|`]', '_' })
    if ($verdicts -match ': (Malicious|Suspicious) ') {
        Add-Result $Name 'CAUGHT' ($verdicts -join '; ')
    } else {
        Add-Result $Name 'MISSED' ($verdicts -join '; ')
        $script:missed++
    }
}

try {
    $program = (Resolve-Path -LiteralPath $Glorfindel).Path
    New-Item -ItemType Directory -Path $data, $files | Out-Null
    # Look only at the test files, not at the whole computer.
    [IO.File]::WriteAllText((Join-Path $data 'glorfindel.toml'), "discover = false`nhot_folders = []`nexclude = []`n")

    # Put together here, because an antivirus would delete a script that
    # contains it. Single quotes keep the dollar signs as they are.
    $eicar = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$' + 'EICAR-STANDARD-ANTIVIRUS-' + 'TEST-FILE!$H+H*'
    $eicarPath = Join-Path $files 'eicar.com'
    $eicarHash = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'
    try {
        [IO.File]::WriteAllText($eicarPath, $eicar)
        Start-Sleep -Seconds 2
        [IO.File]::ReadAllBytes($eicarPath) | Out-Null
    } catch {
        Remove-Item -LiteralPath $eicarPath -Force -ErrorAction SilentlyContinue
    }

    $targets = @($files)
    # Listed before the scan, so that a sample that another antivirus removes
    # meanwhile is reported instead of forgotten.
    $mine = @()
    if ($Samples) {
        $folder = (Resolve-Path -LiteralPath $Samples).Path
        $targets += $folder
        $mine = @(Get-ChildItem -LiteralPath $folder -Recurse -File -Force)
        if (-not $mine) { throw "there are no samples in $folder" }
    }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $scan = Invoke-Glorfindel scan @targets
    if ($scan.Code -ne 0) { throw "the scan failed with code $($scan.Code): $($scan.Text -join ' ')" }
    $seconds = $watch.Elapsed.TotalSeconds.ToString('0.0', [Globalization.CultureInfo]::InvariantCulture)

    if ($Offline) {
        # Every online source off, and a local list that knows the test file.
        $off = "enabled = false`nlimit = { per_minute = 1, per_day = 1 }`n"
        $settings = "[virustotal]`n${off}`n[malwarebazaar]`n${off}`n[circl]`n${off}"
        [IO.File]::WriteAllText((Join-Path $data 'lookup.toml'), $settings)
        $list = Join-Path $work 'known-bad.txt'
        [IO.File]::WriteAllText($list, "$eicarHash`n")
        $import = Invoke-Glorfindel import-hashes $list --name eicar
        if ($import.Code -ne 0) { throw "the list could not be added: $($import.Text -join ' ')" }
    }
    $deadline = (Get-Date).AddMinutes($WaitMinutes)
    $check = Invoke-Glorfindel check --limit 500
    # Code 3 is a detection, and some files may still be waiting.
    while ($check.Code -in 1, 3 -and (Get-Date) -lt $deadline -and -not ($check.Text -match 'no API key')) {
        Start-Sleep -Seconds 61
        $check = Invoke-Glorfindel check --limit 500
    }
    if ($check.Code -notin 0, 1, 3) { throw "the lookup failed: $($check.Text -join ' ')" }
    $note = "Lookup finished with code $($check.Code). " + (($check.Text | Select-Object -Last 3) -join ' ')

    if (Test-Path -LiteralPath $eicarPath) { Test-File $eicarPath 'eicar.com' $eicarHash }
    else {
        $blocked = 1
        Add-Result 'eicar.com' 'BLOCKED' 'another antivirus removed it first, see the guide'
    }
    foreach ($sample in $mine) {
        $readable = $false
        try {
            $stream = [IO.File]::OpenRead($sample.FullName)
            $stream.Dispose()
            $readable = $true
        } catch {
            $blocked = 1
            Add-Result $sample.Name 'BLOCKED' 'removed or locked by another antivirus'
        }
        if ($readable) { Test-File $sample.FullName $sample.Name '' }
    }

    $version = & $program --version
    $lines = @(
        '# Detection test', '',
        "- Program: $version",
        "- System: $([Environment]::OSVersion.VersionString)",
        "- Date: $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm')) UTC",
        "- Scan: $seconds seconds. $note",
        "- Missed: $missed", '',
        '| File | Result | Detail |', '|---|---|---|'
    ) + $rows
    [IO.File]::WriteAllLines([IO.Path]::Combine((Get-Location).Path, $Report), [string[]] $lines)
    Write-Host "Report: $Report"
    if ($missed) { exit 1 }
    if ($blocked) { exit 2 }
    exit 0
} catch {
    Write-Host "The test could not be done: $_"
    exit 2
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
