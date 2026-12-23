# mcp-to-totalai: MCP servers found in Qualys VMDR -> TotalAI MCP assets + TotalAI scans.
# Windows launcher, same behaviour as run.sh. Works in Windows PowerShell 5.1 and PowerShell 7.
# See README.md.  Credentials: .env next to this script (copy .env.example), or $env:ENV_FILE = <file>.
#
#   .\run.ps1 check
#   .\run.ps1 plan
#
# If scripts are blocked:  powershell -ExecutionPolicy Bypass -File .\run.ps1 check

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Tool = Join-Path (Join-Path $Here 'tool') 'mcp_detect_to_scan.py'
$EnvFile = if ($env:ENV_FILE) { $env:ENV_FILE } else { Join-Path $Here '.env' }
$OnWindows = ($PSVersionTable.PSEdition -eq 'Desktop') -or ($IsWindows -eq $true)

function Show-Usage {
    @'
Usage: .\run.ps1 <command> [options] [CSV]

  check    read-only: test the credentials and Qualys API access (run this first)
  plan     read-only: find MCP servers, write out\mcp-<date-time>.csv
  apply    create the TotalAI MCP assets + launch the scans for the newest CSV in out\
  status   refresh scan status in the newest CSV in out\

Examples:
  .\run.ps1 check
  .\run.ps1 plan
  .\run.ps1 plan --ips 10.0.1.0-10.0.1.255          only some hosts
  .\run.ps1 plan --scanner-tag MyScanners           internal scanners by tag
  .\run.ps1 plan --fresh                            start over instead of resuming an interrupted plan
  .\run.ps1 apply                                   asks before writing to TotalAI
  .\run.ps1 apply out\mcp-20261203-101500.csv -y    a specific CSV, no prompt
  .\run.ps1 status

Options per command: .\run.ps1 <command> -h   (advanced: --help-all)
Version: .\run.ps1 --version   (changes: CHANGELOG.md)
Credentials: .env next to this script, or $env:ENV_FILE = 'C:\path\to\file' before .\run.ps1 ...
'@
}

function Write-Err([string]$Message) {
    [Console]::Error.WriteLine($Message)
}

# Python: $env:PYTHON, else the py launcher (py -3), python, python3. -> @(exe, args...) or $null
function Find-Python {
    if ($env:PYTHON) { return , @($env:PYTHON) }
    $candidates = if ($OnWindows) { @(@('py', '-3'), @('python'), @('python3')) } else { @(@('python3'), @('python')) }
    foreach ($c in $candidates) {
        if (Get-Command $c[0] -CommandType Application -ErrorAction SilentlyContinue) {
            $pre = @($c | Select-Object -Skip 1)
            # the Windows Store "python" alias is a stub that only opens the Store: it fails this test
            & $c[0] @pre -c 'import sys' 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { return , $c }
        }
    }
    return $null
}

$py = Find-Python
if (-not $py) {
    Write-Err 'ERROR: Python not found - install Python 3.9 or later from https://www.python.org/downloads/ (tick "Add python.exe to PATH"), or set $env:PYTHON'
    exit 1
}
$pyExe = $py[0]
$pyPre = @($py | Select-Object -Skip 1)
& $pyExe @pyPre -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    $found = (& $pyExe @pyPre -V 2>&1 | Out-String).Trim()
    Write-Err "ERROR: Python 3.9 or later is required (found: $found)"
    exit 1
}

# Arguments, as given. An unquoted comma list (--ips 10.0.0.1,10.0.0.2) reaches PowerShell scripts as an array:
# it is joined back with commas, as typed.
$argv = @(foreach ($x in $args) {
    if ($x -is [System.Array]) { (@($x) | ForEach-Object { "$_" }) -join ',' } else { "$x" }
})

$cmd = if ($argv.Count -gt 0) { $argv[0] } else { '' }
$rest = @($argv | Select-Object -Skip 1)
switch -CaseSensitive ($cmd) {
    { $_ -in @('check', 'plan', 'apply', 'status') } { break }
    { $_ -in @('', '-h', '--help', 'help') } { Show-Usage; exit 0 }
    { $_ -in @('-V', '--version', 'version') } { & $pyExe @pyPre $Tool --version; exit $LASTEXITCODE }
    default { Write-Err "ERROR: unknown command '$cmd'"; Show-Usage | ForEach-Object { Write-Err $_ }; exit 2 }
}

# Is the credentials file readable by other users? (run.sh: chmod 600)
function Test-FileShared([string]$Path) {
    try {
        if ($OnWindows) {
            $broad = 'Everyone|\\Users$|Authenticated Users|BUILTIN\\Users'
            foreach ($rule in (Get-Acl -LiteralPath $Path).Access) {
                if ($rule.AccessControlType -eq 'Allow' -and "$($rule.IdentityReference)" -match $broad -and
                    "$($rule.FileSystemRights)" -match 'Read|FullControl|Modify') { return $true }
            }
            return $false
        }
        $mode = (Get-Item -LiteralPath $Path).UnixMode           # PowerShell 7.1+ on Linux / macOS
        return ($mode -and $mode.Substring(4, 6) -ne '------')
    } catch {
        return $false
    }
}

$extra = @()
$wantsHelp = @($rest | Where-Object { $_ -eq '-h' -or $_ -like '--help*' }).Count -gt 0
$hasEnvFile = @($rest | Where-Object { $_ -like '--env-file*' }).Count -gt 0
if (-not $hasEnvFile -and -not $wantsHelp) {
    if (Test-Path -LiteralPath $EnvFile -PathType Leaf) {
        if (Test-FileShared $EnvFile) {
            if ($OnWindows) {
                Write-Err "WARNING: $EnvFile is readable by other users - run: icacls `"$EnvFile`" /inheritance:r /grant:r `"$($env:USERNAME):F`""
            } else {
                Write-Err "WARNING: $EnvFile is readable by other users - run: chmod 600 `"$EnvFile`""
            }
        }
        $extra = @('--env-file', $EnvFile)
    } elseif (-not ("$env:QUALYS_USER$env:QUALYS_USERNAME")) {
        $example = Join-Path $Here '.env.example'
        $target = Join-Path $Here '.env'
        Write-Err 'ERROR: no credentials. Copy .env.example to .env and fill it in:'
        Write-Err "         Copy-Item `"$example`" `"$target`"; notepad `"$target`""
        exit 1
    }
}

# Native stderr (the tool's log) must not become PowerShell errors.
$ErrorActionPreference = 'Continue'
& $pyExe @pyPre $Tool $cmd @extra @rest
exit $LASTEXITCODE
