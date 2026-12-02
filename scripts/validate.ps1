#requires -Version 5.1

# Offline completeness check for the Saptrishi SaaS Framework MVP.
# Does not require Docker and does not install anything.

$ErrorActionPreference = 'Stop'

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$PassCount = 0
$FailCount = 0

function Write-Check {
    param(
        [bool]$Condition,
        [string]$Label,
        [string]$Detail = ''
    )

    $suffix = ''
    if ($Detail -and $Detail.Trim().Length -gt 0) {
        $suffix = ' (' + $Detail.Trim() + ')'
    }

    if ($Condition) {
        $script:PassCount++
        Write-Output ('PASS - ' + $Label + $suffix)
    } else {
        $script:FailCount++
        Write-Output ('FAIL - ' + $Label + $suffix)
    }
}

function Read-Text {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return ''
    }
    return (Get-Content -LiteralPath $Path -Raw)
}

function Get-ComposeFactsFromText {
    param([string]$Text)

    $services = @()
    $inServices = $false

    foreach ($line in ($Text -split '\r?\n')) {
        if ($line -match '^services:\s*$') {
            $inServices = $true
            continue
        }
        if ($inServices -and $line -match '^\S') {
            $inServices = $false
        }
        if ($inServices -and $line -match '^  ([A-Za-z0-9_-]+):\s*$') {
            $services += $Matches[1]
        }
    }

    return [pscustomobject]@{
        services     = @($services)
        ports        = @()
        extra_hosts  = @()
        text         = $Text
        has_version  = [bool]($Text -match '(?m)^\s*version\s*:')
    }
}

Write-Output 'Saptrishi SaaS offline validation'
Write-Output ('Project root: ' + $ProjectRoot)
Write-Output ''

# ---------------------------------------------------------------------------
# Required project files
# ---------------------------------------------------------------------------

$requiredFiles = @(
    'README.md',
    '.gitignore',
    'docs\ARCHITECTURE.md',
    'scripts\validate.ps1',
    'docker-compose.yml',
    'go-gateway\.dockerignore',
    'go-gateway\Dockerfile',
    'go-gateway\go.mod',
    'go-gateway\main.go',
    'go-gateway\static\index.html',
    'rust-guardian\.dockerignore',
    'rust-guardian\Cargo.toml',
    'rust-guardian\Cargo.lock',
    'rust-guardian\Dockerfile',
    'rust-guardian\src\main.rs',
    'python-ai\.dockerignore',
    'python-ai\Dockerfile',
    'python-ai\main.py',
    'python-ai\requirements.txt'
)

foreach ($relativePath in $requiredFiles) {
    $fullPath = Join-Path $ProjectRoot $relativePath
    Write-Check (Test-Path -LiteralPath $fullPath -PathType Leaf) ('Required file exists: ' + $relativePath)
}

Write-Output ''

# ---------------------------------------------------------------------------
# Desktop launchers in both Desktop locations
# ---------------------------------------------------------------------------

$launcherNames = @(
    'Start_Saptrishi_SaaS.bat',
    'Stop_Saptrishi_SaaS.bat'
)

$desktopFolders = @(
    [pscustomobject]@{
        Label = 'USERPROFILE Desktop'
        Path  = (Join-Path $env:USERPROFILE 'Desktop')
    },
    [pscustomobject]@{
        Label = 'Shell Desktop'
        Path  = [Environment]::GetFolderPath('Desktop')
    }
)

foreach ($folder in $desktopFolders) {
    foreach ($launcherName in $launcherNames) {
        $launcherPath = ''
        if (-not [string]::IsNullOrWhiteSpace($folder.Path)) {
            $launcherPath = Join-Path $folder.Path $launcherName
        }
        $exists = ($launcherPath -ne '') -and (Test-Path -LiteralPath $launcherPath -PathType Leaf)
        Write-Check $exists ('Desktop launcher exists: ' + $folder.Label + '\' + $launcherName)
    }
}

Write-Output ''

# ---------------------------------------------------------------------------
# docker-compose.yml parsing and structural checks
# ---------------------------------------------------------------------------

$composePath = Join-Path $ProjectRoot 'docker-compose.yml'
$composeText = Read-Text $composePath

$pyCode = @'
import sys, json
try:
    import yaml,sys
except Exception:
    print('NO_PYYAML')
    sys.exit(3)
try:
    with open(sys.argv[1], 'r', encoding='utf-8') as handle:
        doc = yaml.safe_load(handle)
except Exception as exc:
    print('YAML_ERROR: ' + str(exc))
    sys.exit(4)
if not isinstance(doc, dict):
    print('YAML_ERROR: root is not a mapping')
    sys.exit(4)
services = doc.get('services') or {}
if not isinstance(services, dict):
    services = {}
gateway = services.get('go-gateway') or {}
pythonai = services.get('python-ai') or {}
if not isinstance(gateway, dict):
    gateway = {}
if not isinstance(pythonai, dict):
    pythonai = {}
print(json.dumps({
    'services': list(services.keys()),
    'ports': gateway.get('ports', []),
    'extra_hosts': pythonai.get('extra_hosts', []),
    'has_version': 'version' in doc
}, ensure_ascii=True))
'@

$parseMode = 'None'
$parseDetail = ''
$composeFacts = $null

if (Get-Command py -ErrorAction SilentlyContinue) {
    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $pyOutput = & py -3.11 -c $pyCode $composePath 2>&1
    $pyExitCode = $LASTEXITCODE
    $ErrorActionPreference = $previousErrorActionPreference
    $pyText = ($pyOutput | Out-String).Trim()

    if ($pyText -like '*NO_PYYAML*') {
        $parseMode = 'Text'
        $parseDetail = 'PyYAML not installed; used structural text check'
    } elseif ($pyText -like '*YAML_ERROR*') {
        $parseMode = 'Invalid'
        $parseDetail = $pyText
    } elseif ($pyExitCode -eq 0 -and $pyText.StartsWith('{')) {
        try {
            $composeFacts = $pyText | ConvertFrom-Json
            $parseMode = 'PyYAML'
            $parseDetail = 'py -3.11 with PyYAML'
        } catch {
            $parseMode = 'Text'
            $parseDetail = 'Python JSON output unreadable; used structural text check'
        }
    } else {
        $parseMode = 'Text'
        $parseDetail = 'py -3.11 unavailable or failed; used structural text check'
    }
} else {
    $parseMode = 'Text'
    $parseDetail = 'py launcher not found; used structural text check'
}

if ($parseMode -eq 'Text') {
    $composeFacts = Get-ComposeFactsFromText $composeText
}

Write-Check (($parseMode -eq 'PyYAML') -or ($parseMode -eq 'Text')) 'Compose file parsed or structurally inspected' $parseDetail

$serviceNames = @()
if ($null -ne $composeFacts) {
    $serviceNames = @($composeFacts.services)
}

foreach ($serviceName in @('go-gateway', 'rust-guardian', 'python-ai')) {
    Write-Check ($serviceNames -contains $serviceName) ('Compose service present: ' + $serviceName)
}

$portMappingOk = $false
if ($parseMode -eq 'PyYAML') {
    $ports = @($composeFacts.ports)
    foreach ($portEntry in $ports) {
        if ([string]$portEntry -like '*8000:8000*') {
            $portMappingOk = $true
            break
        }
    }
} else {
    $portMappingOk = ($composeText -match '8000:8000')
}
Write-Check $portMappingOk 'Compose publishes host port 8000:8000'

$extraHostsOk = $false
if ($parseMode -eq 'PyYAML') {
    $extraHosts = @($composeFacts.extra_hosts)
    foreach ($hostEntry in $extraHosts) {
        if ([string]$hostEntry -like '*host.docker.internal:host-gateway*') {
            $extraHostsOk = $true
            break
        }
    }
} else {
    $extraHostsOk = ($composeText -match 'host\.docker\.internal:host-gateway')
}
Write-Check $extraHostsOk 'Compose maps host.docker.internal:host-gateway'

$versionKeyOk = $false
if ($parseMode -eq 'PyYAML') {
    $versionKeyOk = ($composeFacts.has_version -eq $false)
} else {
    $versionKeyOk = -not ($composeText -match '(?m)^\s*version\s*:')
}
Write-Check $versionKeyOk 'Compose has no obsolete version key'

Write-Output ''

# ---------------------------------------------------------------------------
# Dependency declarations and dashboard labels
# ---------------------------------------------------------------------------

$cargoText = Read-Text (Join-Path $ProjectRoot 'rust-guardian\Cargo.toml')
foreach ($dependency in @('axum', 'tokio', 'serde')) {
    $pattern = '(?m)^\s*' + [regex]::Escape($dependency) + '\s*='
    Write-Check ($cargoText -match $pattern) ('Rust Cargo.toml dependency: ' + $dependency)
}

$requirementsText = Read-Text (Join-Path $ProjectRoot 'python-ai\requirements.txt')
foreach ($dependency in @('fastapi', 'uvicorn', 'requests', 'fpdf2')) {
    $pattern = '(?m)^\s*' + [regex]::Escape($dependency) + '\b'
    Write-Check ($requirementsText -match $pattern) ('Python requirements.txt dependency: ' + $dependency)
}

$goModPath = Join-Path $ProjectRoot 'go-gateway\go.mod'
Write-Check (Test-Path -LiteralPath $goModPath -PathType Leaf) 'Go go.mod exists'

$indexText = Read-Text (Join-Path $ProjectRoot 'go-gateway\static\index.html')
foreach ($label in @('Run Evidence-First Audit', 'Download Verified PDF Report')) {
    Write-Check $indexText.Contains($label) ('Dashboard label present: ' + $label)
}

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

Write-Output ''
Write-Output ('Summary: PASS=' + $PassCount + ' FAIL=' + $FailCount)
if ($FailCount -gt 0) {
    Write-Output 'RESULT: FAIL'
    exit 1
}
Write-Output 'RESULT: PASS'
exit 0
