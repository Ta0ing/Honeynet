[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
  [Parameter(Mandatory = $true, ParameterSetName = 'Install')][string]$Server,
  [Parameter(Mandatory = $true, ParameterSetName = 'Install')][string]$AgentURL,
  [Parameter(Mandatory = $true, ParameterSetName = 'Install')][string]$CASHA256,
  [Parameter(Mandatory = $true, ParameterSetName = 'Install')][string]$NodeID,
  [Parameter(Mandatory = $true, ParameterSetName = 'Install')][string]$Token,
  [Parameter(ParameterSetName = 'Install')][ValidateSet('full', 'edge_lite', 'sandbox')][string]$Role = 'full',
  [Parameter(ParameterSetName = 'Install')][switch]$NoStart,
  [Parameter(Mandatory = $true, ParameterSetName = 'Validate')][switch]$ValidateOnly,
  [Parameter(ParameterSetName = 'Validate')][ValidateSet('full', 'edge_lite', 'sandbox')][string]$ValidateRole = 'full'
)

$ErrorActionPreference = "Stop"
function Remove-HoneynetAgentService {
  & sc.exe query HoneynetAgent 2>$null | Out-Null
  if ($LASTEXITCODE -ne 0) { return }
  & sc.exe stop HoneynetAgent 2>$null | Out-Null
  & sc.exe delete HoneynetAgent 2>$null | Out-Null
  for ($i = 0; $i -lt 20; $i++) {
    & sc.exe query HoneynetAgent 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { return }
    Start-Sleep -Milliseconds 250
  }
  throw "Timed out deleting HoneynetAgent"
}

$effectiveRole = if ($PSCmdlet.ParameterSetName -eq 'Validate') { $ValidateRole } else { $Role }
$packageRoot = Split-Path -Parent $PSScriptRoot
$sourceBin = Join-Path $packageRoot "bin\honeynet-agent.exe"
$sourceTemplates = Join-Path $packageRoot "templates\web\services"
$requiredFiles = @($sourceBin)
if ($effectiveRole -ne 'edge_lite') {
  $requiredFiles += (Join-Path $sourceTemplates "config.json")
}
foreach ($required in $requiredFiles) {
  if (-not (Test-Path $required -PathType Leaf)) { throw "Incomplete Agent package: missing $required" }
}

if ($env:ProgramData) {
  $serverData = Join-Path $env:ProgramData "Honeynet"
  if ((Test-Path -LiteralPath (Join-Path $serverData 'server.yaml')) -or
      (Test-Path -LiteralPath (Join-Path $serverData 'builtin-agent.json'))) {
    throw 'Honeynet Server host detected. Use the Server installer to manage the built-in Agent.'
  }
}
if ($PSCmdlet.ParameterSetName -eq 'Validate') {
  Write-Output 'Windows Agent package validated'
  return
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Run this installer from an Administrator PowerShell."
}

$prefix = Join-Path $env:ProgramFiles "HoneynetAgent"
$dataDir = Join-Path $env:ProgramData "HoneynetAgent"
$bin = Join-Path $prefix "honeynet-agent.exe"
$config = Join-Path $dataDir "agent.json"
$stateDir = Join-Path $dataDir "state"
$templateBase = Join-Path $prefix "templates\web"
$templateRoot = Join-Path $templateBase "services"

Remove-HoneynetAgentService
if ($effectiveRole -eq 'edge_lite') {
  New-Item -ItemType Directory -Force -Path $prefix, $dataDir, $stateDir | Out-Null
} else {
  New-Item -ItemType Directory -Force -Path $prefix, $dataDir, $stateDir, $templateBase | Out-Null
}
Copy-Item -Force $sourceBin $bin
if ($effectiveRole -eq 'edge_lite') {
  # edge_lite performs pure L4 projection with zero local protocol pots or web packs.
  & $bin --config $config --server $Server --agent-url $AgentURL --ca-sha256 $CASHA256 --node-id $NodeID --registration-token $Token --role $effectiveRole --force-enroll --state-dir $stateDir --init-only
} else {
  if (Test-Path $templateRoot) { Remove-Item -Recurse -Force $templateRoot }
  Copy-Item -Recurse -Force $sourceTemplates $templateRoot
  & $bin --config $config --server $Server --agent-url $AgentURL --ca-sha256 $CASHA256 --node-id $NodeID --registration-token $Token --role $effectiveRole --force-enroll --state-dir $stateDir --template-root $templateRoot --init-only
}
if ($LASTEXITCODE -ne 0) { throw "Failed to initialize Honeynet Agent" }
& $bin --config $config --enroll-only
if ($LASTEXITCODE -ne 0) { throw "Failed to enroll Honeynet Agent with the IPv4/IPv6 gateway" }

$command = '"' + $bin + '" --config "' + $config + '"'
& sc.exe create HoneynetAgent binPath= $command start= auto DisplayName= "Honeynet Agent" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Failed to register HoneynetAgent" }
& sc.exe failure HoneynetAgent reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Failed to configure HoneynetAgent recovery" }
if (-not $NoStart) {
  & sc.exe start HoneynetAgent | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "Failed to start HoneynetAgent" }
}

Write-Host "Honeynet Agent installed for node $NodeID (role=$effectiveRole)"
Write-Host "Status: Get-Service HoneynetAgent"
