# Run without elevation. Real packages can also be checked with -ValidateOnly.
$ErrorActionPreference = 'Stop'
$work = Join-Path ([IO.Path]::GetTempPath()) ("honeynet-check-" + [Guid]::NewGuid())
$oldData = $env:ProgramData
$oldFiles = $env:ProgramFiles
$oldName = $env:COMPUTERNAME

function Assert-Rejected([scriptblock]$Action, [string]$Expected) {
  try { & $Action | Out-Null } catch {
    if ($_.Exception.Message -like $Expected) { return }
    throw
  }
  throw "Expected validation failure: $Expected"
}

try {
  $env:ProgramData = Join-Path $work 'Program Data'
  $env:ProgramFiles = Join-Path $work 'Program Files'
  $env:COMPUTERNAME = 'local.test'
  $package = Join-Path $work 'local package'
  foreach ($dir in 'scripts','bin','web/dist','rules/builtin','templates/web/services') {
    New-Item -ItemType Directory -Force -Path (Join-Path $package $dir) | Out-Null
  }
  foreach ($file in 'bin/honeynet-server.exe','bin/honeynet-agent.exe','web/dist/index.html','templates/web/services/config.json') {
    New-Item -ItemType File -Path (Join-Path $package $file) | Out-Null
  }
  Copy-Item -Path (Join-Path $PSScriptRoot 'install-*.ps1') -Destination (Join-Path $package 'scripts')
  $server = Join-Path $package 'scripts/install-server.ps1'
  $agent = Join-Path $package 'scripts/install-agent.ps1'
  $params = @{ ValidateOnly = $true; PublicURL = ''; AgentPublicURL = ''; IPIPDBPath = ''; NoConsoleTLS = $true }
  & $agent -ValidateOnly | Out-Null
  $plan = & $server @params
  if (-not $plan.FirstInstall -or -not $plan.BuiltinAgent -or $plan.ConsoleProbeURL -ne 'http://127.0.0.1:8080' -or $plan.AgentProbeURL -ne 'https://127.0.0.1:8443') {
    throw 'Unexpected first installation plan'
  }
  if ($plan.SeedLocalOnly -ne $false -or -not (& $server @params -LocalBuiltin).SeedLocalOnly) {
    throw 'Local-only seeding must be opt-in on first installation'
  }
  $exampleDB = Join-Path $package 'geoip/ipip.ipdb'
  New-Item -ItemType Directory -Path (Split-Path $exampleDB) | Out-Null
  Set-Content -LiteralPath $exampleDB -Value 'package example'
  if ((& $server @params).IPIPCopySource -ne $exampleDB) { throw 'Missing first-install IPIP seed' }
  Assert-Rejected { & $server @params -Listen '2001:db8::1:8080' } '*bracket IPv6*'
  Assert-Rejected { & $server @params -AgentListen ':65536' } '*between 1 and 65535*'
  Assert-Rejected { & $server @params -ConsoleTLS } '*cannot be used together*'
  $standalone = Join-Path $env:ProgramData 'HoneynetAgent/agent.json'
  New-Item -ItemType Directory -Force -Path (Split-Path $standalone) | Out-Null
  New-Item -ItemType File -Path $standalone | Out-Null
  Assert-Rejected { & $server @params } '*standalone Agent detected*'
  if ((& $server @params -ServerOnly).BuiltinAgent) { throw 'ServerOnly would replace the standalone Agent' }
  Remove-Item -LiteralPath $standalone

  $config = Join-Path $env:ProgramData 'Honeynet/server.yaml'
  New-Item -ItemType Directory -Force -Path (Split-Path $config) | Out-Null
  @'
server:
  addr: "[::]:8444" # custom dual-stack listener
  public_url: 'https://console.test:8444'
  tls_enabled: true
agent:
  addr: '127.0.0.1:9443'
  public_url: 'https://agent.test:9443'
ai:
  enabled: false
'@ | Set-Content -LiteralPath $config
  $before = (Get-FileHash $config).Hash
  $localDB = Join-Path $env:ProgramData 'Honeynet/ipip.ipdb'
  Set-Content -LiteralPath $localDB -Value 'managed database'
  $localHash = (Get-FileHash $localDB).Hash
  if ((& $server @params).IPIPCopySource) { throw 'Upgrade would overwrite the existing IPIP database' }
  $replaceParams = $params.Clone()
  $replaceParams.IPIPDBPath = $exampleDB
  if ((& $server @replaceParams).IPIPCopySource -ne $exampleDB) { throw 'Explicit IPIP replacement ignored' }
  $replaceParams.IPIPDBPath = Join-Path $package 'missing.ipdb'
  Assert-Rejected { & $server @replaceParams } '*IPIP database does not exist*'
  if ((Get-FileHash $localDB).Hash -ne $localHash) { throw 'IPIP validation modified the existing database' }
  $plan = & $server @params -Listen ':8000' -AgentListen ':8001'
  if ($plan.FirstInstall -or $plan.ConsoleProbeURL -ne 'https://[::1]:8444' -or $plan.AgentProbeURL -ne 'https://127.0.0.1:9443' -or $plan.PublicURL -ne 'https://console.test:8444' -or $plan.AgentPublicURL -ne 'https://agent.test:9443') {
    throw 'Upgrade probes must follow the preserved server.yaml'
  }
  if ((& $server @params -LocalBuiltin).SeedLocalOnly -or $before -ne (Get-FileHash $config).Hash) {
    throw 'LocalBuiltin altered an existing configuration'
  }
  Add-Content -LiteralPath $config -Value @('builtin_agent:', '  seed_local_only: true')
  $before = (Get-FileHash $config).Hash
  if (-not (& $server @params).SeedLocalOnly) { throw 'Existing local-only setting was lost' }
  Assert-Rejected { & $agent -ValidateOnly } '*Server host detected*'

  Remove-Item -LiteralPath (Join-Path $package 'templates/web/services/config.json')
  Assert-Rejected { & $agent -ValidateOnly } '*Incomplete Agent package*'
  Assert-Rejected { & $server @params } '*Incomplete built-in Agent package*'
  New-Item -ItemType File -Path (Join-Path $package 'SERVER_ONLY') | Out-Null
  if ((& $server @params).BuiltinAgent) { throw 'SERVER_ONLY marker ignored' }
  if ((Test-Path $env:ProgramFiles) -or $before -ne (Get-FileHash $config).Hash) { throw 'Validation modified installation files' }
  Write-Output 'Windows installer preflight passed (no SCM or network operations)'
} finally {
  $env:ProgramData = $oldData
  $env:ProgramFiles = $oldFiles
  $env:COMPUTERNAME = $oldName
  if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}
