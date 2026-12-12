# Native mode needs Windows. -CompileOnly is safe on a non-Windows build host.
param(
  [ValidateSet('amd64', '386')][string]$Arch = 'amd64',
  [switch]$CompileOnly,
  [switch]$HostedServiceCheck
)

$ErrorActionPreference = 'Stop'
if ($HostedServiceCheck -and ($CompileOnly -or -not $IsWindows -or
    $env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:RUNNER_OS -ne 'Windows' -or -not $env:RUNNER_TEMP)) {
  throw 'SCM checks require an ephemeral GitHub-hosted Windows runner.'
}
if (-not $CompileOnly -and [Environment]::OSVersion.Platform -ne 'Win32NT') {
  throw 'Use -CompileOnly for cross compilation outside Windows.'
}

function Assert-Success([string]$Step) {
  if ($LASTEXITCODE -ne 0) { throw "$Step failed (exit $LASTEXITCODE)" }
}

& (Join-Path $PSScriptRoot 'test-windows-installers.ps1')
$tempRoot = if ($HostedServiceCheck) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$work = Join-Path $tempRoot ("Honeynet runtime " + [Guid]::NewGuid())
$oldOS, $oldArch, $oldCGO = $env:GOOS, $env:GOARCH, $env:CGO_ENABLED
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
  New-Item -ItemType Directory -Path $work | Out-Null
  $env:GOOS, $env:GOARCH, $env:CGO_ENABLED = 'windows', $Arch, '0'
  $version = '0.0.0-windows-check'
  foreach ($component in 'server', 'agent') {
    $exe = Join-Path $work "$component.exe"
    & go build -mod=readonly -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$version" -o $exe "./cmd/$component"
    Assert-Success "build $component"
    if (-not $CompileOnly) {
      $actual = & $exe --version
      Assert-Success "read $component version"
      if ($actual -ne $version) { throw "Unexpected $component version" }
    }
  }
  $cases = [ordered]@{
    'platformservice' = '^TestWindowsServiceLifecycle$'
    'agentupdate'     = '^(TestWindowsUpdateHelperTempFiles|TestWindowsLockedTarget|TestSignerPersistsAndRejectsTampering)$'
    'agent/client'    = '^TestUploadReplay.*$'
  }
  foreach ($package in $cases.Keys) {
    if ($CompileOnly) {
      $test = Join-Path $work (($package -replace '/', '-') + '.test.exe')
      & go test -mod=readonly -trimpath -buildvcs=false -c -o $test "./internal/$package"
      Assert-Success "compile $package tests"
      continue
    }
    # Let Go pass its own test flags and set each package's working directory.
    $pattern = $cases[$package]
    $output = & go test -mod=readonly -trimpath -buildvcs=false -count=1 -timeout 60s -v -run $pattern "./internal/$package"
    $exitCode = $LASTEXITCODE
    $output | Write-Output
    if ($exitCode -ne 0) {
      $failed = [regex]::Match(($output -join "`n"), '--- FAIL: (Test\w+)').Groups[1].Value
      throw "run $package $failed failed (exit $exitCode)"
    }
    if (-not ($output -match '^--- PASS: Test')) { throw "No $package tests ran" }
  }
  if ($CompileOnly -or $HostedServiceCheck) {
    # Identical application source, separately linked candidate versions.
    $versions = @{ 'candidate' = '0.0.1-windows-check'; 'unready' = '0.0.2-windows-check' }
    foreach ($name in $versions.Keys) {
      $exe = Join-Path $work "$name.exe"
      & go build -mod=readonly -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$($versions[$name])" -o $exe ./cmd/agent
      Assert-Success "build $name Agent"
    }
  }
  if ($CompileOnly) {
    Write-Output "Cross-compiled Windows/$Arch binaries and tests. Native execution skipped."
    return
  }

  # init-only exits before enrollment. All paths and test identities are local.
  $config = Join-Path $work 'agent.json'
  $state = Join-Path $work 'agent state'
  & (Join-Path $work 'agent.exe') --config $config --state-dir $state --node-id 'check-local' --init-only `
    --server 'http://127.0.0.1:8080' --agent-url 'https://[::1]:8443' --ca-sha256 ('0' * 64)
  Assert-Success 'initialize temporary Agent config'
  $saved = Get-Content -LiteralPath $config -Raw | ConvertFrom-Json
  if ($saved.node_id -ne 'check-local' -or $saved.agent_url -ne 'https://[::1]:8443' -or $saved.state_dir -ne $state) {
    throw 'Agent configuration did not round-trip'
  }
  Write-Output "Native Windows/$Arch checks passed without Agent enrollment."
  if (-not $HostedServiceCheck) { return }

  # Give LocalService access only to the disposable install, never the PKI
  # or reference images. The Go test owns SCM creation and teardown.
  $install = Join-Path $work 'Agent install'
  New-Item -ItemType Directory -Path $install | Out-Null
  & icacls.exe $install /grant:r '*S-1-5-19:(OI)(CI)M' | Out-Null
  Assert-Success 'grant LocalService modify on the temporary installation'
  $oldTest = $env:HONEYNET_WINDOWS_SERVICE_TEST
  try {
    $env:HONEYNET_WINDOWS_SERVICE_TEST = $work
    $result = & go test -mod=readonly -trimpath -buildvcs=false -count=1 -timeout 8m -v -run '^TestWindowsHostedAgentUpgrade$' ./internal/agentupdate
    $exitCode = $LASTEXITCODE
    $result | Write-Output
    if ($exitCode -ne 0) { throw "run signed Agent upgrade failed (exit $exitCode)" }
    if (-not ($result -match '^--- PASS: TestWindowsHostedAgentUpgrade ')) { throw 'Hosted Agent upgrade did not run' }
  } finally {
    $env:HONEYNET_WINDOWS_SERVICE_TEST = $oldTest
  }
  Write-Output "Windows/$Arch Agent SCM upgrade, business readiness, watchdog rollback and removal passed."
} finally {
  $env:GOOS, $env:GOARCH, $env:CGO_ENABLED = $oldOS, $oldArch, $oldCGO
  Pop-Location
  if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}
