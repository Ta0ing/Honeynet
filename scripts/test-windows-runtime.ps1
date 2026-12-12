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
    'agentupdate'     = '^(TestWindowsUpdateHelperTempFiles|TestSignerPersistsAndRejectsTampering)$'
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
    # Compile the actual service adapter with a disposable, loopback-only callback.
    $probe = Join-Path $work 'probe'
    New-Item -ItemType Directory -Force -Path (Join-Path $probe 'internal/platformservice') | Out-Null
    Copy-Item -Path go.mod,go.sum -Destination $probe
    Copy-Item -Path internal/platformservice/service_windows.go -Destination (Join-Path $probe 'internal/platformservice')
    @'
package main

import (
    "context"
    "net/http"
    "os"
    "time"

    "github.com/honeynet/honeynet/internal/platformservice"
)

func main() {
    name := os.Args[1]
    if platformservice.Run(name, func(ctx context.Context) error {
        ctx, cancel := context.WithTimeout(ctx, time.Minute)
        defer cancel()
        server := &http.Server{
            Addr: "127.0.0.1:" + os.Args[2], ReadHeaderTimeout: time.Second,
            Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(name)) }),
        }
        go func() { <-ctx.Done(); server.Close() }()
        if err := server.ListenAndServe(); err != http.ErrServerClosed {
            return err
        }
        return nil
    }) != nil {
        os.Exit(1)
    }
}
'@ | Set-Content -LiteralPath (Join-Path $probe 'main.go') -Encoding utf8NoBOM
    $probeExe = Join-Path $probe 'check.exe'
    & go build -C $probe -mod=readonly -trimpath -buildvcs=false -o $probeExe .
    Assert-Success 'build SCM probe'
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

  $name = 'HoneynetCheck' + [Guid]::NewGuid().ToString('N')
  $reserved = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
  $reserved.Start()
  try { $port = $reserved.LocalEndpoint.Port } finally { $reserved.Stop() }
  $command = '"{0}" {1} {2}' -f $probeExe, $name, $port
  $timeout = [TimeSpan]::FromSeconds(15)
  & icacls.exe $probe /grant:r '*S-1-5-19:(OI)(CI)RX' | Out-Null
  Assert-Success 'grant LocalService read and execute on the probe'
  & sc.exe create $name binPath= $command type= own start= demand obj= 'NT AUTHORITY\LocalService'
  Assert-Success 'create temporary service'
  $service = $null
  try {
    $service = Get-Service -Name $name
    $service.Start()
    $service.WaitForStatus('Running', $timeout)
    # The adapter can report Running just before the callback opens its socket.
    $uri = "http://127.0.0.1:$port/"
    $response = $null
    for ($i = 0; $i -lt 10; $i++) {
      try {
        $response = Invoke-RestMethod -Uri $uri -NoProxy -MaximumRedirection 0 -TimeoutSec 2
        break
      } catch [Net.Http.HttpRequestException] { Start-Sleep -Milliseconds 200 }
    }
    if ($response -cne $name) { throw 'SCM loopback response mismatch' }
    $service.Stop()
    $service.WaitForStatus('Stopped', $timeout)
    $stopped = Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'"
    if ($stopped.ExitCode -ne 0 -or $stopped.ProcessId -ne 0) { throw 'Service did not stop cleanly' }
  } finally {
    try {
      if ($service) {
        $service.Refresh()
        if ($service.CanStop) {
          $service.Stop()
          $service.WaitForStatus('Stopped', $timeout)
        }
      }
    } finally {
      if ($service) { $service.Dispose() }
      & sc.exe delete $name
      Assert-Success 'delete temporary service'
      if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'Temporary service still registered' }
    }
  }
  Write-Output "Windows/$Arch SCM start, loopback response, stop and removal passed."
} finally {
  $env:GOOS, $env:GOARCH, $env:CGO_ENABLED = $oldOS, $oldArch, $oldCGO
  Pop-Location
  if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}
