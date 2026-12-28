param(
  [string]$DatabaseDSN = $env:HONEYPOT_DATABASE_DSN,
  [string]$PublicURL = $env:HONEYPOT_PUBLIC_URL,
  [string]$Listen = ":8080",
  [switch]$ConsoleTLS,
  [switch]$NoConsoleTLS,
  [string]$AgentListen = ":8443",
  [string]$AgentPublicURL = $env:HONEYPOT_AGENT_PUBLIC_URL,
  [string]$AdminUser = $(if ($env:HONEYPOT_ADMIN_USERNAME) { $env:HONEYPOT_ADMIN_USERNAME } else { "admin" }),
  [string]$AdminPassword = $env:HONEYPOT_ADMIN_PASSWORD,
  [string]$JWTSecret = $env:HONEYPOT_JWT_SECRET,
  [string]$BuiltinToken = $env:HONEYPOT_BUILTIN_AGENT_TOKEN,
  [string]$IPIPDBPath = $env:HONEYPOT_IPIP_DB_PATH,
  [string]$IPIPLanguage = $(if ($env:HONEYPOT_IPIP_LANGUAGE) { $env:HONEYPOT_IPIP_LANGUAGE } else { "CN" }),
  [bool]$ThreatIntelEnabled = $(if ($env:HONEYPOT_THREAT_INTEL_ENABLED) { $env:HONEYPOT_THREAT_INTEL_ENABLED -in @('1','true','yes','on') } else { $false }),
  [string]$ThreatIntelDBPath = $(if ($env:HONEYPOT_THREAT_INTEL_DB_PATH) { $env:HONEYPOT_THREAT_INTEL_DB_PATH } else { "$env:ProgramData\Honeynet\threat-intelligence.db" }),
  [string]$ThreatIntelDownloadURL = $env:HONEYPOT_THREAT_INTEL_DOWNLOAD_URL,
  [string]$ThreatIntelUpdateInterval = $(if ($env:HONEYPOT_THREAT_INTEL_UPDATE_INTERVAL) { $env:HONEYPOT_THREAT_INTEL_UPDATE_INTERVAL } else { "24h" }),
  [switch]$ServerOnly,
  [switch]$SkipBuiltinAgent,
  [switch]$LocalBuiltin,
  [switch]$NoStart,
  [switch]$ValidateOnly
)

$ErrorActionPreference = "Stop"
if ($ServerOnly) { $SkipBuiltinAgent = $true }
if ($ConsoleTLS -and $NoConsoleTLS) { throw 'ConsoleTLS and NoConsoleTLS cannot be used together.' }
$consoleTLSEnabled = $ConsoleTLS.IsPresent
if ($NoConsoleTLS) {
  $consoleTLSEnabled = $false
} elseif (-not $ConsoleTLS -and $env:HONEYPOT_TLS_ENABLED) {
  switch ($env:HONEYPOT_TLS_ENABLED.Trim().ToLowerInvariant()) {
    { $_ -in @('1', 'true', 'yes', 'on') } { $consoleTLSEnabled = $true; break }
    { $_ -in @('0', 'false', 'no', 'off') } { $consoleTLSEnabled = $false; break }
    default { throw 'HONEYPOT_TLS_ENABLED must be true or false.' }
  }
}
function ConvertFrom-HoneynetListenAddress([string]$Value, [string]$Name) {
  $hostName = ""
  $portText = ""
  if ($Value -match '^:(\d+)$') {
    $portText = $Matches[1]
  } elseif ($Value -match '^\[([^\]]+)\]:(\d+)$') {
    $hostName, $portText = $Matches[1], $Matches[2]
  } elseif ($Value -match '^([^:]+):(\d+)$') {
    $hostName, $portText = $Matches[1], $Matches[2]
  } else {
    throw "$Name must use host:PORT syntax; bracket IPv6, for example [::]:8080"
  }
  $port = [int]$portText
  if ($port -lt 1 -or $port -gt 65535) { throw "$Name port must be between 1 and 65535" }
  return [PSCustomObject]@{ Host = $hostName; Port = $port }
}

function Get-HoneynetProbeHost([string]$HostName) {
  if (-not $HostName -or $HostName -eq '0.0.0.0') { return '127.0.0.1' }
  if ($HostName -eq '::') { return '::1' }
  return $HostName
}

function Format-HoneynetURLHost([string]$HostName) {
  if ($HostName.Contains(':')) { return "[$HostName]" }
  return $HostName
}

function New-RandomHex {
  $bytes = New-Object byte[] 32
  $random = [Security.Cryptography.RandomNumberGenerator]::Create()
  try { $random.GetBytes($bytes) } finally { $random.Dispose() }
  return ([BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
}

function ConvertTo-YAMLQuoted([string]$Value) {
  return "'" + $Value.Replace("'", "''") + "'"
}

# Only read installer-owned settings used by probes and the read-only plan.
function Get-HoneynetInstallSettings([string]$Path) {
  $section = ''
  $values = @{}
  foreach ($line in Get-Content -LiteralPath $Path) {
    if ($line -match '^\s*#') { continue }
    if ($line -match '^\S') {
      $section = if ($line -match '^(server|agent|builtin_agent|database|vault)\s*:\s*(?:#.*)?$') { $Matches[1] } else { '' }
    } elseif ($section -and $line -match '^\s+(addr|public_url|tls_enabled|seed_local_only|dsn|dir)\s*:\s*(.*)$') {
      $key = "$section.$($Matches[1])"
      $value = $Matches[2] -replace '\s+#.*$', ''
      $values[$key] = $value.Trim().Trim([char[]]@([char]39, [char]34))
    }
  }
  return $values
}

function ConvertFrom-HoneynetMySQLDSN([string]$DSN) {
  if (-not $DSN) { throw 'Database DSN is empty.' }
  $base = $DSN.Split('?', 2)[0]
  $slash = $base.IndexOf('/')
  if ($slash -le 0 -or $slash -ge $base.Length - 1) { throw 'Database DSN must include /database.' }
  $dbName = $base.Substring($slash + 1)
  $head = $base.Substring(0, $slash)
  $at = $head.LastIndexOf('@')
  if ($at -le 0) { throw 'Database DSN must include credentials and host.' }
  $creds = $head.Substring(0, $at)
  $addr = $head.Substring($at + 1)
  $colon = $creds.IndexOf(':')
  if ($colon -ge 0) {
    $user = $creds.Substring(0, $colon)
    $pass = $creds.Substring($colon + 1)
  } else {
    $user = $creds
    $pass = ''
  }
  if ($addr -notmatch '^tcp\((.+)\)$') {
    throw 'Windows pre-upgrade DSN parser supports tcp(...) addresses only.'
  }
  $inner = $Matches[1]
  $dbHost = ''
  $dbPort = ''
  if ($inner -match '^\[([^\]]+)\](?::(\d+))?$') {
    $dbHost = $Matches[1]
    $dbPort = $Matches[2]
  } elseif ($inner -match '^([^:]+)(?::(\d+))?$') {
    $dbHost = $Matches[1]
    $dbPort = $Matches[2]
  } else {
    throw 'Invalid tcp(...) endpoint in database DSN.'
  }
  return [PSCustomObject]@{ User = $user; Password = $pass; Host = $dbHost; Port = $dbPort; Database = $dbName }
}

function Test-HoneynetReleaseChecksums([string]$PackageRoot, [string]$ChecksumsPath) {
  if (-not (Test-Path -LiteralPath $ChecksumsPath -PathType Leaf)) { return }
  $rootFull = [IO.Path]::GetFullPath($PackageRoot).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
  foreach ($line in Get-Content -LiteralPath $ChecksumsPath) {
    if (-not $line.Trim()) { continue }
    if ($line -notmatch '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
      throw "Malformed entry in SHA256SUMS: $line"
    }
    $expected = $Matches[1].ToLowerInvariant()
    $rel = $Matches[2].Trim().Replace('/', [IO.Path]::DirectorySeparatorChar)
    if ([IO.Path]::IsPathRooted($rel) -or $rel.Contains('..') -or $rel.Contains(':')) {
      throw "Unsafe path in SHA256SUMS: $($Matches[2])"
    }
    $target = [IO.Path]::GetFullPath((Join-Path $PackageRoot $rel))
    if (-not $target.StartsWith($rootFull, [StringComparison]::OrdinalIgnoreCase)) {
      throw "Path escapes package root in SHA256SUMS: $($Matches[2])"
    }
    if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
      throw "Missing file listed in SHA256SUMS: $($Matches[2])"
    }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
      throw "SHA256SUMS checksum mismatch for $($Matches[2])"
    }
  }
}

function Protect-HoneynetFile([string]$Path) {
  & icacls.exe $Path /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "Failed to protect $Path" }
}

function Write-HoneynetInstallState([string]$Path, [string]$InstalledVersion, [string]$ReleaseSHA, [string]$LastSnapshot, [hashtable]$Phases) {
  $parent = Split-Path -Parent $Path
  if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
  }
  $state = [ordered]@{
    schema_version       = 1
    updated_at           = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
    installed_version    = $InstalledVersion
    release_sha          = $ReleaseSHA
    last_backup_snapshot = $LastSnapshot
    phases               = [ordered]@{
      'verify-archive'     = $Phases['verify-archive']
      'preflight'          = $Phases['preflight']
      'pre-upgrade-check'  = $Phases['pre-upgrade-check']
      'pre-upgrade-backup' = $Phases['pre-upgrade-backup']
      'clickhouse-runtime' = $Phases['clickhouse-runtime']
      'stage-files'        = $Phases['stage-files']
      'converge-services'  = $Phases['converge-services']
      'post-boot-verify'   = $Phases['post-boot-verify']
    }
  }
  $tmp = "$Path.tmp.$([Guid]::NewGuid().ToString('N'))"
  try {
    $json = $state | ConvertTo-Json -Depth 4
    [IO.File]::WriteAllText($tmp, $json + "`n", (New-Object Text.UTF8Encoding($false)))
    Protect-HoneynetFile $tmp
    Move-Item -Force -LiteralPath $tmp -Destination $Path
  } finally {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -Force -LiteralPath $tmp -ErrorAction SilentlyContinue }
  }
}

function Invoke-HoneynetPreUpgradeCheck([string]$DSN) {
  $mysql = Get-Command mysql.exe -ErrorAction SilentlyContinue
  if (-not $mysql) {
    throw 'Pre-upgrade migration check requires mysql.exe on PATH; aborting upgrade before stopping services.'
  }
  $conn = ConvertFrom-HoneynetMySQLDSN $DSN
  $mysqlArgs = @('--batch', '--skip-column-names', '-h', $conn.Host, '-u', $conn.User)
  if ($conn.Port) { $mysqlArgs += @('-P', $conn.Port) }
  $mysqlArgs += $conn.Database
  $sql = @'
SET SESSION lock_wait_timeout=5, MAX_EXECUTION_TIME=30000;
START TRANSACTION READ ONLY;
SELECT IF(COUNT(*)=0 OR (COUNT(*)=2 AND SUM(
    ((seq_in_index=1 AND column_name='ts') OR (seq_in_index=2 AND column_name='event_id'))
    AND sub_part IS NULL AND index_type='BTREE' AND is_visible='YES' AND collation='A' AND non_unique=1
  )=2),'OK','BLOCK'),'idx_event_time',COUNT(*)
  FROM information_schema.statistics
  WHERE table_schema=DATABASE() AND table_name='events' AND index_name='idx_event_time';
SELECT IF(COUNT(*)=0,'OK','BLOCK'),'invalid_events',COUNT(*) FROM events
  WHERE COALESCE(TRIM(event_id),'')='' OR COALESCE(TRIM(node_id),'')='' OR COALESCE(TRIM(event_type),'')=''
    OR ts IS NULL OR created_at IS NULL OR YEAR(ts)=0 OR YEAR(created_at)=0
    OR src_port NOT BETWEEN 0 AND 65535 OR dst_port NOT BETWEEN 0 AND 65535;
SELECT IF(COUNT(*)=0,'OK','BLOCK'),'invalid_checkpoints',COUNT(*) FROM event_migration_checkpoints c
  WHERE c.name='legacy-mysql-events-to-clickhouse-v1' AND (
    c.status<>'completed' OR c.completed_at IS NULL OR COALESCE(c.last_error,'')<>'' OR
    (c.last_created_at IS NULL)<>(COALESCE(c.last_event_id,'')='') OR
    (c.last_created_at IS NOT NULL AND NOT EXISTS (SELECT 1 FROM events e
      WHERE e.event_id=c.last_event_id AND e.created_at=c.last_created_at)) OR
    c.migrated_events<>(SELECT COUNT(*) FROM events e
      WHERE (e.created_at,e.event_id)<=(c.last_created_at,c.last_event_id)));
ROLLBACK;
'@
  $oldPwd = $env:MYSQL_PWD
  try {
    if ($conn.Password) { $env:MYSQL_PWD = $conn.Password } else { Remove-Item Env:MYSQL_PWD -ErrorAction SilentlyContinue }
    $output = $sql | & $mysql.Source @mysqlArgs
    if ($LASTEXITCODE -ne 0) {
      throw 'Pre-upgrade migration check failed; aborting upgrade before stopping services.'
    }
  } finally {
    if ($null -ne $oldPwd) { $env:MYSQL_PWD = $oldPwd } else { Remove-Item Env:MYSQL_PWD -ErrorAction SilentlyContinue }
  }
  $sawOk = $false
  foreach ($line in @($output)) {
    if ($line -match '^BLOCK\t') {
      throw "Pre-upgrade migration check returned BLOCK ($line); aborting upgrade before stopping services."
    }
    if ($line -match '^OK\t') { $sawOk = $true }
  }
  if (-not $sawOk) {
    throw 'Pre-upgrade migration check returned no OK status; aborting upgrade before stopping services.'
  }
}

function Invoke-HoneynetPreUpgradeBackup([string]$DSN, [string]$BackupStore, [string]$ConfigDir, [string]$PKIDir, [string]$VaultDir) {
  $mysqldump = Get-Command mysqldump.exe -ErrorAction SilentlyContinue
  if (-not $mysqldump) {
    throw 'Pre-upgrade backup requires mysqldump.exe on PATH; aborting upgrade before stopping services.'
  }
  $conn = ConvertFrom-HoneynetMySQLDSN $DSN
  if (-not (Test-Path -LiteralPath $BackupStore -PathType Container)) {
    New-Item -ItemType Directory -Force -Path $BackupStore | Out-Null
    Protect-HoneynetFile $BackupStore
  }
  $snapshotName = 'honeynet-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssffffffZ')
  $stage = Join-Path $BackupStore ('.partial-' + [Guid]::NewGuid().ToString('N'))
  $stateStage = Join-Path $stage 'state'
  New-Item -ItemType Directory -Force -Path $stage, $stateStage | Out-Null
  $sqlPath = Join-Path $stage 'mysql.sql'
  $sqlGzPath = Join-Path $stage 'mysql.sql.gz'
  $stateZipPath = Join-Path $stage 'state.zip'
  $snapshotMetaPath = Join-Path $stage 'SNAPSHOT'
  $sumsPath = Join-Path $stage 'SHA256SUMS'
  try {
    $dumpArgs = @('--single-transaction', '--quick', '--routines', '--events', '--triggers', '--hex-blob', '--default-character-set=utf8mb4', '-h', $conn.Host, '-u', $conn.User)
    if ($conn.Port) { $dumpArgs += @('-P', $conn.Port) }
    $dumpArgs += @('--result-file', $sqlPath, $conn.Database)
    $oldPwd = $env:MYSQL_PWD
    try {
      if ($conn.Password) { $env:MYSQL_PWD = $conn.Password } else { Remove-Item Env:MYSQL_PWD -ErrorAction SilentlyContinue }
      & $mysqldump.Source @dumpArgs
      if ($LASTEXITCODE -ne 0) { throw 'Pre-upgrade mysqldump failed; aborting upgrade before stopping services.' }
    } finally {
      if ($null -ne $oldPwd) { $env:MYSQL_PWD = $oldPwd } else { Remove-Item Env:MYSQL_PWD -ErrorAction SilentlyContinue }
    }
    $inStream = [IO.File]::OpenRead($sqlPath)
    try {
      $outStream = [IO.File]::Create($sqlGzPath)
      try {
        $gzStream = New-Object IO.Compression.GZipStream($outStream, [IO.Compression.CompressionLevel]::Fastest)
        try { $inStream.CopyTo($gzStream) } finally { $gzStream.Dispose() }
      } finally { $outStream.Dispose() }
    } finally { $inStream.Dispose() }
    Remove-Item -Force -LiteralPath $sqlPath

    foreach ($cfgFile in @('server.yaml', 'builtin-agent.json')) {
      $src = Join-Path $ConfigDir $cfgFile
      if (Test-Path -LiteralPath $src -PathType Leaf) {
        Copy-Item -Force -LiteralPath $src -Destination (Join-Path $stateStage $cfgFile)
      }
    }
    if (Test-Path -LiteralPath $PKIDir -PathType Container) {
      Copy-Item -Recurse -Force -LiteralPath $PKIDir -Destination (Join-Path $stateStage 'pki')
    }
    # Always back up vault\master.key and top-level metadata files without
    # copying giant <sha[0:2]>\<sha[2:4]>\*.hnv blob trees.
    $vaultKey = Join-Path $VaultDir 'master.key'
    $vaultStage = Join-Path $stateStage 'vault'
    if (Test-Path -LiteralPath $vaultKey -PathType Leaf) {
      New-Item -ItemType Directory -Force -Path $vaultStage | Out-Null
      Copy-Item -Force -LiteralPath $vaultKey -Destination (Join-Path $vaultStage 'master.key')
    } elseif (Test-Path -LiteralPath $VaultDir -PathType Container) {
      $blobDirs = Get-ChildItem -LiteralPath $VaultDir -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^[0-9a-f]{2}$' }
      if ($blobDirs) {
        throw "Pre-upgrade backup aborted: vault blobs exist in $VaultDir without master.key"
      }
    }
    if (Test-Path -LiteralPath $VaultDir -PathType Container) {
      $metaFiles = Get-ChildItem -LiteralPath $VaultDir -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in @('.json', '.meta', '.yaml') }
      if ($metaFiles) {
        New-Item -ItemType Directory -Force -Path $vaultStage | Out-Null
        foreach ($mf in $metaFiles) {
          Copy-Item -Force -LiteralPath $mf.FullName -Destination (Join-Path $vaultStage $mf.Name)
        }
      }
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($stateStage, $stateZipPath)
    Remove-Item -Recurse -Force -LiteralPath $stateStage

    [IO.File]::WriteAllText($snapshotMetaPath, "honeynet-windows-v1 $snapshotName`n", (New-Object Text.UTF8Encoding($false)))
    $sumLines = @()
    foreach ($fileName in @('SNAPSHOT', 'mysql.sql.gz', 'state.zip')) {
      $full = Join-Path $stage $fileName
      $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $full).Hash.ToLowerInvariant()
      $sumLines += "$hash  $fileName"
    }
    [IO.File]::WriteAllText($sumsPath, ($sumLines -join "`n") + "`n", (New-Object Text.UTF8Encoding($false)))
    Test-HoneynetReleaseChecksums $stage $sumsPath
    foreach ($meta in @($snapshotMetaPath, $sqlGzPath, $stateZipPath, $sumsPath)) {
      Protect-HoneynetFile $meta
    }
    $dest = Join-Path $BackupStore $snapshotName
    Move-Item -LiteralPath $stage -Destination $dest
    Protect-HoneynetFile $dest
    return $snapshotName
  } catch {
    if (Test-Path -LiteralPath $stage) { Remove-Item -Recurse -Force -LiteralPath $stage -ErrorAction SilentlyContinue }
    throw
  }
}

function Test-HoneynetCAHealth([Uri]$URI, [string]$CAPath) {
  if (-not (Test-Path -LiteralPath $CAPath -PathType Leaf)) { return $false }
  $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
  if ($curl) {
    & $curl.Source --fail --silent --show-error --noproxy '*' --max-time 2 --cacert $CAPath $URI.AbsoluteUri 2>$null | Out-Null
    return $LASTEXITCODE -eq 0
  }
  $caCertificate = New-Object -TypeName Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $CAPath
  $validationCallback = {
    param($sender, $certificate, $chain, $policyErrors)
    if (($policyErrors -band [Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch) -ne 0) { return $false }
    $leaf = New-Object -TypeName Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $certificate
    $trustedChain = New-Object Security.Cryptography.X509Certificates.X509Chain
    try {
      $trustedChain.ChainPolicy.RevocationMode = [Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
      $trustedChain.ChainPolicy.VerificationFlags = [Security.Cryptography.X509Certificates.X509VerificationFlags]::AllowUnknownCertificateAuthority
      $trustedChain.ChainPolicy.ExtraStore.Add($caCertificate)
      $serverAuthOID = New-Object -TypeName Security.Cryptography.Oid -ArgumentList @('1.3.6.1.5.5.7.3.1')
      $trustedChain.ChainPolicy.ApplicationPolicy.Add($serverAuthOID)
      if (-not $trustedChain.Build($leaf)) { return $false }
      $root = $trustedChain.ChainElements[$trustedChain.ChainElements.Count - 1].Certificate
      return $root.Thumbprint -eq $caCertificate.Thumbprint
    } finally {
      $trustedChain.Dispose()
      $leaf.Dispose()
    }
  }.GetNewClosure()

  $client = New-Object Net.Sockets.TcpClient
  try {
    $client.ReceiveTimeout = 2000
    $client.SendTimeout = 2000
    $client.Connect($URI.DnsSafeHost.Trim([char[]]'[]'), $URI.Port)
    $stream = New-Object Net.Security.SslStream($client.GetStream(), $false, ([Net.Security.RemoteCertificateValidationCallback]$validationCallback))
    try {
      $stream.ReadTimeout = 2000
      $stream.WriteTimeout = 2000
      # The Go listener accepts TLS 1.3 only. A successful handshake therefore
      # also proves that the local Windows TLS stack negotiated TLS 1.3.
      $stream.AuthenticateAsClient($URI.DnsSafeHost.Trim([char[]]'[]'))
      $request = "GET $($URI.PathAndQuery) HTTP/1.1`r`nHost: $($URI.Authority)`r`nConnection: close`r`n`r`n"
      $requestBytes = [Text.Encoding]::ASCII.GetBytes($request)
      $stream.Write($requestBytes, 0, $requestBytes.Length)
      $stream.Flush()
      $reader = New-Object IO.StreamReader($stream, [Text.Encoding]::ASCII, $false, 1024, $true)
      try {
        return ($reader.ReadLine() -match '^HTTP/\d(?:\.\d)? 200(?: |$)')
      } finally {
        $reader.Dispose()
      }
    } finally {
      $stream.Dispose()
    }
  } catch {
    return $false
  } finally {
    $client.Dispose()
    $caCertificate.Dispose()
  }
}

function Remove-HoneynetService([string]$Name) {
  & sc.exe query $Name 2>$null | Out-Null
  if ($LASTEXITCODE -eq 0) {
    & sc.exe stop $Name 2>$null | Out-Null
    Start-Sleep -Seconds 2
    & sc.exe delete $Name 2>$null | Out-Null
    for ($i = 0; $i -lt 20; $i++) {
      & sc.exe query $Name 2>$null | Out-Null
      if ($LASTEXITCODE -ne 0) { return }
      Start-Sleep -Milliseconds 250
    }
    throw "Timed out deleting Windows service $Name"
  }
}

$packageRoot = Split-Path -Parent $PSScriptRoot
if (Test-Path (Join-Path $packageRoot "SERVER_ONLY")) { $SkipBuiltinAgent = $true }
$prefix = Join-Path $env:ProgramFiles "Honeynet"
$configDir = Join-Path $env:ProgramData "Honeynet"
$configPath = Join-Path $configDir "server.yaml"
$agentConfig = Join-Path $configDir "builtin-agent.json"
$agentState = Join-Path $configDir "agent-state"
$pkiDir = Join-Path $configDir "pki"
$vaultDir = Join-Path $configDir "vault"
$ingestWalDir = Join-Path $configDir "ingest-wal"
$webBundlesDir = Join-Path $configDir "web-bundles"
$backupStore = Join-Path $configDir "backups"
$installStatePath = Join-Path $configDir "install-state.json"
$serverSource = Join-Path $packageRoot "bin\honeynet-server.exe"
$agentSource = Join-Path $packageRoot "bin\honeynet-agent.exe"
$guardSource = Join-Path $packageRoot "bin\honeynet-agent-guard.exe"
$versionFile = Join-Path $packageRoot "VERSION"
$checksumsFile = Join-Path $packageRoot "SHA256SUMS"
$webSource = Join-Path $packageRoot "web\dist"
$templateSource = Join-Path $packageRoot "templates\web\services"
$ruleSource = Join-Path $packageRoot "rules\builtin"
$bundledIPIPDB = Join-Path $packageRoot "geoip\ipip.ipdb"
$installedIPIPDB = Join-Path $configDir "ipip.ipdb"
$installedVersion = 'unknown'
if (Test-Path -LiteralPath $versionFile -PathType Leaf) {
  $readVer = (Get-Content -LiteralPath $versionFile -TotalCount 1).Trim()
  if ($readVer) { $installedVersion = $readVer }
}
$releaseSHA = ''
$lastBackupSnapshot = ''
$phases = @{
  'verify-archive'     = 'pending'
  'preflight'          = 'pending'
  'pre-upgrade-check'  = 'pending'
  'pre-upgrade-backup' = 'pending'
  'clickhouse-runtime' = 'pending'
  'stage-files'        = 'pending'
  'converge-services'  = 'pending'
  'post-boot-verify'   = 'pending'
}
$seedLocalOnly = $LocalBuiltin.IsPresent
$existingDSN = ''
$existingVaultDir = ''
if (Test-Path -LiteralPath $configPath -PathType Leaf) {
  # Upgrades preserve server.yaml, including non-default IPv4 and IPv6 ports.
  $existing = Get-HoneynetInstallSettings $configPath
  $seedLocalOnly = $existing['builtin_agent.seed_local_only'] -in @('1', 'true', 'yes', 'on')
  if ($existing['server.addr']) { $Listen = $existing['server.addr'] }
  if ($existing['server.public_url']) { $PublicURL = $existing['server.public_url'] }
  if ($existing['agent.addr']) { $AgentListen = $existing['agent.addr'] }
  if ($existing['agent.public_url']) { $AgentPublicURL = $existing['agent.public_url'] }
  if ($existing['database.dsn']) { $existingDSN = $existing['database.dsn'] }
  if ($existing['vault.dir']) { $existingVaultDir = $existing['vault.dir'] }
  $consoleTLSEnabled = $existing['server.tls_enabled'] -in @('1', 'true', 'yes', 'on')
}
$listenEndpoint = ConvertFrom-HoneynetListenAddress $Listen 'Listen'
$agentListenEndpoint = ConvertFrom-HoneynetListenAddress $AgentListen 'AgentListen'
$listenPort = $listenEndpoint.Port
$agentPort = $agentListenEndpoint.Port
$consoleProbeHost = Get-HoneynetProbeHost $listenEndpoint.Host
$agentProbeHost = Get-HoneynetProbeHost $agentListenEndpoint.Host

# A bundled example may seed a missing database. Only an explicit option or
# HONEYPOT_IPIP_DB_PATH may replace a database already managed by the user.
if (-not $IPIPDBPath -and -not (Test-Path -LiteralPath $installedIPIPDB) -and
    (Test-Path -LiteralPath $bundledIPIPDB -PathType Leaf)) { $IPIPDBPath = $bundledIPIPDB }
if ($IPIPDBPath -and -not (Test-Path -LiteralPath $IPIPDBPath -PathType Leaf)) { throw "IPIP database does not exist: $IPIPDBPath" }
foreach ($required in @($serverSource, (Join-Path $webSource "index.html"))) {
  if (-not (Test-Path -LiteralPath $required -PathType Leaf)) { throw "Incomplete release package: missing $required" }
}
Test-HoneynetReleaseChecksums $packageRoot $checksumsFile
$releaseSHA = (Get-FileHash -Algorithm SHA256 -LiteralPath $serverSource).Hash.ToLowerInvariant()
if (-not (Test-Path $ruleSource -PathType Container)) { throw "Incomplete release package: missing $ruleSource" }
if (-not $SkipBuiltinAgent) {
  if ((Test-Path -LiteralPath (Join-Path $configDir 'agent.json')) -or
      (Test-Path -LiteralPath (Join-Path $env:ProgramData 'HoneynetAgent\agent.json'))) {
    throw 'Existing standalone Agent detected. Use -ServerOnly to preserve it.'
  }
  foreach ($required in @($agentSource, (Join-Path $templateSource "config.json"))) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) { throw "Incomplete built-in Agent package: missing $required (use -ServerOnly to install only Server)" }
  }
}
$phases['verify-archive'] = 'completed'

if (-not $PublicURL) {
  $consoleScheme = if ($consoleTLSEnabled) { 'https' } else { 'http' }
  $PublicURL = if ($listenPort -in @(80, 443)) { "$consoleScheme`://$env:COMPUTERNAME" } else { "$consoleScheme`://$env:COMPUTERNAME`:$listenPort" }
}
if (-not $AgentPublicURL) { $AgentPublicURL = "https://$env:COMPUTERNAME`:$agentPort" }
$publicURI = [Uri]$PublicURL
if (-not $publicURI.IsAbsoluteUri -or $publicURI.Scheme -notin @('http', 'https') -or -not $publicURI.Host) { throw 'PublicURL must be an absolute HTTP URL' }
if ($consoleTLSEnabled -and $publicURI.Scheme -ne 'https') { throw 'PublicURL must use https when ConsoleTLS is enabled.' }
$agentURI = [Uri]$AgentPublicURL
if (-not $agentURI.IsAbsoluteUri -or $agentURI.Scheme -ne 'https' -or -not $agentURI.Host) { throw 'AgentPublicURL must be an absolute HTTPS URL' }
$agentHost = $agentURI.DnsSafeHost.Trim([char[]]'[]')
$consoleProbeScheme = if ($consoleTLSEnabled) { 'https' } else { 'http' }
$consoleProbeURL = "$consoleProbeScheme`://$(Format-HoneynetURLHost $consoleProbeHost):$listenPort"
$agentProbeURL = "https://$(Format-HoneynetURLHost $agentProbeHost):$agentPort"
$newConfig = -not (Test-Path $configPath)
if ($ValidateOnly) {
  return [PSCustomObject]@{
    FirstInstall = $newConfig
    BuiltinAgent = -not $SkipBuiltinAgent
    SeedLocalOnly = $seedLocalOnly
    ConsoleProbeURL = $consoleProbeURL
    AgentProbeURL = $agentProbeURL
    PublicURL = $PublicURL
    AgentPublicURL = $AgentPublicURL
    IPIPCopySource = $IPIPDBPath
  }
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Run this installer from an Administrator PowerShell."
}

$generatedPassword = $false
if ($newConfig) {
  if (-not $DatabaseDSN) { throw "DatabaseDSN is required for the first installation." }
  if (-not $AdminPassword) { $AdminPassword = New-RandomHex; $generatedPassword = $true }
  if (-not $JWTSecret) { $JWTSecret = New-RandomHex }
  if (-not $BuiltinToken) { $BuiltinToken = New-RandomHex }
}

$readyStableSeconds = 20
if ($env:HONEYNET_READY_STABLE_SECONDS) {
  $parsedStable = 0
  if (-not [int]::TryParse($env:HONEYNET_READY_STABLE_SECONDS, [ref]$parsedStable) -or $parsedStable -lt 0) {
    throw 'HONEYNET_READY_STABLE_SECONDS must be a non-negative integer.'
  }
  $readyStableSeconds = $parsedStable
}

$phases['preflight'] = 'completed'
Write-HoneynetInstallState $installStatePath $installedVersion $releaseSHA $lastBackupSnapshot $phases

if (-not $newConfig) {
  $upgradeDSN = if ($DatabaseDSN) { $DatabaseDSN } else { $existingDSN }
  if (-not $upgradeDSN) {
    throw "Unable to determine database DSN from $configPath for pre-upgrade gates."
  }
  $backupVaultDir = if ($existingVaultDir) { $existingVaultDir } else { $vaultDir }
  Invoke-HoneynetPreUpgradeCheck $upgradeDSN
  $phases['pre-upgrade-check'] = 'completed'
  Write-HoneynetInstallState $installStatePath $installedVersion $releaseSHA $lastBackupSnapshot $phases

  $lastBackupSnapshot = Invoke-HoneynetPreUpgradeBackup $upgradeDSN $backupStore $configDir $pkiDir $backupVaultDir
  $phases['pre-upgrade-backup'] = 'completed'
  Write-HoneynetInstallState $installStatePath $installedVersion $releaseSHA $lastBackupSnapshot $phases
} else {
  $phases['pre-upgrade-check'] = 'skipped'
  $phases['pre-upgrade-backup'] = 'skipped'
  Write-HoneynetInstallState $installStatePath $installedVersion $releaseSHA $lastBackupSnapshot $phases
}

# Windows Server deployments use external ClickHouse or compatibility mode.
$phases['clickhouse-runtime'] = 'skipped'
Write-HoneynetInstallState $installStatePath $installedVersion $releaseSHA $lastBackupSnapshot $phases

if (-not $SkipBuiltinAgent) { Remove-HoneynetService "HoneynetAgent" }
Remove-HoneynetService "HoneynetServer"
New-Item -ItemType Directory -Force -Path (Join-Path $prefix "bin"), (Join-Path $prefix "web"), (Join-Path $prefix "downloads"), (Join-Path $prefix "templates\web"), (Join-Path $prefix "rules\builtin"), $configDir, $agentState, $pkiDir, $vaultDir, $ingestWalDir, $webBundlesDir | Out-Null
if ($IPIPDBPath) {
  $resolvedIPIPDB = (Resolve-Path -LiteralPath $IPIPDBPath).Path
  if ($resolvedIPIPDB -ne $installedIPIPDB) { Copy-Item -Force -LiteralPath $resolvedIPIPDB -Destination $installedIPIPDB }
}
Copy-Item -Force $serverSource (Join-Path $prefix "bin\honeynet-server.exe")
Copy-Item -Recurse -Force $webSource (Join-Path $prefix "web")
$installedRuleRoot = Join-Path $prefix "rules\builtin"
Copy-Item -Recurse -Force (Join-Path $ruleSource '*') $installedRuleRoot
$installedTemplateRoot = Join-Path $prefix "templates\web\services"
if (-not $SkipBuiltinAgent) {
  Copy-Item -Force $agentSource (Join-Path $prefix "bin\honeynet-agent.exe")
  if (Test-Path -LiteralPath $guardSource -PathType Leaf) {
    Copy-Item -Force $guardSource (Join-Path $prefix "bin\honeynet-agent-guard.exe")
  }
  if (Test-Path $installedTemplateRoot) { Remove-Item -Recurse -Force $installedTemplateRoot }
  Copy-Item -Recurse -Force $templateSource $installedTemplateRoot
}
if (Test-Path (Join-Path $packageRoot "downloads")) {
  Get-ChildItem -LiteralPath (Join-Path $packageRoot "downloads") -Force | Copy-Item -Destination (Join-Path $prefix "downloads") -Recurse -Force
}

$serverExe = Join-Path $prefix "bin\honeynet-server.exe"
$agentExe = Join-Path $prefix "bin\honeynet-agent.exe"
if ($newConfig) {
  $agentToken = if ($SkipBuiltinAgent) { "" } else { $BuiltinToken }
  $configuredIPIPDB = if (Test-Path $installedIPIPDB) { $installedIPIPDB } else { "" }
  $yaml = @"
server:
  addr: $(ConvertTo-YAMLQuoted $Listen)
  public_url: $(ConvertTo-YAMLQuoted $PublicURL)
  tls_enabled: $($consoleTLSEnabled.ToString().ToLowerInvariant())
  web_dist: $(ConvertTo-YAMLQuoted (Join-Path $prefix 'web\dist'))
  downloads_dir: $(ConvertTo-YAMLQuoted (Join-Path $prefix 'downloads'))
agent:
  addr: $(ConvertTo-YAMLQuoted $AgentListen)
  public_url: $(ConvertTo-YAMLQuoted $AgentPublicURL)
  pki_dir: $(ConvertTo-YAMLQuoted $pkiDir)
  tls_names:
    - $(ConvertTo-YAMLQuoted $agentHost)
    - $(ConvertTo-YAMLQuoted $agentProbeHost)
    - $(ConvertTo-YAMLQuoted $consoleProbeHost)
    - 'localhost'
    - '127.0.0.1'
    - '::1'
  certificate_validity: '9600h'
  renew_before: '720h'
geoip:
  ipip_db_path: $(ConvertTo-YAMLQuoted $configuredIPIPDB)
  language: $(ConvertTo-YAMLQuoted $IPIPLanguage)
threat_intelligence:
  enabled: $($ThreatIntelEnabled.ToString().ToLowerInvariant())
  database_path: $(ConvertTo-YAMLQuoted $ThreatIntelDBPath)
  download_url: $(ConvertTo-YAMLQuoted $ThreatIntelDownloadURL)
  update_interval: $(ConvertTo-YAMLQuoted $ThreatIntelUpdateInterval)
detection:
  rules_dir: $(ConvertTo-YAMLQuoted $installedRuleRoot)
vault:
  dir: $(ConvertTo-YAMLQuoted $vaultDir)
  quota_bytes: 10737418240
ingest:
  wal_dir: $(ConvertTo-YAMLQuoted $ingestWalDir)
  wal_max_bytes: 536870912
web_bundles:
  dir: $(ConvertTo-YAMLQuoted $webBundlesDir)
ai:
  enabled: false
  provider: 'openai-compatible'
  base_url: ''
  api_key: ''
  model: ''
  timeout: '45s'
  send_raw_packet: false
  mcp_enabled: false
database:
  dsn: $(ConvertTo-YAMLQuoted $DatabaseDSN)
auth:
  jwt_secret: $(ConvertTo-YAMLQuoted $JWTSecret)
  jwt_expires: '8h'
  admin_username: $(ConvertTo-YAMLQuoted $AdminUser)
  admin_password: $(ConvertTo-YAMLQuoted $AdminPassword)
builtin_agent:
  seed_local_only: $($seedLocalOnly.ToString().ToLowerInvariant())
  token: $(ConvertTo-YAMLQuoted $agentToken)
cors:
  origins:
    - $(ConvertTo-YAMLQuoted $PublicURL)
"@
  [IO.File]::WriteAllText($configPath, $yaml, (New-Object Text.UTF8Encoding($false)))
  Protect-HoneynetFile $configPath
  if (-not $SkipBuiltinAgent) {
    & $agentExe --config $agentConfig --server $consoleProbeURL --agent-url $agentProbeURL --node-id "00000000-0000-4000-8000-000000000001" --registration-token $BuiltinToken --ca-cert (Join-Path $pkiDir 'ca.crt') --state-dir $agentState --template-root $installedTemplateRoot --init-only
    if ($LASTEXITCODE -ne 0) { throw "Failed to initialize the built-in Agent" }
  }
} else {
  Write-Host "Preserving existing configuration: $configPath"
}

$serverCommand = '"' + $serverExe + '" --config "' + $configPath + '"'
# Windows SCM does not read systemd-style environment files. Administrators
# should store HONEYPOT_THREAT_INTEL_ARCHIVE_PASSWORD in the machine-level
# environment before starting the service; it is intentionally absent here and
# from server.yaml so the archive password is never written by the installer.
& sc.exe create HoneynetServer binPath= $serverCommand start= auto DisplayName= 'Honeynet Management Server' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Failed to register HoneynetServer" }
& sc.exe failure HoneynetServer reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Failed to configure HoneynetServer recovery" }

if (-not $SkipBuiltinAgent -and (Test-Path $agentConfig)) {
  $agentCommand = '"' + $agentExe + '" --config "' + $agentConfig + '"'
  & sc.exe create HoneynetAgent binPath= $agentCommand start= auto depend= HoneynetServer DisplayName= 'Honeynet Built-in Agent' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "Failed to register HoneynetAgent" }
  & sc.exe failure HoneynetAgent reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "Failed to configure HoneynetAgent recovery" }
}
$phases['stage-files'] = 'completed'
Write-HoneynetInstallState $installStatePath $installedVersion $releaseSHA $lastBackupSnapshot $phases

if (-not $NoStart) {
  & sc.exe start HoneynetServer | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "Failed to start HoneynetServer" }
  $healthy = $false
  $deadline = [DateTime]::UtcNow.AddSeconds(120 + $readyStableSeconds)
  $stableSince = $null
  $pollSeconds = if ($readyStableSeconds -gt 0 -and $readyStableSeconds -lt 4) { 1 } else { 2 }
  while ([DateTime]::UtcNow -lt $deadline) {
    try {
      if ($consoleTLSEnabled) {
        if (-not (Test-HoneynetCAHealth ([Uri]"$consoleProbeURL/healthz") (Join-Path $pkiDir 'ca.crt'))) { throw 'Console TLS health probe failed' }
      } else {
        Invoke-WebRequest -UseBasicParsing -Uri "$consoleProbeURL/healthz" -TimeoutSec 2 | Out-Null
      }
      if (-not (Test-HoneynetCAHealth ([Uri]"$agentProbeURL/healthz") (Join-Path $pkiDir 'ca.crt'))) { throw 'Agent TLS health probe failed' }
      if ($null -eq $stableSince) { $stableSince = [DateTime]::UtcNow }
      if (([DateTime]::UtcNow - $stableSince).TotalSeconds -ge $readyStableSeconds) {
        $healthy = $true
        break
      }
    } catch {
      $stableSince = $null
    }
    Start-Sleep -Seconds $pollSeconds
  }
  if (-not $healthy) { throw "Honeynet console and Agent gateway did not maintain continuous /healthz readiness for ${readyStableSeconds}s within deadline." }
  if (-not $SkipBuiltinAgent -and (Test-Path $agentConfig)) {
    & sc.exe start HoneynetAgent | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to start HoneynetAgent" }
  }
  $phases['converge-services'] = 'completed'
  $phases['post-boot-verify'] = 'completed'
} else {
  $phases['converge-services'] = 'skipped'
  $phases['post-boot-verify'] = 'completed'
}
Write-HoneynetInstallState $installStatePath $installedVersion $releaseSHA $lastBackupSnapshot $phases

Write-Host "Honeynet Server installed at $prefix"
Write-Host "Console: $PublicURL"
if ($consoleTLSEnabled) {
  Write-Host "Console TLS uses the Honeynet CA at $(Join-Path $pkiDir 'ca.crt'); import that CA into administrator browsers before opening the console."
}
Write-Host "Administrator: $AdminUser"
if ($generatedPassword) {
  Write-Host "Generated administrator password: $AdminPassword"
  Write-Host "Save this password now; it will not be displayed again."
}
if ($SkipBuiltinAgent) {
  Write-Host "Status: Get-Service HoneynetServer"
} else {
  Write-Host "Status: Get-Service HoneynetServer,HoneynetAgent"
}
