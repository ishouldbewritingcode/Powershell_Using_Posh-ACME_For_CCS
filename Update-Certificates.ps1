#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Issues and renews Let's Encrypt certificates for the domains listed in domains.json
    using Posh-ACME (HTTP-01 via a shared webroot), then deploys them to an IIS
    Centralized Certificate Store (CCS) folder.

.DESCRIPTION
    For each enabled entry in domains.json:
      1. If there is no Posh-ACME order (or the list of names changed), a new certificate is ordered.
      2. Otherwise Submit-Renewal is called. Posh-ACME decides if renewal is due, using
         ACME Renewal Information (ARI) when the CA provides it. No fixed "days left" rule.
      3. The current certificate is synced to <CcsPath>\<hostname>.pfx for every name on it
         (only when the deployed thumbprint differs).
      4. As a backstop, every deployed PFX is checked and an alert is raised if it is close to expiry.

    Before any order or due renewal, an optional preflight check confirms that
    http://<name>/.well-known/acme-challenge/<token> is served from the shared webroot. This
    catches IIS or DNS problems before they count against Let's Encrypt's failed-validation limits.

    Errors and warnings go to a daily log file, the Windows Application event log, and an
    optional webhook and/or email alert. Exit code 0 means success, 1 means one or more errors.

.PARAMETER SettingsPath
    Path to settings.json. Defaults to the script's folder.

.PARAMETER DomainsPath
    Path to domains.json. Defaults to the script's folder.

.PARAMETER OnlyDomain
    Process only the entry whose "main" name matches (useful for testing).

.PARAMETER ForceRenew
    Renew even if Posh-ACME says renewal is not due yet. Mind the rate limits.

.PARAMETER DryRun
    Log what would happen without contacting the CA or changing deployed files.

.EXAMPLE
    .\Update-Certificates.ps1 -DryRun
.EXAMPLE
    .\Update-Certificates.ps1 -OnlyDomain example.com -ForceRenew
#>
[CmdletBinding()]
param(
    [string]$SettingsPath = (Join-Path $PSScriptRoot 'settings.json'),
    [string]$DomainsPath  = (Join-Path $PSScriptRoot 'domains.json'),
    [string]$OnlyDomain,
    [switch]$ForceRenew,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Script state
# ---------------------------------------------------------------------------
$script:Errors        = New-Object System.Collections.Generic.List[string]
$script:Warnings      = New-Object System.Collections.Generic.List[string]
$script:Renewed       = New-Object System.Collections.Generic.List[string]
$script:EventSource   = 'AcmeCertRenewal'
$script:EventLogReady = $false
$script:HaveAccount   = $false
$script:LogFile       = Join-Path $PSScriptRoot ('renew-{0:yyyyMMdd}.log' -f (Get-Date))  # replaced once settings load

# ---------------------------------------------------------------------------
# Logging and alerting
# ---------------------------------------------------------------------------
function Write-Log {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('Info', 'Warn', 'Error')][string]$Level = 'Info'
    )
    $line = '{0} [{1,-5}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level.ToUpper(), $Message
    try { Add-Content -Path $script:LogFile -Value $line -Encoding UTF8 } catch { }

    switch ($Level) {
        'Info'  { Write-Host $line }
        'Warn'  { Write-Host $line -ForegroundColor Yellow; $script:Warnings.Add($Message) }
        'Error' { Write-Host $line -ForegroundColor Red;    $script:Errors.Add($Message) }
    }

    # Only warnings and errors go to the event log, to keep it quiet.
    if ($script:EventLogReady -and $Level -ne 'Info') {
        $type = if ($Level -eq 'Error') { 'Error' } else { 'Warning' }
        $id   = if ($Level -eq 'Error') { 3000 } else { 2000 }
        try { [System.Diagnostics.EventLog]::WriteEntry($script:EventSource, $Message, $type, $id) } catch { }
    }
}

function Initialize-EventLog {
    try {
        if (-not [System.Diagnostics.EventLog]::SourceExists($script:EventSource)) {
            [System.Diagnostics.EventLog]::CreateEventSource($script:EventSource, 'Application')
        }
        $script:EventLogReady = $true
    }
    catch {
        Write-Host "Event log source could not be created; continuing with file logging only. $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

function Write-EventSummary {
    param([string]$Message, [string]$Type = 'Information', [int]$Id = 1000)
    if ($script:EventLogReady) {
        try { [System.Diagnostics.EventLog]::WriteEntry($script:EventSource, $Message, $Type, $Id) } catch { }
    }
}

function Send-Alert {
    param([Parameter(Mandatory)][string]$Subject, [Parameter(Mandatory)][string]$Body)

    $alert = $script:Settings.Alert
    if (-not $alert) { return }

    # Webhook: sends both "text" (Slack, Teams incoming webhook, Mattermost) and "content" (Discord).
    if ($alert.WebhookUrl) {
        try {
            $text = "$Subject`n$Body"
            if ($text.Length -gt 1900) { $text = $text.Substring(0, 1900) + "`n...(truncated; see log)" }
            $payload = @{ text = $text; content = $text } | ConvertTo-Json -Compress
            Invoke-RestMethod -Uri $alert.WebhookUrl -Method Post -ContentType 'application/json; charset=utf-8' `
                -Body ([System.Text.Encoding]::UTF8.GetBytes($payload)) -TimeoutSec 30 | Out-Null
        }
        catch {
            Add-Content -Path $script:LogFile -Value ("{0} [WARN ] Webhook alert failed: {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $_.Exception.Message)
        }
    }

    # Email
    $smtp = $alert.Smtp
    if ($smtp -and $smtp.Server -and $smtp.From -and $smtp.To) {
        $client = $null
        $mail   = $null
        try {
            $port   = if ($smtp.Port) { [int]$smtp.Port } else { 587 }
            $client = New-Object System.Net.Mail.SmtpClient($smtp.Server, $port)
            $client.EnableSsl = [bool]$smtp.UseSsl
            if ($smtp.UserName -and $smtp.PasswordFile) {
                $pw = (Get-Content -Path $smtp.PasswordFile -Raw).Trim()
                $client.Credentials = New-Object System.Net.NetworkCredential($smtp.UserName, $pw)
            }
            $mail = New-Object System.Net.Mail.MailMessage
            $mail.From = $smtp.From
            foreach ($to in ($smtp.To -split '[;,]')) { if ($to.Trim()) { $mail.To.Add($to.Trim()) } }
            $mail.Subject = $Subject
            $mail.Body    = $Body
            $client.Send($mail)
        }
        catch {
            Add-Content -Path $script:LogFile -Value ("{0} [WARN ] Email alert failed: {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $_.Exception.Message)
        }
        finally {
            if ($mail)   { $mail.Dispose() }
            if ($client) { $client.Dispose() }
        }
    }
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
function Get-SettingValue {
    param($Object, [string]$Name, $Default)
    $value = $null
    if ($Object) { $value = $Object.$Name }
    if ($null -eq $value -or ($value -is [string] -and $value -eq '')) { return $Default }
    return $value
}

function ConvertTo-DateOffset {
    # Posh-ACME stores RenewAfter as a string. PowerShell 7's ConvertFrom-Json may already
    # have turned it into a DateTime. Handle both.
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [DateTimeOffset]) { return $Value }
    if ($Value -is [DateTime]) {
        if ($Value.Kind -eq [DateTimeKind]::Unspecified) { $Value = [DateTime]::SpecifyKind($Value, [DateTimeKind]::Utc) }
        return [DateTimeOffset]$Value
    }
    $parsed = [DateTimeOffset]::MinValue
    $ok = [DateTimeOffset]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)
    if ($ok) { return $parsed }
    return $null
}

function Read-DomainList {
    param([Parameter(Mandatory)][string]$Path)

    # Assign to a variable first: in PS 5.1, ConvertFrom-Json emits a JSON array as one object.
    $raw = Get-Content -Path $Path -Raw | ConvertFrom-Json
    $hostPattern = '^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$'
    $seen   = @{}
    $result = New-Object System.Collections.Generic.List[object]

    foreach ($d in $raw) {
        if (-not $d.main) { Write-Log "domains.json: entry without a 'main' value was skipped." -Level Warn; continue }

        $main = ([string]$d.main).Trim().ToLowerInvariant()
        $sans = @()
        foreach ($s in @($d.sans)) {
            if ($s) {
                $n = ([string]$s).Trim().ToLowerInvariant()
                if ($n -and $n -ne $main -and $sans -notcontains $n) { $sans += $n }
            }
        }
        $names   = @($main) + $sans
        $enabled = if ($null -eq $d.enabled) { $true } else { [bool]$d.enabled }

        $bad = @($names | Where-Object { $_ -like '*`**' -or $_ -notmatch $hostPattern })
        if ($bad.Count -gt 0) {
            Write-Log "domains.json: '$main' has invalid names (wildcards need DNS-01, not supported here): $($bad -join ', '). Skipped." -Level Error
            continue
        }

        $dupes = @($names | Where-Object { $seen.ContainsKey($_) })
        if ($dupes.Count -gt 0) {
            Write-Log "domains.json: '$main' repeats names already used by another entry: $($dupes -join ', '). Skipped." -Level Error
            continue
        }
        foreach ($n in $names) { $seen[$n] = $true }

        $result.Add([pscustomobject]@{ Main = $main; Sans = $sans; Names = $names; Enabled = $enabled })
    }
    return , $result.ToArray()
}

function Test-ChallengePath {
    # Writes a token into the shared challenge folder and fetches it over plain HTTP,
    # the same way Let's Encrypt will.
    param([Parameter(Mandatory)][string]$HostName)

    $dir   = Join-Path $script:WebRoot '.well-known\acme-challenge'
    $token = 'preflight-' + [guid]::NewGuid().ToString('N')
    $file  = Join-Path $dir $token
    try {
        if (-not (Test-Path $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
        Set-Content -Path $file -Value $token -NoNewline -Encoding Ascii

        $uri  = "http://$HostName/.well-known/acme-challenge/$token"
        $resp = Invoke-WebRequest -Uri $uri -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 20 -ErrorAction Stop
        $body = $resp.Content
        if ($body -is [byte[]]) { $body = [System.Text.Encoding]::ASCII.GetString($body) }

        if ($resp.StatusCode -eq 200 -and "$body".Trim() -eq $token) { return $true }
        Write-Log "Preflight for $HostName returned HTTP $($resp.StatusCode) with unexpected content." -Level Error
        return $false
    }
    catch {
        Write-Log "Preflight for $HostName failed ($uri): $($_.Exception.Message)" -Level Error
        return $false
    }
    finally {
        Remove-Item -Path $file -Force -ErrorAction SilentlyContinue
    }
}

function Test-AllNames {
    param([string[]]$Names)
    $allOk = $true
    foreach ($n in $Names) { if (-not (Test-ChallengePath -HostName $n)) { $allOk = $false } }
    return $allOk
}

function Get-PfxInfo {
    # Reads the leaf certificate from a PFX without persisting its private key anywhere.
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Password)

    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $col = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
    try {
        $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet
        $col.Import($Path, $Password, $flags)
        $leaf = $col | Where-Object { $_.HasPrivateKey } | Select-Object -First 1
        if (-not $leaf) { $leaf = $col | Select-Object -First 1 }
        if (-not $leaf) { return $null }
        return [pscustomobject]@{
            Thumbprint = $leaf.Thumbprint
            NotBefore  = $leaf.NotBefore
            NotAfter   = $leaf.NotAfter
        }
    }
    catch {
        Write-Log "Could not read '$Path' (wrong PFX password or damaged file?): $($_.Exception.Message)" -Level Warn
        return $null
    }
    finally {
        foreach ($c in $col) { $c.Dispose() }
    }
}

function Publish-PfxFile {
    # Copies to a temp file, then swaps it in, so IIS never reads a half-written PFX.
    param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Destination)

    $tmp = "$Destination.tmp"
    [System.IO.File]::Copy($Source, $tmp, $true)
    if ([System.IO.File]::Exists($Destination)) {
        [System.IO.File]::Replace($tmp, $Destination, [NullString]::Value)
    }
    else {
        [System.IO.File]::Move($tmp, $Destination)
    }
}

function Sync-Deployment {
    # Makes sure <CcsPath>\<name>.pfx holds the current certificate for each name.
    param([Parameter(Mandatory)]$Entry)

    if (-not $script:HaveAccount) {
        Write-Log "$($Entry.Main): [DryRun] no ACME account yet, so no certificate to deploy."
        return
    }
    $paCert = Get-PACertificate -MainDomain $Entry.Main -ErrorAction SilentlyContinue
    if (-not $paCert) {
        Write-Log "$($Entry.Main): no certificate in Posh-ACME yet; nothing to deploy." -Level Warn
        return
    }
    if (-not (Test-Path -LiteralPath $paCert.PfxFullChain)) {
        Write-Log "$($Entry.Main): Posh-ACME PFX not found at '$($paCert.PfxFullChain)'." -Level Error
        return
    }

    $covered = @($paCert.AllSANs | ForEach-Object { "$_".ToLowerInvariant() })
    foreach ($name in $Entry.Names) {
        if ($covered -notcontains $name) {
            Write-Log "$($Entry.Main): current certificate does not cover '$name' yet; not deployed." -Level Warn
            continue
        }
        $dest = Join-Path $script:CcsPath "$name.pfx"
        $info = Get-PfxInfo -Path $dest -Password $script:PfxPass
        if ($info -and $info.Thumbprint -eq $paCert.Thumbprint) { continue }

        if ($DryRun) {
            Write-Log "$name`: [DryRun] would deploy certificate $($paCert.Thumbprint) to $dest"
            continue
        }
        try {
            Publish-PfxFile -Source $paCert.PfxFullChain -Destination $dest
            Write-Log "$name`: deployed certificate $($paCert.Thumbprint) (expires $($paCert.NotAfter)) to $dest"
        }
        catch {
            Write-Log "$name`: failed to deploy to $dest. $($_.Exception.Message)" -Level Error
        }
    }
}

function Test-DeployedExpiry {
    # Backstop: whatever Posh-ACME thinks, check what IIS will actually serve.
    param([Parameter(Mandatory)]$Entry)

    foreach ($name in $Entry.Names) {
        $dest = Join-Path $script:CcsPath "$name.pfx"
        $info = Get-PfxInfo -Path $dest -Password $script:PfxPass
        if (-not $info) {
            if (-not $DryRun) { Write-Log "$name`: no readable certificate deployed at $dest." -Level Warn }
            continue
        }
        $daysLeft = [math]::Floor(($info.NotAfter - (Get-Date)).TotalDays)
        if ($daysLeft -lt 0) {
            Write-Log "$name`: deployed certificate EXPIRED on $($info.NotAfter)." -Level Error
        }
        elseif ($daysLeft -lt $script:ExpiryAlertDays) {
            Write-Log "$name`: deployed certificate expires in $daysLeft day(s) ($($info.NotAfter)). Renewal may be failing." -Level Warn
        }
    }
}

function Write-PoshAcmeWarnings {
    param([string]$Main, $WarningRecords)
    foreach ($w in @($WarningRecords)) { if ($w) { Write-Log "$Main`: Posh-ACME: $w" } }
}

# ---------------------------------------------------------------------------
# Per-domain processing
# ---------------------------------------------------------------------------
function Invoke-DomainEntry {
    param([Parameter(Mandatory)]$Entry)

    $main  = $Entry.Main
    $names = $Entry.Names

    # With no ACME account (only possible in a dry run), there can't be any orders, and
    # Posh-ACME throws instead of returning nothing, so don't ask.
    $order  = $null
    $paCert = $null
    if ($script:HaveAccount) {
        $order = Get-PAOrder -MainDomain $main -ErrorAction SilentlyContinue
        if ($order) { $paCert = Get-PACertificate -MainDomain $main -ErrorAction SilentlyContinue }
    }

    $needsNew = $false
    $reason   = ''
    if (-not $order) {
        $needsNew = $true; $reason = 'no existing order'
    }
    elseif (-not $paCert) {
        $needsNew = $true; $reason = "existing order has no certificate (status: $($order.status))"
    }
    else {
        $orderNames = @(@($order.MainDomain) + @($order.SANs) | Where-Object { $_ } |
            ForEach-Object { "$_".ToLowerInvariant() } | Sort-Object -Unique)
        $wantNames  = @($names | Sort-Object -Unique)
        if (Compare-Object -ReferenceObject $orderNames -DifferenceObject $wantNames) {
            $needsNew = $true; $reason = "names changed (was: $($orderNames -join ', '))"
        }
    }

    if ($needsNew) {
        Write-Log "$main`: new certificate needed - $reason. Names: $($names -join ', ')"
        if ($DryRun) { Write-Log "$main`: [DryRun] would order a new certificate."; return }

        if ($script:Preflight -and -not (Test-AllNames -Names $names)) {
            Write-Log "$main`: preflight failed; order not attempted." -Level Error
            return
        }

        $pw = $null
        $cert = New-PACertificate -Domain $names -Plugin WebRoot -PluginArgs @{ WRPath = $script:WebRoot } `
            -PfxPass $script:PfxPass -AcceptTOS -Force -ErrorAction Stop `
            -WarningVariable pw -WarningAction SilentlyContinue
        Write-PoshAcmeWarnings -Main $main -WarningRecords $pw

        if ($cert) {
            Write-Log "$main`: issued certificate $($cert.Thumbprint), expires $($cert.NotAfter)."
            $script:Renewed.Add("$main (new, expires $($cert.NotAfter))")
        }
        else {
            Write-Log "$main`: New-PACertificate returned no certificate." -Level Error
        }
        return
    }

    # Existing order: let Posh-ACME (and ARI) decide. Run the preflight only when the stored
    # renewal window says renewal is due, so we don't make an HTTP request on every run.
    $renewAfter = ConvertTo-DateOffset $order.RenewAfter
    $looksDue   = $ForceRenew -or ($null -eq $renewAfter) -or ($renewAfter -le [DateTimeOffset]::UtcNow)

    if ($DryRun) {
        if ($looksDue) { Write-Log "$main`: [DryRun] renewal appears due (renew after: $renewAfter)." }
        else           { Write-Log "$main`: [DryRun] not due; renew after $($renewAfter.LocalDateTime). Expires $($paCert.NotAfter)." }
        return
    }

    if ($looksDue -and $script:Preflight -and -not (Test-AllNames -Names $names)) {
        Write-Log "$main`: preflight failed; renewal not attempted." -Level Error
        return
    }

    Set-PAOrder -MainDomain $main -ErrorAction Stop | Out-Null
    $pw = $null
    $renewed = Submit-Renewal -Force:$ForceRenew -ErrorAction Stop -WarningVariable pw -WarningAction SilentlyContinue
    Write-PoshAcmeWarnings -Main $main -WarningRecords $pw

    if ($renewed) {
        $new = @($renewed)[0]
        Write-Log "$main`: renewed. New certificate $($new.Thumbprint), expires $($new.NotAfter)."
        $script:Renewed.Add("$main (expires $($new.NotAfter))")
    }
    else {
        $order = Get-PAOrder -MainDomain $main -ErrorAction SilentlyContinue
        $ra = ConvertTo-DateOffset $order.RenewAfter
        $when = if ($ra) { $ra.LocalDateTime } else { 'unknown' }
        Write-Log "$main`: not due. Renew after $when; current certificate expires $($paCert.NotAfter)."
    }
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
$mutex    = $null
$haveLock = $false
$exitCode = 0

try {
    # Settings
    if (-not (Test-Path $SettingsPath)) { throw "Settings file not found: $SettingsPath" }
    $script:Settings = Get-Content -Path $SettingsPath -Raw | ConvertFrom-Json

    $logDir = Get-SettingValue $script:Settings 'LogDir' (Join-Path $PSScriptRoot 'logs')
    if (-not (Test-Path $logDir)) { New-Item -Path $logDir -ItemType Directory -Force | Out-Null }
    $script:LogFile = Join-Path $logDir ('renew-{0:yyyyMMdd}.log' -f (Get-Date))

    Initialize-EventLog

    # Only one run at a time
    $mutex = New-Object System.Threading.Mutex($false, 'Global\AcmeCertRenewal')
    try { $haveLock = $mutex.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $haveLock = $true }
    if (-not $haveLock) {
        Write-Log 'Another run is already in progress; exiting.'
        return
    }

    $mode = @()
    if ($DryRun)     { $mode += 'DryRun' }
    if ($ForceRenew) { $mode += 'ForceRenew' }
    if ($OnlyDomain) { $mode += "OnlyDomain=$OnlyDomain" }
    Write-Log ("=== Run started{0} ===" -f $(if ($mode) { " (" + ($mode -join ', ') + ")" } else { '' }))

    # Older Windows PowerShell may not offer TLS 1.2 by default (needed for the CA and webhooks).
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $server               = Get-SettingValue $script:Settings 'Server' 'LE_STAGE'
    $contact              = Get-SettingValue $script:Settings 'ContactEmail' $null
    $stateDir             = Get-SettingValue $script:Settings 'StateDir' 'C:\acme\state'
    $script:WebRoot       = Get-SettingValue $script:Settings 'WebRoot' 'C:\acme\webroot'
    $script:CcsPath       = Get-SettingValue $script:Settings 'CcsPath' 'C:\Certs\CCS'
    $pfxPassFile          = Get-SettingValue $script:Settings 'PfxPasswordFile' $null
    $retentionDays        = [int](Get-SettingValue $script:Settings 'LogRetentionDays' 90)
    $script:ExpiryAlertDays = [int](Get-SettingValue $script:Settings 'ExpiryAlertDays' 10)
    $script:Preflight     = [bool](Get-SettingValue $script:Settings 'PreflightCheck' $true)

    if (-not $pfxPassFile -or -not (Test-Path $pfxPassFile)) { throw "PfxPasswordFile is missing or not found: '$pfxPassFile'" }
    $script:PfxPass = (Get-Content -Path $pfxPassFile -Raw).Trim()
    if (-not $script:PfxPass) { throw "PfxPasswordFile '$pfxPassFile' is empty. It must hold the IIS CCS private key password." }

    foreach ($dir in @($stateDir, $script:WebRoot, $script:CcsPath)) {
        if (-not (Test-Path $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
    }

    # Posh-ACME: POSHACME_HOME must be set before the module is imported.
    $env:POSHACME_HOME = $stateDir
    Import-Module Posh-ACME -ErrorAction Stop
    $poshVer = (Get-Module Posh-ACME).Version
    if ($poshVer.Major -lt 4) { throw "Posh-ACME 4.x or later is required (found $poshVer)." }
    Write-Log "Posh-ACME $poshVer; server $server; state $stateDir"

    Set-PAServer $server -ErrorAction Stop

    # ACME account
    $acct = Get-PAAccount -ErrorAction SilentlyContinue
    if (-not $acct) {
        $existing = Get-PAAccount -List -ErrorAction SilentlyContinue | Where-Object { $_.status -eq 'valid' } | Select-Object -First 1
        if ($existing) {
            Set-PAAccount -ID $existing.id -ErrorAction Stop | Out-Null
            $acct = $existing
        }
        elseif ($DryRun) {
            Write-Log '[DryRun] No ACME account exists yet; one would be created.'
        }
        else {
            if (-not $contact) { throw 'No ACME account exists and ContactEmail is not set in settings.json.' }
            $acct = New-PAAccount -Contact $contact -AcceptTOS -ErrorAction Stop
            Write-Log "Created ACME account $($acct.id) for $contact."
        }
    }
    $script:HaveAccount = [bool]$acct
    if ($acct) { Write-Log "Using ACME account $($acct.id) ($($acct.status))." }

    # Domains
    if (-not (Test-Path $DomainsPath)) { throw "Domain list not found: $DomainsPath" }
    $entries = Read-DomainList -Path $DomainsPath
    $targets = @($entries | Where-Object { $_.Enabled })
    if ($OnlyDomain) { $targets = @($targets | Where-Object { $_.Main -eq $OnlyDomain.Trim().ToLowerInvariant() }) }
    $disabledCount = @($entries | Where-Object { -not $_.Enabled }).Count
    Write-Log "Processing $($targets.Count) certificate(s); $disabledCount disabled entr$(if ($disabledCount -eq 1) {'y'} else {'ies'}) skipped."
    if ($OnlyDomain -and $targets.Count -eq 0) { Write-Log "No enabled entry with main name '$OnlyDomain'." -Level Warn }

    foreach ($entry in $targets) {
        try {
            Invoke-DomainEntry -Entry $entry
        }
        catch {
            Write-Log "$($entry.Main): $($_.Exception.Message)" -Level Error
        }

        try {
            Sync-Deployment -Entry $entry
            Test-DeployedExpiry -Entry $entry
        }
        catch {
            Write-Log "$($entry.Main): deployment check failed. $($_.Exception.Message)" -Level Error
        }
    }

    # Log cleanup
    Get-ChildItem -Path $logDir -Filter 'renew-*.log' -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$retentionDays) } |
        Remove-Item -Force -ErrorAction SilentlyContinue
}
catch {
    Write-Log "Run aborted: $($_.Exception.Message)" -Level Error
}
finally {
    $summary = "Run finished: $($script:Renewed.Count) issued/renewed, $($script:Warnings.Count) warning(s), $($script:Errors.Count) error(s)."
    if ($haveLock -or $script:Errors.Count -gt 0) { Write-Log $summary }

    $hostName = $env:COMPUTERNAME
    if ($script:Errors.Count -gt 0 -or $script:Warnings.Count -gt 0) {
        $body = @()
        if ($script:Errors.Count)   { $body += 'ERRORS:';   $body += ($script:Errors   | ForEach-Object { "  - $_" }) }
        if ($script:Warnings.Count) { $body += 'WARNINGS:'; $body += ($script:Warnings | ForEach-Object { "  - $_" }) }
        if ($script:Renewed.Count)  { $body += 'RENEWED:';  $body += ($script:Renewed  | ForEach-Object { "  - $_" }) }
        $body += ''; $body += "Log: $script:LogFile"
        $level = if ($script:Errors.Count) { 'FAILED' } else { 'warnings' }
        if (-not $DryRun -and $script:Settings) { Send-Alert -Subject "[$hostName] Certificate renewal $level" -Body ($body -join "`n") }
    }
    elseif ($script:Renewed.Count -gt 0 -and $script:Settings -and $script:Settings.Alert -and $script:Settings.Alert.NotifyOnRenewal) {
        $body = @('Certificates issued/renewed:') + ($script:Renewed | ForEach-Object { "  - $_" })
        Send-Alert -Subject "[$hostName] Certificates renewed" -Body ($body -join "`n")
    }

    if ($haveLock) {
        $type = if ($script:Errors.Count) { 'Error' } elseif ($script:Warnings.Count) { 'Warning' } else { 'Information' }
        Write-EventSummary -Message $summary -Type $type -Id 1000
    }

    if ($mutex) {
        if ($haveLock) { try { $mutex.ReleaseMutex() } catch { } }
        $mutex.Dispose()
    }

    if ($script:Errors.Count -gt 0) { $exitCode = 1 }
}

exit $exitCode
