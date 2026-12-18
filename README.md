# ACME Certificate Renewal

This repository contains a Windows PowerShell 5.1 script that renews Let's Encrypt certificates with [Posh-ACME](https://posh.acme/) and deploys them to an IIS Centralized Certificate Store (CCS).

The script:

- Processes enabled certificates from `domains.json`.
- Uses HTTP-01 challenges from a shared IIS webroot.
- Uses Posh-ACME renewal scheduling and ACME Renewal Information (ARI) when available.
- Publishes a PFX for every DNS name to `<CcsPath>\<name>.pfx`.
- Uses atomic file replacement so IIS does not read a partially copied PFX.
- Writes daily logs, Windows Application event log entries, and optional webhook/email alerts.
- Uses a single-run mutex to prevent overlapping executions.
- Exits with `0` on success and `1` if an error occurred.

> [!IMPORTANT]
> Run certificate issuance and renewal from an administrator PowerShell session. This script also requires Posh-ACME 4.x or later.

## Repository layout

| Path | Purpose |
| --- | --- |
| `Update-Certificates.ps1` | Main certificate issuance, renewal, deployment, and alerting script |
| `settings.json` | Paths, ACME server, PFX password file, logging, and alert configuration |
| `domains.json` | Main domains and subject alternative names to manage |
| `secrets/pfxpass.txt` | IIS CCS private key password (keep outside source control) |
| `webroot/.well-known/acme-challenge/` | Public HTTP-01 challenge directory |

## Prerequisites

- Windows with PowerShell 5.1 or better. I'd suggest installing the latest version of Powershell.
- An account or service identity with administrator privileges
- IIS capable of serving the shared webroot over public port 80
- DNS records for every configured name pointing to the IIS server
- Posh-ACME 4.x or later
- A PFX password file with the same password used for IIS CCS PFX private keys
- Network access to the ACME server and any configured alert endpoints

Install Posh-ACME if it is not already present:

```powershell
Install-Module Posh-ACME -Scope AllUsers -MinimumVersion 4.0
```

## Quick start

1. Update `settings.json` for your environment.
2. Update `domains.json` with the names to manage.
3. Confirm that `<WebRoot>\.well-known\acme-challenge\` is reachable over HTTP for every configured DNS name.
4. Protect the PFX password file.
5. Run a dry run:

   ```powershell
   .\Update-Certificates.ps1 -DryRun
   ```
   You may not be able to do a Dry Run without the account which automatically gets created when doing a regular run. Perhaps do a LE_STAGE run first on one domain.

6. Issue the first certificates:

   ```powershell
   .\Update-Certificates.ps1
   ```

7. Schedule the script to run at least once per day.

## Configuration

### `settings.json`

```json
{
  "Server": "LE_STAGE",
  "ContactEmail": "admin@example.com",
  "StateDir": "C:\\acme\\state",
  "WebRoot": "C:\\acme\\webroot",
  "CcsPath": "C:\\Certs\\CCS",
  "PfxPasswordFile": "C:\\acme\\secrets\\pfxpass.txt",
  "LogDir": "C:\\acme\\logs",
  "LogRetentionDays": 90,
  "ExpiryAlertDays": 10,
  "PreflightCheck": true,
  "Alert": {
    "NotifyOnRenewal": false,
    "WebhookUrl": "",
    "Smtp": {
      "Server": "",
      "Port": 587,
      "UseSsl": true,
      "From": "",
      "To": "",
      "UserName": "",
      "PasswordFile": ""
    }
  }
}
```

| Setting | Description |
| --- | --- |
| `Server` | Posh-ACME server name or identifier. Use `LE_PROD` for production after testing; `LE_STAGE` is suitable for staging. |
| `ContactEmail` | ACME account contact. Required only when creating a new account. |
| `StateDir` | Persistent Posh-ACME account, order, and certificate state. |
| `WebRoot` | IIS-visible directory used for HTTP-01 challenge files. |
| `CcsPath` | Destination for `<name>.pfx` files consumed by IIS CCS. |
| `PfxPasswordFile` | Plain-text file containing only the PFX password, with no extra password prompt or newline. |
| `LogDir` | Directory for daily `renew-yyyyMMdd.log` files. |
| `LogRetentionDays` | Delete daily renewal logs older than this many days. |
| `ExpiryAlertDays` | Warn when a deployed PFX has fewer than this many days remaining. |
| `PreflightCheck` | Verify HTTP challenge delivery before new issuances and due renewals. |
| `Alert.NotifyOnRenewal` | Send an informational alert after successful issuance or renewal. |
| `Alert.WebhookUrl` | Optional Slack-compatible, Teams-compatible, or Discord-compatible webhook URL. |
| `Alert.Smtp` | Optional SMTP settings. `PasswordFile` is also read as plain text. |

### `domains.json`

```json
[
  {
    "main": "example.com",
    "sans": ["www.example.com", "secure.example.com"],
    "enabled": true
  },
  {
    "main": "internal.example.com",
    "sans": [],
    "enabled": false
  }
]
```

- `main` is the Posh-ACME order and PFX identity.
- `sans` contains additional subject alternative names.
- The main name and SANs must be unique across entries.
- A duplicate or invalid name causes that entry to be skipped.
- Wildcard names are not supported because the script uses HTTP-01.
- Set `enabled` to `false` to retain an entry without processing it.

## HTTP-01 preflight and IIS

Before issuing or renewing, the script can create a temporary file in:

```text
<WebRoot>\.well-known\acme-challenge\
```

It then requests `http://<name>/.well-known/acme-challenge/<token>` and verifies that the same token is returned. The temporary file is removed afterward.

Every configured name must:

- Resolve to the public or otherwise reachable web-facing address of this server.
- Be accessible over plain HTTP on port 80.
- Reach the shared webroot without redirects.
- Be covered by IIS and the Windows firewall/hosting network rules.

The following IIS web.config in the `.well-known` hierarchy can help serve extensionless challenge files:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.webServer>
    <staticContent>
      <mimeMap fileExtension="." mimeType="text/plain" />
    </staticContent>
  </system.webServer>
</configuration>
```

Review the existing web.config under `webroot/.well-known/` before applying equivalent settings.

## Command-line usage

```powershell
.\Update-Certificates.ps1
.\Update-Certificates.ps1 -DryRun
.\Update-Certificates.ps1 -OnlyDomain example.com
.\Update-Certificates.ps1 -OnlyDomain example.com -ForceRenew
.\Update-Certificates.ps1 -SettingsPath C:\acme\settings.json -DomainsPath C:\acme\domains.json
```

| Parameter | Behavior |
| --- | --- |
| `SettingsPath` | Settings JSON path. Defaults to `settings.json` beside the script. |
| `DomainsPath` | Domain JSON path. Defaults to `domains.json` beside the script. |
| `OnlyDomain` | Process only an enabled entry matching this exact main name. |
| `ForceRenew` | Pass the force option to Posh-ACME. Use sparingly due to CA rate limits. |
| `DryRun` | Log intended work without contacting the CA or deploying PFX files. |

PowerShell help is available through:

```powershell
Get-Help .\Update-Certificates.ps1 -Detailed
```

## Scheduling

A Windows Scheduled Task can run the script daily. Configure it to:

- Run with an administrator account.
- Use `PowerShell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\path\to\Update-Certificates.ps1"` as the action.
- Set the start-in directory to the repository folder.
- Use a repeatable schedule, such as once per day outside peak traffic.
- Run whether or not a user is logged on.
- Allow the task to store the service account's credentials securely.

Example action fields:

```text
Program/script: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
Arguments: -NoProfile -ExecutionPolicy Bypass -File "C:\path\to\acme\Update-Certificates.ps1"
Start in: C:\path\to\acme
```

The script has a machine-wide mutex, so only one named run can execute at once.

## Outputs and alerts

For each run, the script writes:

- A console log.
- `renew-yyyyMMdd.log` in the configured `LogDir`.
- Warning or error entries in the Windows Application event log under source `AcmeCertRenewal`.
- An optional webhook or email alert for warnings and errors.
- An optional success alert when `NotifyOnRenewal` is enabled.

The PFX files are deployed only when the destination thumbprint differs from the current Posh-ACME certificate. The script also verifies deployed PFX readability and expiration as a backstop.

## Security

- Add secrets and runtime state to `.gitignore`; do not commit PFX passwords, SMTP passwords, private keys, or Posh-ACME state.
- Restrict ACLs on `pfxpass.txt`, Posh-ACME state, the CCS folder, and log files.
- Restrict the PFX password file to the scheduled task/service identity and administrators.
- Prefer a dedicated least-privilege scheduled task identity that can write the CCS and challenge directories.
- Rotate the PFX password and the password file together.
- Use production Let's Encrypt (`LE_PROD`) only after dry runs and staging tests.
- HTTP-01 only supports regular names, not wildcard certificates.

## Troubleshooting

### Posh-ACME is not installed or is too old

Install 4.x or later and rerun:

```powershell
Install-Module Posh-ACME -Scope AllUsers -MinimumVersion 4.0
```

### Preflight fails

Check DNS, IIS bindings, port 80 firewall rules, the webroot path, redirects, and host-name routing. Test with one name:

```powershell
.\Update-Certificates.ps1 -OnlyDomain example.com -DryRun
```

### PFX password error

Ensure `PfxPasswordFile` points to a readable file and that it contains exactly the password used to protect PFX private keys. Also verify that the scheduled task identity can read the file.

### Certificate is not deployed

Check the log and verify that:

- The Posh-ACME PFX exists.
- The certificate covers every requested name.
- The CCS folder exists and is writable.
- IIS can read the PFX files.

### ACME rate limits

Avoid `-ForceRenew` and repeated issuance while diagnosing failures. Use staging first.
