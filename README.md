# RDPAudit

PowerShell tools for auditing Remote Desktop (RDP / port 3389) connections on Windows Server, with a focus on detecting connections from **external, publicly routable IP addresses**.

---

## Why this matters

RDP is one of the most commonly attacked services on Windows servers. Knowing whether connection attempts are coming from inside your network or from the public internet is the first step in identifying unauthorised access, brute-force attacks, and compromised credentials.

---

## How it works

Windows logs every RDP network connection (before authentication) as **Event ID 1149** in the `TerminalServices-RemoteConnectionManager/Operational` log. This event records the source IP address, making it possible to filter for external addresses.

The script tests each source IP against all non-routable RFC 1918 ranges:

| Range | Description |
|---|---|
| `10.0.0.0/8` | RFC 1918 Class A private |
| `172.16.0.0 – 172.31.255.255` | RFC 1918 Class B private |
| `192.168.0.0/16` | RFC 1918 Class C private |
| `127.0.0.0/8` | Loopback |
| `169.254.0.0/16` | APIPA / link-local |

Any address **not** in these ranges is considered publicly routable and is included in the results.

---

## Prerequisites

- Windows Server 2016 / 2019 / 2022 (or Windows 10/11)
- PowerShell 5.1 or later
- **Must be run as Administrator**
- Event ID 1149 logging enabled (see below)

### Enable Event ID 1149 logging

Run once in an elevated command prompt or PowerShell:

```cmd
wevtutil sl "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational" /e:true
```

Also ensure logon auditing is active (captures authentication success/failure in the Security log):

```cmd
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
```

---

## Script

### `Get-ExternalRDPConnections.ps1`

Reads Event ID 1149 from the Terminal Services log and outputs only the connections that originated from external IP addresses.

#### Usage

```powershell
# Basic — display results in the console
.\Get-ExternalRDPConnections.ps1

# Export results to CSV
.\Get-ExternalRDPConnections.ps1 -ExportCsv "C:\Logs\external-rdp.csv"

# Limit to the last 500 events
.\Get-ExternalRDPConnections.ps1 -MaxEvents 500

# Only show events from the last 7 days
.\Get-ExternalRDPConnections.ps1 -Since (Get-Date).AddDays(-7)

# Combine: last 7 days, export to CSV
.\Get-ExternalRDPConnections.ps1 -Since (Get-Date).AddDays(-7) -ExportCsv "C:\Logs\external-rdp.csv"
```

#### Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-ExportCsv` | string | *(none)* | Path to save results as a CSV file |
| `-MaxEvents` | int | `10000` | Max events to read from the log. Use `0` for all |
| `-Since` | datetime | *(all history)* | Only include events after this date/time |

#### Example output

```
External RDP Connections: 3

Time                  User      Domain  SrcIP
----                  ----      ------  -----
2025-11-14 03:22:11   admin     (none)  185.220.101.47
2025-11-13 22:45:03   (none)    (none)  45.129.56.200
2025-11-13 18:10:55   gganote   CORP    203.0.113.12
```

---

## Related Event IDs

For a fuller picture of RDP activity, cross-reference with these events in **Event Viewer**:

| Log | Event ID | Meaning |
|---|---|---|
| `Security` | 4624 (Logon Type 10) | Successful RDP logon |
| `Security` | 4625 | Failed logon attempt |
| `Security` | 4634 / 4647 | Logoff |
| `TerminalServices-LocalSessionManager/Operational` | 21 | Session logon |
| `TerminalServices-LocalSessionManager/Operational` | 23 | Session logoff |
| `TerminalServices-LocalSessionManager/Operational` | 24 | Session disconnected |
| `TerminalServices-LocalSessionManager/Operational` | 25 | Session reconnected |
| `TerminalServices-RemoteConnectionManager/Operational` | **1149** | Network connection (source IP, pre-auth) |

---

## Hardening recommendations

If you are seeing external RDP connections you did not expect:

1. **Restrict RDP access** — use Windows Firewall to allow port 3389 from trusted IP ranges only.
2. **Enable Network Level Authentication (NLA)** — requires credentials before a session is established.
3. **Use a VPN** — place RDP behind a VPN so it is never exposed directly to the internet.
4. **Enable Account Lockout Policy** — limits brute-force attempts.
5. **Change the RDP port** — security through obscurity alone, but reduces automated scanning noise.

---

## License

MIT
