# ─────────────────────────────────────────────────────────────────────────────
# Get-ExternalRDPConnections.ps1
#
# Audits Windows Event Log for RDP (Remote Desktop) connection attempts
# originating from external, publicly routable IP addresses.
#
# How it works:
#   - Reads Event ID 1149 from the TerminalServices-RemoteConnectionManager
#     operational log.  This event is recorded for every RDP network connection
#     before authentication, making it ideal for detecting unauthorised access
#     attempts as well as successful logins.
#   - Extracts the source IP address from each event and passes it through
#     Is-PrivateIP, which checks against all RFC 1918 private ranges, loopback,
#     and APIPA.  Any address that does not match those ranges is considered
#     external / routable and is included in the results.
#
# Requirements:
#   - Must be run as Administrator (Event Log access).
#   - Windows Server 2016 / 2019 / 2022 or Windows 10/11.
#   - Event ID 1149 logging must be enabled (see README for instructions).
#
# Usage:
#   .\Get-ExternalRDPConnections.ps1
#   .\Get-ExternalRDPConnections.ps1 -ExportCsv "C:\Logs\external-rdp.csv"
#   .\Get-ExternalRDPConnections.ps1 -MaxEvents 500
#   .\Get-ExternalRDPConnections.ps1 -Since (Get-Date).AddDays(-7)
#
# Parameters:
#   -ExportCsv  <path>    Optional. Save results to a CSV file at the given path.
#   -MaxEvents  <int>     Optional. Maximum number of events to read from the log.
#                         Defaults to 10000. Use 0 to read all available events.
#   -Since      <datetime> Optional. Only return events after this date/time.
#                         Defaults to no lower bound (all available history).
# ─────────────────────────────────────────────────────────────────────────────

[CmdletBinding()]
param(
    [string]   $ExportCsv = "",
    [int]      $MaxEvents = 10000,
    [datetime] $Since     = [datetime]::MinValue
)

# ─── Private IP Detection ─────────────────────────────────────────────────────
# Returns $true if the given IP string falls within any non-routable range:
#   10.0.0.0/8        RFC 1918 - Class A private
#   172.16.0.0/12     RFC 1918 - Class B private  (172.16.x.x – 172.31.x.x)
#   192.168.0.0/16    RFC 1918 - Class C private
#   127.0.0.0/8       Loopback
#   169.254.0.0/16    APIPA (Automatic Private IP Addressing / link-local)
# Any address not matching these ranges is considered publicly routable.

function Is-PrivateIP {
    param([string]$ip)
    try {
        $addr  = [System.Net.IPAddress]::Parse($ip)
        $bytes = $addr.GetAddressBytes()
    } catch {
        return $true  # unparseable address — exclude from results
    }

    if ($bytes[0] -eq 10)                                                        { return $true }  # 10.0.0.0/8
    if ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31)          { return $true }  # 172.16.0.0/12
    if ($bytes[0] -eq 192 -and $bytes[1] -eq 168)                                { return $true }  # 192.168.0.0/16
    if ($bytes[0] -eq 127)                                                        { return $true }  # 127.0.0.0/8 loopback
    if ($bytes[0] -eq 169 -and $bytes[1] -eq 254)                                { return $true }  # 169.254.0.0/16 APIPA
    return $false
}

# ─── Event Log Query ──────────────────────────────────────────────────────────
# Event ID 1149 is written by the Remote Connection Manager when a client
# establishes the RDP network layer — before Windows authenticates the user.
# This means it captures both successful and failed login attempts, and crucially
# records the source IP even when the attacker provides wrong credentials.
#
# The event XML contains three named Data fields:
#   Param1 — Username supplied by the connecting client (may be blank)
#   Param2 — Domain
#   Param3 — Source IP address

$logName = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"

# Verify the log exists and is enabled before attempting to read it
try {
    $logInfo = Get-WinEvent -ListLog $logName -ErrorAction Stop
    if (-not $logInfo.IsEnabled) {
        Write-Warning "Event log '$logName' is not enabled."
        Write-Warning "Run the following to enable it:"
        Write-Warning '  wevtutil sl "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational" /e:true'
        exit 1
    }
} catch {
    Write-Error "Cannot access log '$logName'. Ensure you are running as Administrator."
    exit 1
}

# Build the Get-WinEvent parameter hashtable dynamically so we can
# conditionally add the -MaxEvents and date filter arguments
$filterHash = @{ LogName = $logName; Id = 1149 }
if ($Since -ne [datetime]::MinValue) {
    $filterHash['StartTime'] = $Since
}

$getParams = @{ FilterHashtable = $filterHash; ErrorAction = 'SilentlyContinue' }
if ($MaxEvents -gt 0) {
    $getParams['MaxEvents'] = $MaxEvents
}

Write-Host "Reading Event ID 1149 from '$logName'..." -ForegroundColor Cyan

$events = Get-WinEvent @getParams

if (-not $events) {
    Write-Host "No Event ID 1149 records found." -ForegroundColor Yellow
    exit 0
}

Write-Host "Found $($events.Count) event(s). Filtering for external IPs..." -ForegroundColor Cyan

# ─── Parse and Filter ─────────────────────────────────────────────────────────
# XML namespace used by all Windows event log entries
$ns = @{ e = "http://schemas.microsoft.com/win/2004/08/events/event" }

$results = $events | ForEach-Object {
    $xml    = [xml]$_.ToXml()
    $user   = (Select-Xml -Xml $xml -XPath "//e:Data[@Name='Param1']" -Namespace $ns).Node.InnerText
    $domain = (Select-Xml -Xml $xml -XPath "//e:Data[@Name='Param2']" -Namespace $ns).Node.InnerText
    $ip     = (Select-Xml -Xml $xml -XPath "//e:Data[@Name='Param3']" -Namespace $ns).Node.InnerText

    if (-not (Is-PrivateIP $ip)) {
        [PSCustomObject]@{
            Time   = $_.TimeCreated
            User   = if ($user)   { $user }   else { "(none)" }
            Domain = if ($domain) { $domain } else { "(none)" }
            SrcIP  = $ip
        }
    }
} | Sort-Object Time -Descending

# ─── Output ───────────────────────────────────────────────────────────────────

if (-not $results) {
    Write-Host "No external RDP connections found in the queried events." -ForegroundColor Green
    exit 0
}

Write-Host "`nExternal RDP Connections: $($results.Count)" -ForegroundColor Yellow
$results | Format-Table -AutoSize

if ($ExportCsv) {
    $results | Export-Csv -Path $ExportCsv -NoTypeInformation
    Write-Host "Results exported to: $ExportCsv" -ForegroundColor Green
}
