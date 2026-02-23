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
#   -ExportCsv  <path>     Optional. Save results to a CSV file at the given path.
#   -MaxEvents  <int>      Optional. Maximum number of events to read from the log.
#                          Defaults to 10000. Use 0 to read all available events.
#   -Since      <datetime> Optional. Only return events after this date/time.
#                          Defaults to no lower bound (all available history).
# ─────────────────────────────────────────────────────────────────────────────

# CmdletBinding enables common PowerShell parameters such as -Verbose, -Debug,
# and -ErrorAction to work automatically on this script.
[CmdletBinding()]
param(
    # Path for optional CSV export.  Empty string means no export.
    [string]   $ExportCsv = "",

    # Cap the number of events retrieved to avoid overwhelming memory on busy
    # servers with large logs.  Set to 0 to remove the cap entirely.
    [int]      $MaxEvents = 10000,

    # When provided, only events timestamped after this value are returned.
    # [datetime]::MinValue is used as a sentinel meaning "no lower bound".
    [datetime] $Since     = [datetime]::MinValue
)

# ─────────────────────────────────────────────────────────────────────────────
# FUNCTION: Is-PrivateIP
#
# Purpose:
#   Determines whether a given IPv4 address string belongs to a non-routable
#   (private) range.  Returns $true for private/local addresses so the caller
#   can skip them; returns $false for publicly routable addresses.
#
# Private ranges checked (per RFC 1918 and related standards):
#
#   10.0.0.0/8         — Class A private block.
#                        Any address where the first octet is 10.
#
#   172.16.0.0/12      — Class B private block.
#                        First octet is 172 AND second octet is 16–31.
#                        Covers 172.16.x.x through 172.31.x.x.
#
#   192.168.0.0/16     — Class C private block.
#                        First octet is 192 AND second octet is 168.
#
#   127.0.0.0/8        — Loopback range (localhost).
#                        Any address whose first octet is 127.
#
#   169.254.0.0/16     — APIPA / link-local (Automatic Private IP Addressing).
#                        Assigned by Windows when DHCP is unreachable.
#                        First octet 169, second octet 254.
#
# Why byte comparison rather than subnet math?
#   Working directly on the byte array returned by GetAddressBytes() avoids
#   integer overflow edge cases and is faster than converting to a DWORD and
#   applying a bitmask — important when processing thousands of events.
#
# Error handling:
#   If the IP string cannot be parsed (e.g. blank, malformed, or an IPv6
#   address), the catch block returns $true to exclude it from results rather
#   than crashing the pipeline.
# ─────────────────────────────────────────────────────────────────────────────
function Is-PrivateIP {
    param(
        # The IP address string to evaluate (e.g. "203.0.113.5")
        [string]$ip
    )

    # Attempt to parse the string into a .NET IPAddress object so we can
    # access the raw bytes without any string manipulation.
    try {
        $addr  = [System.Net.IPAddress]::Parse($ip)

        # GetAddressBytes() returns a byte array in network (big-endian) order:
        #   $bytes[0] = first (leftmost) octet
        #   $bytes[1] = second octet
        #   $bytes[2] = third octet
        #   $bytes[3] = fourth (rightmost) octet
        $bytes = $addr.GetAddressBytes()
    } catch {
        # Unparseable string — treat as private/unknown and exclude from results
        return $true
    }

    # ── RFC 1918 / reserved range checks ──────────────────────────────────────

    # 10.0.0.0/8  — entire first octet must equal 10
    if ($bytes[0] -eq 10) { return $true }

    # 172.16.0.0/12  — first octet 172, second octet in range 16–31
    # The /12 mask means the upper 12 bits are fixed: 10101100 0001xxxx
    # which is exactly 172.16 through 172.31 in the first two octets.
    if ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) { return $true }

    # 192.168.0.0/16  — first two octets must be exactly 192 and 168
    if ($bytes[0] -eq 192 -and $bytes[1] -eq 168) { return $true }

    # 127.0.0.0/8  — loopback; any address starting with 127
    if ($bytes[0] -eq 127) { return $true }

    # 169.254.0.0/16  — APIPA link-local; first two octets 169 and 254
    if ($bytes[0] -eq 169 -and $bytes[1] -eq 254) { return $true }

    # Address did not match any private range — it is publicly routable
    return $false
}

# ─────────────────────────────────────────────────────────────────────────────
# SECTION: Event Log Validation
#
# Before querying events we confirm that:
#   a) The TerminalServices-RemoteConnectionManager/Operational log exists on
#      this machine (it is present on all supported Windows versions).
#   b) The log is currently enabled.  On a freshly built server this log is
#      disabled by default and must be turned on with wevtutil.
#
# Why Event ID 1149?
#   The Remote Connection Manager fires this event the moment an RDP client
#   completes the initial network handshake, BEFORE the Windows login prompt
#   is shown.  This makes it uniquely valuable:
#     - It captures the source IP of every connection attempt, even those that
#       never reach the authentication stage (e.g. port scanners, bots).
#     - The username field (Param1) may be blank at this stage — that is normal
#       and does not indicate a problem with the log.
#
# The event XML structure for ID 1149 looks like:
#   <EventData>
#     <Data Name="Param1">username</Data>   <!-- connecting user, may be empty -->
#     <Data Name="Param2">domain</Data>     <!-- domain, may be empty          -->
#     <Data Name="Param3">192.0.2.1</Data>  <!-- source IP address             -->
#   </EventData>
# ─────────────────────────────────────────────────────────────────────────────

# Full log name as it appears in Event Viewer / wevtutil
$logName = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"

# Get-WinEvent -ListLog retrieves metadata about the log without reading events.
# -ErrorAction Stop converts any error (e.g. access denied, log not found) into
# a terminating exception so our catch block can handle it cleanly.
try {
    $logInfo = Get-WinEvent -ListLog $logName -ErrorAction Stop

    # IsEnabled = $false means the log exists but is not collecting events.
    # Warn the operator and exit rather than silently returning zero results.
    if (-not $logInfo.IsEnabled) {
        Write-Warning "Event log '$logName' is not enabled."
        Write-Warning "Run the following command as Administrator to enable it:"
        Write-Warning '  wevtutil sl "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational" /e:true'
        exit 1
    }
} catch {
    # Most common cause: script not running as Administrator.
    # Less common: the log genuinely does not exist (very old Windows version).
    Write-Error "Cannot access log '$logName'. Ensure you are running as Administrator."
    exit 1
}

# ─────────────────────────────────────────────────────────────────────────────
# SECTION: Build the Event Query
#
# Get-WinEvent supports a FilterHashtable parameter that is more efficient than
# -FilterXPath for simple queries because it lets the Event Log service filter
# on the server side before returning data to PowerShell.
#
# We build the hashtable dynamically rather than with a fixed literal so that
# the optional -Since date filter and -MaxEvents cap can be applied or omitted
# based on what the caller passed in.
#
# Splatting (@getParams) keeps the Get-WinEvent call readable regardless of how
# many optional parameters are active.
# ─────────────────────────────────────────────────────────────────────────────

# Base filter: always target this specific log and event ID
$filterHash = @{
    LogName = $logName
    Id      = 1149        # RDP pre-authentication network connection event
}

# Add a StartTime constraint only when the caller provided a -Since value.
# [datetime]::MinValue is our "not set" sentinel — if $Since equals MinValue
# the user did not pass -Since and we should read all available history.
if ($Since -ne [datetime]::MinValue) {
    $filterHash['StartTime'] = $Since
}

# Start building the splatted parameter hashtable for Get-WinEvent.
# SilentlyContinue suppresses the non-terminating error emitted when the log
# contains no matching events (which we handle ourselves below).
$getParams = @{
    FilterHashtable = $filterHash
    ErrorAction     = 'SilentlyContinue'
}

# Only add -MaxEvents when the caller wants a cap (MaxEvents > 0).
# Get-WinEvent returns events newest-first, so this naturally gives the most
# recent N events rather than the oldest N.
if ($MaxEvents -gt 0) {
    $getParams['MaxEvents'] = $MaxEvents
}

Write-Host "Reading Event ID 1149 from '$logName'..." -ForegroundColor Cyan

# Execute the query.  The result is an array of [System.Diagnostics.Eventing.Reader.EventLogRecord]
# objects, or $null if no matching events were found.
$events = Get-WinEvent @getParams

# Exit early with a clear message rather than continuing with a null collection
if (-not $events) {
    Write-Host "No Event ID 1149 records found." -ForegroundColor Yellow
    exit 0
}

Write-Host "Found $($events.Count) event(s). Filtering for external IPs..." -ForegroundColor Cyan

# ─────────────────────────────────────────────────────────────────────────────
# SECTION: Parse Events and Filter for External IPs
#
# Each EventLogRecord exposes its fields as structured XML via .ToXml().
# We use Select-Xml with an XPath expression to pull the named Data elements
# rather than relying on positional index — this is more robust if Microsoft
# ever changes the event schema.
#
# XPath used:   //e:Data[@Name='ParamN']
#   //          — search anywhere in the document
#   e:Data      — a <Data> element in the Windows event namespace
#   [@Name='X'] — whose Name attribute equals X
#
# The XML namespace URI for all Windows event log entries is:
#   http://schemas.microsoft.com/win/2004/08/events/event
# Without declaring this namespace prefix, XPath queries against the document
# return nothing because the default namespace is not inherited by XPath.
#
# Output object:
#   Each matching event produces a [PSCustomObject] with four properties:
#     Time   — DateTime the event was recorded by the OS
#     User   — Username provided by the RDP client (may be "(none)" if blank)
#     Domain — Domain provided by the client (may be "(none)" if blank)
#     SrcIP  — Source IP address (confirmed external by Is-PrivateIP)
#
# Results are sorted newest-first so the most recent connections appear at the
# top of the console output and the top of the CSV file.
# ─────────────────────────────────────────────────────────────────────────────

# Namespace prefix 'e' mapped to the Windows event schema URI.
# Must be passed to every Select-Xml call that queries this document.
$ns = @{ e = "http://schemas.microsoft.com/win/2004/08/events/event" }

$results = $events | ForEach-Object {

    # Convert the EventLogRecord to an [xml] (XmlDocument) so we can use
    # Select-Xml / XPath to extract named fields.
    $xml = [xml]$_.ToXml()

    # Extract the three payload fields from the event's <EventData> section.
    # .Node.InnerText returns the text content of the matched element,
    # or $null if the XPath expression matched nothing.
    $user   = (Select-Xml -Xml $xml -XPath "//e:Data[@Name='Param1']" -Namespace $ns).Node.InnerText
    $domain = (Select-Xml -Xml $xml -XPath "//e:Data[@Name='Param2']" -Namespace $ns).Node.InnerText
    $ip     = (Select-Xml -Xml $xml -XPath "//e:Data[@Name='Param3']" -Namespace $ns).Node.InnerText

    # Pass the source IP to Is-PrivateIP.  Only emit an output object when
    # the function returns $false (i.e. the IP is publicly routable).
    # Returning nothing from a ForEach-Object block suppresses that iteration
    # from the pipeline — effectively filtering it out without a separate step.
    if (-not (Is-PrivateIP $ip)) {
        [PSCustomObject]@{
            Time   = $_.TimeCreated                              # native DateTime, formats well in Format-Table
            User   = if ($user)   { $user }   else { "(none)" } # blank at pre-auth stage is normal
            Domain = if ($domain) { $domain } else { "(none)" }
            SrcIP  = $ip
        }
    }

} | Sort-Object Time -Descending   # newest connections at the top

# ─────────────────────────────────────────────────────────────────────────────
# SECTION: Output Results
#
# Console output uses Format-Table -AutoSize so column widths adjust to the
# widest value rather than being truncated at fixed widths.
#
# CSV export uses -NoTypeInformation to suppress the #TYPE header line that
# PowerShell adds by default — that header is not standard CSV and confuses
# Excel and most log analysis tools.
# ─────────────────────────────────────────────────────────────────────────────

# If every event came from a private IP, $results will be empty.
# Treat this as a clean result (green) rather than an error.
if (-not $results) {
    Write-Host "No external RDP connections found in the queried events." -ForegroundColor Green
    exit 0
}

# Display the count as a summary headline before the table
Write-Host "`nExternal RDP Connections: $($results.Count)" -ForegroundColor Yellow

# Format-Table -AutoSize measures all values before rendering so columns are
# wide enough for the data.  For large result sets this buffers everything in
# memory first — acceptable here since we already loaded all events above.
$results | Format-Table -AutoSize

# Write to CSV only when the caller provided a -ExportCsv path.
# An empty string is falsy in PowerShell, so no explicit $null check needed.
if ($ExportCsv) {
    $results | Export-Csv -Path $ExportCsv -NoTypeInformation
    Write-Host "Results exported to: $ExportCsv" -ForegroundColor Green
}
