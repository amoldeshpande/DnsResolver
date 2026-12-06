param(
    [string]$Server = "127.0.0.1",
    [int]$Port = 1053,
    [string]$Domain = "example.com",
    [ValidateSet("UDP", "TCP")]
    [string]$Protocol = "UDP",
    [int]$TimeoutMilliseconds = 3000
)

$ErrorActionPreference = "Stop"

function New-DnsQuery([string]$Name) {
    $labels = $Name.TrimEnd(".").Split(".")
    $question = [System.Collections.Generic.List[byte]]::new()
    foreach ($label in $labels) {
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($label)
        if ($bytes.Length -eq 0 -or $bytes.Length -gt 63) {
            throw "Invalid DNS label: $label"
        }
        $question.Add([byte]$bytes.Length)
        $question.AddRange($bytes)
    }
    $question.Add(0)
    $question.AddRange([byte[]](0, 1, 0, 1))

    $packet = [byte[]]::new(12 + $question.Count)
    $packet[0] = 0x4A
    $packet[1] = 0x2B
    $packet[2] = 1
    $packet[5] = 1
    $question.CopyTo($packet, 12)
    return ,$packet
}

$query = New-DnsQuery $Domain
$client = $null

try {
    if ($Protocol -eq "UDP") {
        $address = [System.Net.IPAddress]::Parse($Server)
        $client = [System.Net.Sockets.UdpClient]::new($address.AddressFamily)
        $client.Client.ReceiveTimeout = $TimeoutMilliseconds
        $endpoint = [System.Net.IPEndPoint]::new($address, $Port)
        [void]$client.Send($query, $query.Length, $endpoint)
        $remote = [System.Net.IPEndPoint]::new(
            $(if ($address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
                [System.Net.IPAddress]::IPv6Any
            } else {
                [System.Net.IPAddress]::Any
            }), 0)
        try {
            $response = $client.Receive([ref]$remote)
        }
        catch [System.Net.Sockets.SocketException] {
            $socketError = $_.Exception.InnerException
            $message = if ($null -ne $socketError) { $socketError.Message } else { $_.Exception.Message }
            throw "UDP query to ${Server}:$Port did not receive a reply ($message). Check that the resolver is listening on this address and port."
        }
    }
    else {
        $address = [System.Net.IPAddress]::Parse($Server)
        $client = [System.Net.Sockets.TcpClient]::new($address.AddressFamily)
        $connect = $client.ConnectAsync($address, $Port)
        if (-not $connect.Wait($TimeoutMilliseconds)) {
            throw "TCP connection timed out after $TimeoutMilliseconds ms."
        }
        $stream = $client.GetStream()
        $stream.ReadTimeout = $TimeoutMilliseconds
        $stream.WriteTimeout = $TimeoutMilliseconds
        $frame = [byte[]]::new($query.Length + 2)
        $frame[0] = [byte]($query.Length -shr 8)
        $frame[1] = [byte]$query.Length
        [Array]::Copy($query, 0, $frame, 2, $query.Length)
        $stream.Write($frame, 0, $frame.Length)
        $prefix = [byte[]]::new(2)
        if ($stream.Read($prefix, 0, 2) -ne 2) { throw "Server closed before replying." }
        $length = ($prefix[0] -shl 8) -bor $prefix[1]
        $response = [byte[]]::new($length)
        $offset = 0
        while ($offset -lt $length) {
            $read = $stream.Read($response, $offset, $length - $offset)
            if ($read -eq 0) { throw "Server closed before the full reply arrived." }
            $offset += $read
        }
    }

    if ($response.Length -lt 12) { throw "Reply is too short to be a DNS packet." }
    $id = ($response[0] -shl 8) -bor $response[1]
    $rcode = $response[3] -band 0x0F
    $answers = ($response[6] -shl 8) -bor $response[7]
    $rcodeNames = @{ 0 = "NOERROR"; 1 = "FORMERR"; 2 = "SERVFAIL"; 3 = "NXDOMAIN"; 4 = "NOTIMP"; 5 = "REFUSED" }
    $rcodeName = if ($rcodeNames.ContainsKey($rcode)) { $rcodeNames[$rcode] } else { "OTHER" }

    [pscustomobject]@{
        Server = $Server
        Port = $Port
        Protocol = $Protocol
        Domain = $Domain
        TransactionId = ('0x{0:X4}' -f $id)
        RCode = "$rcode ($rcodeName)"
        Answers = $answers
        ReplyBytes = $response.Length
    } | Format-List
}
catch {
    Write-Error "DNS test failed: $($_.Exception.Message)"
    exit 1
}
finally {
    if ($null -ne $client) { $client.Dispose() }
}
