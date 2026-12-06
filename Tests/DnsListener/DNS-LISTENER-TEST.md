# Check the DNS Filter listener from Windows

This check confirms that the DNS Filter resolver project is running, listening on the expected address and port, and replying to DNS over UDP and TCP. It is a separate project inspired by AdGuard Home; it is not AdGuard Home. The resolver defaults to DNS port `1053` and dashboard port `18053` when it creates `data\listeners.json`. The steps below use the Visual Studio launch profile, which starts the resolver in console mode.

## 1. Start the resolver in Visual Studio

1. Open `outputs\DnsFilter.slnx` in Visual Studio 2026.
2. In the Startup Item selector, choose the **DnsResolver** project.
3. Press **F5**. Keep the resolver console open while testing.
4. If startup fails, read the error shown in that console. The first run creates `outputs\DnsResolver\data\listeners.json`.

The launch profile starts `DnsResolver --serve`. On first run, its DNS listener is `127.0.0.1:1053` and `::1:1053`. The dashboard uses HTTP at `127.0.0.1:18053`. The first run also creates a one-time dashboard setup code in `outputs\DnsResolver\data\setup-code.txt`.

## 2. Check the actual listener settings

In a second PowerShell window, run:

```powershell
Get-Content .\outputs\DnsResolver\data\listeners.json
```

Use the `DnsAddresses` and `DnsPort` values from that file in the checks below. If the file says `127.0.0.1` and port `1053`, use the commands as written. If you changed the file, stop and restart the resolver in Visual Studio before testing.

## 3. Check from the resolver computer

Open PowerShell in `outputs\Tests\DnsListener` and run:

```powershell
.\Test-DnsListener.ps1 -Server 127.0.0.1 -Port 1053 -Domain example.com -Protocol UDP
.\Test-DnsListener.ps1 -Server 127.0.0.1 -Port 1053 -Domain example.com -Protocol TCP
```

For an IPv6 listener, use `-Server ::1` instead. A reply with `RCode = 0 (NOERROR)` means the resolver answered. `NXDOMAIN` or another DNS response code also proves that the listener replied; it means the resolver made a DNS decision for that domain. A timeout or socket error means no usable reply arrived. The local UDP check has been confirmed to work.

## 4. Check from another LAN computer

On the resolver computer, find its LAN IPv4 address:

```powershell
Get-NetIPAddress -AddressFamily IPv4 |
    Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
    Select-Object InterfaceAlias, IPAddress
```

The Visual Studio launch profile binds DNS only to loopback, so a second LAN computer cannot reach it with the default settings. To check LAN access, edit `outputs\DnsResolver\data\listeners.json` while the resolver is stopped and add the resolver computer's LAN IPv4 address to `DnsAddresses`. For example:

```json
{
  "DnsAddresses": ["127.0.0.1", "192.168.1.25"],
  "DnsPort": 1053,
  "Workers": 8,
  "AdminAddress": "127.0.0.1:18053"
}
```

Replace `192.168.1.25` with the address shown on your computer. Restart the resolver in Visual Studio. Then, from the other LAN computer, run these commands in the same folder where you placed `Test-DnsListener.ps1`:

```powershell
.\Test-DnsListener.ps1 -Server 192.168.1.25 -Port 1053 -Domain example.com -Protocol UDP
.\Test-DnsListener.ps1 -Server 192.168.1.25 -Port 1053 -Domain example.com -Protocol TCP
```

Use the same LAN IPv4 address in both commands. For a first test, use port `1053`; this does not require the resolver to bind the privileged DNS port `53`.

## 5. Report the result

For each command, record whether it returned a DNS response, timed out, or showed a socket error. Include the server address, port, protocol, and the exact error text. Local success with remote failure points to the listener address or network path. UDP and TCP results may differ, so report both.
