# C# DNS resolver prototype

The resolver supports plain DNS over UDP and TCP on IPv4 and IPv6. It has a Windows service mode with LAN HTTP administration and a separate loopback benchmark mode.

Open [DnsFilter.slnx](../DnsFilter.slnx) in Visual Studio 2026 to work with the resolver and benchmark projects together.

From the workspace root, run the same benchmark used for the [AdGuard Home baseline](../DnsBaseline/README.md):

```powershell
pwsh -NoProfile -File outputs/DnsResolver/Run.ps1 -Workspace . -Seconds 2 -Workers 8
```

The runner uses the existing `work/inputs/filter.txt` snapshot, listens on port 15353, and forwards to the harness upstream on IPv4 loopback port 15354. It builds both projects in Release, checks DNS replies and forwarding counts, and stops the resolver on exit. The workload measures IPv4 UDP; the TCP and IPv6 paths were checked separately.

The filter supports bare exact-domain entries, `||domain^` suffix rules, `@@||domain^` suffix exceptions, and hosts-format entries as exact-domain blocks. Exceptions take precedence, and blocked requests receive NXDOMAIN. Unsupported lines are counted at startup. The positive-response cache holds up to 16,384 entries and ages record TTLs on reads. The prototype caches standard queries with replies up to 512 bytes and forwards other supported queries without caching.

The original prototype benchmark used loopback and omitted query logging. The service routes UDP cache misses to a bounded forwarding queue and records recent decisions in memory. TCP forwarding still holds a connection worker while waiting for its upstream reply. Full AdGuard Home rule parity is a later milestone.


## Results on the reference PC

Medians of three two-second IPv4 UDP loopback trials with eight clients. The comparison uses the same filter snapshot and query mix on the Intel Core i7-8700T. AdGuard Home v1.0.0 was rerun with query logging and statistics disabled. The programs use different cache sizing and support different sets of filter rules.

| Workload | C# queries/sec | C# p99 (us) | AdGuard Home queries/sec | AdGuard Home p99 (us) |
| --- | ---: | ---: | ---: | ---: |
| Blocked | 89,196 | 175 | 29,398 | 556 |
| Cache hit | 89,409 | 166 | 28,615 | 554 |
| Forwarded miss | 30,909 | 451 | 13,881 | 1,175 |
| Mixed | 78,905 | 228 | 26,644 | 727 |

[Resolver trials](../reports/DnsResolver/results.csv) and [AdGuard Home comparison trials](../reports/DnsResolver/adguard-no-logging.csv).


## Windows service installation

Publish a trimmed, self-contained JIT folder to `outputs/DnsResolver-trimmed-win-x64`:

```powershell
pwsh -NoProfile -File outputs/DnsResolver/Publish.ps1 -Workspace . -Runtime win-x64
```

Place the entire published folder at your chosen installation path. From an elevated PowerShell 7 session, run the installer with that path and the host's LAN address:

```powershell
pwsh -NoProfile -File outputs/DnsResolver/Install-WindowsService.ps1 -InstallDirectory '<chosen directory>' -LanAddress '<host LAN IP>' -DnsPort 53 -AdminPort 18053
```

The service executable and bundled .NET runtime run from that directory. The service uses its own `data` subdirectory for listener settings, the one-time setup code, the password verifier, filter subscriptions, downloaded rules, and startup errors. The installer registers automatic startup and scopes the firewall rules to the local subnet on Domain and Private profiles. Use the direct IP address printed by the installer to open the dashboard. Enter the setup code from `data/setup-code.txt` and choose an admin password of at least 12 characters. Use HTTP administration on the trusted LAN as agreed.

The dashboard accepts an upstream IP and port, HTTPS list URLs, and custom rules. Apply queues a background download and compile. A failed update leaves the last working configuration and rules active. Recent queries are held in memory. Edit `data/listeners.json` and restart the service to change the bind addresses or ports. Use `data/startup-error.txt` to diagnose a service startup failure, including a DNS port conflict.

## Hosted benchmark

The self-contained Windows x64 build in foreground service mode completed 36 IPv4 UDP loopback trials with query logging enabled. The eight-client mixed workload reached a median of 79,757 queries per second at 255 microseconds p99. See [hosted-results.csv](../reports/DnsResolver/hosted-results.csv). These timings measure steady-state DNS traffic. The separate outage check held upstream replies and verified that blocked and cached UDP queries remained responsive.


The trimmed Windows x64 build has 114 DLLs and occupies 25.36 MiB before compression. The original untrimmed build shipped 330 DLLs and occupied about 105 MiB. The trimmed build includes the JIT runtime and retains Kestrel for the dashboard. The MVC assemblies are absent.

## Filtering rule precedence

For domain-suffix rules, `$important` gives a rule priority over ordinary rules. At the same priority, an exception wins over a block. A suffix rule ending in `$badfilter` disables the matching rule, including a matching exception, regardless of which line comes first. It can also disable a matching `$important` rule. Bare domains and hosts entries match exact names.

Run the comparison against the local AdGuard Home v1.0.0 reference from the workspace root:

```powershell
pwsh -NoProfile -File outputs/DnsBaseline/RuleParity.ps1 -Workspace .
```

The harness compares IPv4 UDP A, AAAA, and CNAME queries, including response codes, answer owners, types, values, TTLs, and the name sent to the synthetic upstream. It writes results in a new directory under `work`.


## DNS rewrites

Enter these rules under Custom filter rules or include them in a filter subscription.

```text
||app.example^$dnsrewrite=192.0.2.44
||app.example^$dnsrewrite=NOERROR;AAAA;2001:db8::44
|alias.example^$dnsrewrite=NOERROR;CNAME;target.example
@@||staging.app.example^$dnsrewrite
@@||dev.app.example^$dnsrewrite=192.0.2.44
||missing.example^$dnsrewrite=NXDOMAIN
||denied.example^$dnsrewrite=REFUSED;;
||empty.example^$dnsrewrite=NOERROR;;
```

The double bar matches a domain and its subdomains. The single bar matches the exact domain. An exception can cancel all matching rewrites or just the given value. Active rewrites take precedence over ordinary blocks, important blocks, and ordinary allowlist rules. When a matching IP rewrite has no answer for the requested record type, the resolver returns an empty successful answer. CNAME rewrites query the target upstream and rebuild the A, AAAA, and CNAME answer records against the original question. Write the CNAME target without a trailing dot when matching AdGuard Home v1.0.0 behavior.

Response-code rules support NXDOMAIN, REFUSED, and empty NOERROR in either the keyword or the keyword followed by two semicolons form. A nonzero response code overrides address answers. Among matching nonzero codes and CNAME rewrites, the first rule wins. Empty NOERROR contributes no record and can coexist with address answers. Other record types and response codes are outside the supported subset.

Use `DnsBaseline/Run-RewriteBenchmark.ps1` with the published resolver executable to measure eight concurrent clients hitting IP rewrites, CNAME rewrites, and response-code rewrites. The runner validates replies and checks upstream query counts.

## Upstream-answer filtering

The resolver checks CNAME targets and IPv4 and IPv6 addresses in upstream answer records. A match returns NXDOMAIN for the original question and appears in the query log as Blocked by upstream answer. An allowlist rule matching the original question or an explicit rewrite bypasses this check. Use existing block and exception rules, for example `||tracker.example^`, `||192.0.2.77^`, or `||2001:db8::77^`.

Cached replies keep their original upstream answers and reuse a filtering decision for the current rule snapshot. After a rule update, a cached answer is checked against the new rules before it is used.

HTTPS answers also have their IPv4 and IPv6 address hints checked. A blocked hint can block the whole answer even when another hint is allowed. SVCB hints pass through, matching the AdGuard Home v1.0.0 reference. An explicit CNAME rewrite preserves HTTPS and SVCB records from the alias target and bypasses upstream-answer filtering, just as it does for A, AAAA, and CNAME records.

## DNS record type rules

The `$dnstype` modifier limits a domain-suffix block or exception to specific DNS record types. Type names are case-insensitive. Separate names with `|`. Prefix a name with `~` to exclude it.

```text
||example.com^$dnstype=AAAA
||example.org^$dnstype=~A|~CNAME
@@||api.example.org^$dnstype=A|AAAA
||tracker.example^$important,dnstype=HTTPS
||tracker.example^$dnstype=HTTPS,important,badfilter
```

An original question uses its requested type. When filtering an upstream reply, a CNAME target is checked as CNAME, an address answer as A or AAAA, and an address hint inside an HTTPS answer as HTTPS. Use the modifier on suffix blocks and exceptions. Combining it with DNS rewrite rules is outside this slice.


## Client address rules

Use `$client` on a suffix block or allowlist exception to match the source address of a DNS query. The modifier accepts IPv4 and IPv6 addresses and CIDR ranges. Separate addresses or ranges with `|`. Prefix an entry with `~` to exclude it, including from a wider range in the same rule.

```text
||example.com^$client=172.16.30.0/24|~172.16.30.12
@@||api.example.com^$client=172.16.30.20,dnstype=A
||tracker.example^$client=2001:db8::/64,important
```

The source IP is the address visible to the resolver. If a router forwards DNS on behalf of clients, a rule sees the forwarding router's IP. Named clients, MAC addresses, and tags are outside this slice. Client-specific decisions apply to upstream answers as well as original questions. Devices can share the same cached upstream reply, and the resolver checks each device against its own applicable rules before sending it.

### Named clients

In the dashboard, choose **Add client**, enter a name and one or more comma-separated IP addresses or CIDR ranges, then apply settings. The query log shows the registered name alongside the source IP.

```text
||example.com^$client='Living Room TV'
@@||api.example.com^$client='Living Room TV',dnstype=A
||tracker.example^$client=127.0.0.0/24|~'Living Room TV'
```

An exact address takes priority over a range. Among overlapping ranges, the narrowest match wins. Names in rules are case-sensitive. When renaming a client, update any custom or subscribed rules that refer to the old name. Registration is used for filtering and log display. Local DNS records, device discovery, and MAC identifiers are outside this slice.

### Client tags

Expand **Tags** on a named client in the dashboard, select one or more tags, and apply settings. The choices match the built-in list from AdGuard Home v1.0.0.

```text
||example.com^$ctag=device_tv|device_phone
@@||api.example.com^$ctag=device_tv,dnstype=A
||tracker.example^$ctag=device_pc|device_tv|~user_admin,important
```

A client needs at least one included tag when the rule has an inclusion list. Any excluded tag stops that rule from matching. The same tag conditions apply to upstream-answer filtering. Changing a client's tags updates the decision on its next query, including for answers already in the cache.
