# C# DNS resolver prototype

The resolver supports plain DNS over UDP and TCP on IPv4 and IPv6. It has a Windows service mode with LAN HTTP administration and a separate loopback benchmark mode.

Open [DnsFilter.slnx](../DnsFilter.slnx) in Visual Studio 2026 to work with the resolver and benchmark projects together.

From the workspace root, run the same benchmark used for the [AdGuard Home baseline](../DnsBaseline/README.md):

```powershell
pwsh -NoProfile -File outputs/DnsResolver/Run.ps1 -Workspace . -Seconds 2 -Workers 8
```

The runner uses the existing `work/inputs/filter.txt` snapshot, listens on port 15353, and forwards to the harness upstream on IPv4 loopback port 15354. It builds both projects in Release, checks DNS replies and forwarding counts, and stops the resolver on exit. The workload measures IPv4 UDP; the TCP and IPv6 paths were checked separately.

The filter supports bare exact-domain entries, `||domain^` suffix rules, `@@||domain^` suffix exceptions, and hosts-format entries as exact-domain blocks. Exceptions take precedence. Unsupported lines are counted at startup. The positive-response cache holds up to 16,384 entries and ages record TTLs on reads. The prototype caches standard queries with replies up to 512 bytes and forwards other supported queries without caching.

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

The Windows host needs the .NET 10 ASP.NET Core Runtime for the published architecture. The app uses the latest installed 10.0 patch.

### First install

Use a dedicated local folder on the DNS host. Run these commands from the resolver project directory in an elevated Windows PowerShell session on that host.

```powershell
.\publish.cmd "C:\adguard"
.\Install-WindowsService.ps1 -InstallDirectory 'C:\adguard'
```

If you publish from a build machine to a local staging folder or network share, pass that folder to the installer on the DNS host. The installer copies the published files into the local installation folder before registering the service.

```powershell
.\Install-WindowsService.ps1 -PublishDirectory '\\server\share\adguard' -InstallDirectory 'C:\adguard'
```

The installer uses DNS port 53 and HTTP dashboard port 18053. It picks the LAN IPv4 address when there is one candidate and asks you to choose when there are several. Pass `-LanAddress` to choose the address ahead of time or when detection finds none. Use `-DnsPort` and `-AdminPort` to override either port.

The installer registers the `adguard` service and runs `adguard.exe` from that directory using the installed .NET runtime. Running the installer again stops and reconfigures the service, then replaces the installation's `data` directory with fresh data. This deletes the current settings, subscriptions, and logs. To keep them during an upgrade, use the upgrade steps below instead. The installer registers automatic startup and scopes the firewall rules to the local subnet on Domain and Private profiles. Use the direct IP address printed by the installer to open the dashboard. Enter the setup code from `data/setup-code.txt` and choose an admin password of at least 12 characters. Use HTTP administration on the trusted LAN as agreed.

### Upgrade

Stop the `adguard` service with `Stop-Service -Name adguard` in an elevated PowerShell session and back up the installation's `data` directory. Publish to the same installation folder, or copy the new published files from your staging share. Publishing preserves `data`. After the files are in place, run `Start-Service -Name adguard`.

### Uninstall

If your router or devices use DNS Filter for DNS, point them to another DNS server first. On the DNS host, run the following in an elevated Windows PowerShell session.

```powershell
.\Uninstall-WindowsService.ps1
```

The script stops and removes the `adguard` service and removes the firewall rules created by the installer. The installation folder remains on disk. Back up its `data` subdirectory if you want to keep the configuration and logs. Delete the installation folder (for example, `C:\adguard`) to remove the binaries and any data still in that folder.

## Dashboard

The dashboard accepts DNS upstreams, HTTPS list URLs, and custom rules. Admin login expires after 5 minutes without activity in the admin interface; automatic query refreshes do not extend the timeout. When a refresh detects an expired login, the dashboard returns to the sign-in page. Apply queues a background download and compile. A failed update leaves the last working configuration and rules active. Recent queries are held in memory. Edit `data/listeners.json` and restart the service to change the bind addresses or ports. The installer waits for the dashboard to answer before printing its URL. Use `data/startup-error.txt` to diagnose a service startup failure, including a DNS port conflict.

In **Filtering > Filter lists**, enter an HTTPS URL, choose **Blocklist** or **Allowlist**, and select **Add list**. There is no fixed list-count or downloaded-data limit. Each list has its own refresh, enable or disable, and remove controls. A failed refresh keeps the last successful copy and its update time. Saving other settings uses the stored copies.

The separate **Safe Browsing** section supports multiple blocklist subscriptions. It starts with the [HaGeZi TIF medium list](https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.medium.txt) enabled and starts its first download when the service starts. Add more HTTPS lists there; each is enabled and downloaded when added. Safe Browsing rules are checked locally during DNS requests. These subscriptions share the filter-list refresh interval, and each can be refreshed, disabled, enabled, or removed separately. Existing installations enable the HaGeZi list the first time this version starts.

On refresh failure, the list row shows the exception messages. Select **View refresh log** to read the full exception from the latest failure. The same log is in `data/filter-list-error.log` beside the resolver executable.

Set the **Auto-refresh interval** to 1 to 168 hours to refresh enabled lists on a schedule. The default, 0, keeps refresh manual. Each list's interval starts from its most recent refresh attempt, including failures. A failed attempt leaves the previous copy and its successful update time intact.

A matching allowlist domain or rule takes precedence over blocks, blocked services, and custom rewrite rules. Dedicated DNS rewrites run first. A plain domain matches that name only. Use an AdGuard-style rule such as `@@||example.com^` to include subdomains.

Use **Pause filtering for 5 minutes** to temporarily bypass filtering rules, blocked services, and upstream answer filtering across the network. Explicit DNS rewrites still apply. **Resume filtering** ends the pause early. Filtering also resumes automatically when the timer expires or when the resolver restarts. The pause takes effect immediately without refreshing lists.

In **Query log** or **Overview > Recent queries**, expand a decision to see its source and a matching rule. For a block caused by an upstream answer, the details also show the CNAME target, IP address, or HTTPS address hint that matched. Bypassed queries show the client setting or filtering pause that applied.

Overview statistics summarize all DNS requests for the last 24 hours, independently of the optional detailed query log. The resolver groups counts by hour, client, domain, record type, decision, and answer source, then saves them in `data/statistics/activity.db` every 30 seconds. SQLite's write-ahead log and shared-memory files stay in the same directory. A forced shutdown can lose counts since the last successful save, normally no more than 30 seconds; DNS filtering and query handling do not wait for database writes. The **Dashboard statistics retention** setting on the Logs page defaults to 30 days and removes older counts. Existing JSON statistics snapshots are discarded when the database is initialized; they are not imported. Dashboard navigation and forms work without JavaScript. JavaScript refreshes the activity chart and recent query rows while those pages are open.

**Logs** shows configuration changes, service errors, and optional DNS query history. **Show entries from this date** uses the Windows host's local date. Leave it blank for the latest entries across all dates. Downloads contain plain-text log files from `data/logs`, with one readable entry per line. Each line starts with a local timestamp and offset, followed by labeled fields such as action, client, decision, source, and details. Files roll at 20 MB and at local midnight. Old files expire after 14 days by default. Change the number of days under **Log retention**. The Logs page shows the installation drive's free space and the size of logs, configuration, statistics, and binaries. Overview displays an alert below 25% free.

DNS query disk logging defaults to off. When enabled, a background writer batches up to 256 entries at a time and flushes the queue about every five seconds. It uses overlapped I/O on Windows. If the queue fills or a write fails, the Logs page counts missed entries. A normal shutdown drains the queue.

Configuration changes require an audit write flushed to disk before they apply. Each attempt and its result share a change ID. An attempt without a result means the result could not be recorded. The audit log records the administrator's address and a change summary without credentials.

In **Overview > Check a domain**, choose a record type and optionally enter a client IP. Leave the client blank to use the dashboard connection's IP address. The check uses live resolution with that client's settings and reports the DNS response, answer count, and available decision details. Recent queries and the query log label the entry **Dashboard check**. These entries bypass the shared answer cache and are excluded from traffic statistics.

In Resolver settings, **DNS blocking response** applies across the network to rule blocks, blocked services, and blocked upstream answers. NXDOMAIN is the default. REFUSED returns response code 5, and the IP modes return zero or configured addresses for A and AAAA requests. **Use hosts-file addresses** returns matching addresses from hosts-format entries in custom rules or subscriptions, such as `192.0.2.10 printer.example`. Entries match the exact name, and other blocks or missing address families return zero addresses in this mode. HTTPS queries follow the selected response code and receive an empty answer in the IP modes. Other query types receive an empty answer. The TTL applies to generated address and negative authority records. A TTL of zero uses a 3600-second fallback for negative authority records. The same TTL applies to records created by explicit DNS rewrites. When a CNAME rewrite resolves its target upstream, the generated CNAME uses this setting and records from upstream keep their original TTLs.

Enable **Disable IPv6 DNS answers** in Resolver settings to return an empty successful answer to every AAAA query, including queries that otherwise match rewrites. IPv6 address hints are also removed from HTTPS and SVCB answers. IPv6 DNS listener addresses are unaffected.

In **Resolver settings**, enter a plain DNS upstream as an IP address, such as `1.1.1.1`; port 53 is used by default. Add `:port` to use a different port. Enter a DNS-over-TLS upstream as `tls://server-name`, optionally with a port; it uses port 853 by default. The server name is looked up when saved, and saving fails if Windows cannot resolve it. The resolver checks the server certificate against that name and Windows' trusted certificates. It reuses secure connections and looks up the name again after a connection failure, at most once every 30 seconds per worker. Primary and fallback upstreams can use different transports. Fallbacks are tried in the order listed when a server times out or returns SERVFAIL. This is failover, not load balancing. Encrypted upstreams protect DNS traffic between this resolver and its upstream; devices still use the existing plain DNS listener.

## Hosted benchmark

The self-contained Windows x64 build in foreground service mode completed 36 IPv4 UDP loopback trials with query logging enabled. The eight-client mixed workload reached a median of 79,757 queries per second at 255 microseconds p99. See [hosted-results.csv](../reports/DnsResolver/hosted-results.csv). These timings measure steady-state DNS traffic. The separate outage check held upstream replies and verified that blocked and cached UDP queries remained responsive.


The previous trimmed Windows x64 build included the runtime and occupied 25.36 MiB before compression. The current release uses the installed .NET and ASP.NET Core shared frameworks.

## Filtering rule precedence

For domain-suffix rules, `$important` gives a rule priority over ordinary rules. At the same priority, an exception wins over a block. A suffix rule ending in `$badfilter` disables the matching rule, including a matching exception, regardless of which line comes first. It can also disable a matching `$important` rule. Bare domains and hosts entries match exact names.

Run the comparison against the local AdGuard Home v1.0.0 reference from the workspace root:

```powershell
pwsh -NoProfile -File outputs/DnsBaseline/RuleParity.ps1 -Workspace .
```

The harness compares DNS answers over UDP and TCP, including response codes, answer owners, record types, values, TTLs, and forwarding to the synthetic upstream. It writes results in a new directory under `work`.

## DNS rewrites

In the dashboard, open **Filtering** and choose **Add rewrite**. Enter a hostname or a wildcard such as `*.home.arpa`, and an IPv4 address, IPv6 address, or alias hostname. A wildcard covers subdomains at any depth. The base name `home.arpa` can have its own entry. For the requested record type, an exact entry wins, followed by the closest matching wildcard. Save, edit, and delete entries directly in the rewrite table.

For the same hostname and record type, a dedicated rewrite takes precedence over custom filter rules. Named clients that bypass filter rules also bypass these entries.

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

Response-code rules support NXDOMAIN, SERVFAIL, REFUSED, and empty NOERROR in either the keyword or the keyword followed by two semicolons form. A nonzero response code overrides address answers. Among matching nonzero codes and CNAME rewrites, the first rule wins. Empty NOERROR contributes no record and can coexist with address answers. Other record types and response codes are outside the supported subset.

Use `DnsBaseline/Run-RewriteBenchmark.ps1` with the published resolver executable to measure eight concurrent clients hitting IP rewrites, CNAME rewrites, and response-code rewrites. The runner validates replies and checks upstream query counts.

## Upstream-answer filtering

The resolver checks CNAME targets and IPv4 and IPv6 addresses in upstream answer records. A match uses the configured blocking response for the original question and appears in the query log as Blocked by upstream answer. An allowlist rule matching the original question or an explicit rewrite bypasses this check. Use existing block and exception rules, for example `||tracker.example^`, `||192.0.2.77^`, or `||2001:db8::77^`.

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

Set **DNS filter rules** to **Bypass rules and rewrites** to skip filter lists, custom rules, rewrites, and filtering of upstream answers for that client. The client's **Service blocking** setting still applies. New clients use the network settings by default.

### Safe Search

Under **Network-wide Safe Search**, select the providers you want to enforce. All providers start off. A named client can inherit the network selections or choose its own. Choosing no providers for a client turns Safe Search off for that client.

Safe Search uses DNS to direct supported provider hostnames to their filtered endpoints. YouTube uses Moderate Restricted Mode. Custom rules, rewrites, and blocked services take precedence when they match. The network-wide filtering pause also pauses Safe Search.

The hostname mappings are based on the [AdGuard Home v1.0.0 Safe Search catalog](https://github.com/AdguardTeam/AdGuardHome/tree/v1.0.0/internal/filtering/safesearch/rules).

In the dashboard, choose **Add client**, enter a name and one or more comma-separated IP addresses or CIDR ranges, then apply settings. The query log shows the registered name alongside the source IP.

```text
||example.com^$client='Living Room TV'
@@||api.example.com^$client='Living Room TV',dnstype=A
||tracker.example^$client=127.0.0.0/24|~'Living Room TV'
```

An exact address takes priority over a range. Among overlapping ranges, the narrowest match wins. Names in rules are case-sensitive. When renaming a client, update any custom or subscribed rules that refer to the old name. Registration is used for filtering and log display. Optional client DNS hostnames create local A and AAAA answers. Set **Local DNS domain** in Settings to also match the suffix clients append, such as `homehub.localdomain` for hostname `homehub` and domain `localdomain`.

### Client tags

Expand **Tags** on a named client in the dashboard, select one or more tags, and apply settings. The choices match the built-in list from AdGuard Home v1.0.0.

```text
||example.com^$ctag=device_tv|device_phone
@@||api.example.com^$ctag=device_tv,dnstype=A
||tracker.example^$ctag=device_pc|device_tv|~user_admin,important
```

A client needs at least one included tag when the rule has an inclusion list. Any excluded tag stops that rule from matching. The same tag conditions apply to upstream-answer filtering. Changing a client's tags updates the decision on its next query, including for answers already in the cache.
