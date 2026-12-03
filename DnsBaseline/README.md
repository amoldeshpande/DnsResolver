# Windows DNS benchmark

The runner uses .NET 10 and PowerShell 7. From the workspace root, run:

```powershell
pwsh -NoProfile -File outputs/DnsBaseline/Run.ps1 -Workspace . -Seconds 2
```

The recorded run used these inputs:

- `work/AdGuardHome/AdGuardHome.exe` from the [AdGuard Home v1.0.0 Windows x64 release](https://github.com/AdguardTeam/AdGuardHome/releases/tag/v1.0.0). Archive SHA-256: `538f3863db11a054087e8b31eb7417a2c4b09a4cb689e29d59a49105dad45521`.
- `work/inputs/filter.txt`, the [AdGuard DNS filter](https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt), version 1.0.88.30. Snapshot SHA-256: `5d78d03e3633b1a46907009f9010dcd67007112d7fd4f6d01c40725c6de3346c`. The public URL rolls forward. Preserve the local snapshot to reproduce the workload.

The runner starts a fresh AdGuard Home process and writes the configuration, logs, and raw results to a new directory under `work`. DNS listens on loopback port 15353, the synthetic upstream on UDP 15354, and management HTTP on 18053. The runner stops its AdGuard Home process when it exits. The benchmark generates its own traffic.

Every workload runs with 1, 4, and 8 concurrent clients. Each client has one outstanding IPv4 UDP A query at a time. Each workload gets a one-second warmup and three measured trials. The mixed workload is 50% blocked, 40% cache hits, and 10% unique misses. The 256 blocked names are drawn from the full loaded list. Query logging is enabled in memory with a 1,000-entry limit, statistics are enabled, and the DNS cache is 4 MiB. The harness checks DNS response codes, expected answer addresses, and upstream request counts.

`server_cpu_cores` is process CPU time divided by elapsed time. `server_working_set_mib` is the process working set sampled at the end of each trial. Throughput and p99 include the local client and Windows loopback stack. TCP, IPv6, LAN latency, and remote administration are separate verification runs.
