using System.Net;
using System.Diagnostics;

internal sealed class ResolverRuntime(string directory, IPAddress[] addresses, ServiceApp.Settings settings,
    ResolverLogs logs) : IHostedService, IDisposable
{
    private ServiceState? state;
    private DnsServer? dns;
    private readonly HostPerformance hostPerformance = new(logs);
    public RecentQueries Recent { get; } = new(1000, logs);
    public HostPerformance.Snapshot? HostMetrics => hostPerformance.Current;
    public ServiceState State => state ?? throw new InvalidOperationException("The DNS resolver has not started.");

    public Task StartAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        logs.WriteTrace(TraceLevel.Information, "Administration", "Starting host metrics", "Initializing Windows CPU and disk measurements.");
        hostPerformance.Start();
        var stateTimer = Stopwatch.StartNew();
        logs.WriteTrace(TraceLevel.Information, "Administration", "Loading resolver configuration",
            $"State file: {Path.Combine(directory, "state.json")}; compiling configured rules and subscriptions.");
        state = new ServiceState(directory, addresses, settings.DnsPort, logs, Recent);
        logs.WriteTrace(TraceLevel.Information, "Administration", "Resolver configuration loaded",
            $"Loaded {state.UpdateStatus.Rules} active rules; skipped {state.UpdateStatus.Unsupported} unsupported lines in {stateTimer.Elapsed.TotalSeconds:F1} seconds.");
        logs.WriteTrace(TraceLevel.Information, "Administration", "Opening DNS listeners",
            $"Addresses: {string.Join(", ", addresses)}; port: {settings.DnsPort}; workers: {settings.Workers}.");
        dns = new DnsServer(state.Resolver, addresses, settings.DnsPort, settings.Workers, Recent, true);
        logs.WriteTrace(TraceLevel.Information, "Administration", "DNS listeners opened",
            $"UDP and TCP DNS are listening on port {settings.DnsPort}.");
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        Dispose();
        logs.Dispose();
        return Task.CompletedTask;
    }

    public void Dispose()
    {
        Interlocked.Exchange(ref dns, null)?.Dispose();
        Interlocked.Exchange(ref state, null)?.Dispose();
        hostPerformance.Dispose();
    }
}
