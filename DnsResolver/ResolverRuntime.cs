using System.Net;

internal sealed class ResolverRuntime(string directory, IPAddress[] addresses, ServiceApp.Settings settings,
    ResolverLogs logs) : IHostedService, IDisposable
{
    private ServiceState? state;
    private DnsServer? dns;
    public RecentQueries Recent { get; } = new(1000, logs);
    public ServiceState State => state ?? throw new InvalidOperationException("The DNS resolver has not started.");

    public Task StartAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        state = new ServiceState(directory, addresses, settings.DnsPort, logs, Recent);
        dns = new DnsServer(state.Resolver, addresses, settings.DnsPort, settings.Workers, Recent, true);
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
    }
}
