using System.Net;
using Microsoft.Extensions.Hosting.WindowsServices;

if (args.Length == 1 && args[0] == "--service")
{
    string root = Path.Combine(AppContext.BaseDirectory, "data");
    if (!WindowsServiceHelpers.IsWindowsService())
    {
        string message = "Windows did not identify this process as a service. Start adguard through the Service Control Manager, or use --serve in a console.";
        Console.Error.WriteLine(message);
        try
        {
            Directory.CreateDirectory(root);
            File.AppendAllText(Path.Combine(root, "startup-error.txt"),
                $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss.fff zzz} | {message}{Environment.NewLine}");
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException)
        {
        }
        return 1;
    }
    try
    {
        ServiceApp.Run(root, CancellationToken.None, true);
        return 0;
    }
    catch (Exception error)
    {
        try { File.WriteAllText(Path.Combine(root, "startup-error.txt"), error.ToString()); }
        catch (Exception writeError) when (writeError is IOException or UnauthorizedAccessException) { }
        return 1;
    }
}

if (args.Length is 1 or 2 && args[0] == "--serve")
{
    string root = args.Length == 2
        ? Path.GetFullPath(args[1])
        : Path.Combine(AppContext.BaseDirectory, "data");
    return RunConsole(token => ServiceApp.Run(root, token, false));
}

if (args.Length != 4 ||
    !int.TryParse(args[0], out int port) || port is < 1024 or > 65535 ||
    !int.TryParse(args[1], out int upstreamPort) || upstreamPort is < 1024 or > 65535 ||
    upstreamPort == port ||
    !int.TryParse(args[2], out int workers) || workers is < 1 or > 64)
{
    Console.Error.WriteLine("Usage: DnsResolver --service | --serve [test-data-directory]");
    Console.Error.WriteLine("Benchmark: DnsResolver <listen-port> <upstream-port> <IPv4 UDP workers> <filter-file>");
    return 2;
}

return RunConsole(token =>
{
    var resolver = new Resolver(new DomainFilter(args[3]), new IPEndPoint(IPAddress.Loopback, upstreamPort));
    using var dns = new DnsServer(resolver, [IPAddress.Loopback, IPAddress.IPv6Loopback],
        port, workers, null, false);
    Console.WriteLine($"Serving UDP and TCP DNS on IPv4 and IPv6 loopback port {port}.");
    token.WaitHandle.WaitOne();
});

static int RunConsole(Action<CancellationToken> run)
{
    using var stop = new CancellationTokenSource();
    Console.CancelKeyPress += (_, eventArgs) =>
    {
        eventArgs.Cancel = true;
        stop.Cancel();
    };
    try
    {
        run(stop.Token);
        return 0;
    }
    catch (Exception error)
    {
        Console.Error.WriteLine(error.Message);
        return 1;
    }
}


