using System.Runtime.InteropServices;

internal sealed class HostPerformance : IDisposable
{
    internal sealed record Snapshot(double? CpuPercent, ulong? UsedMemoryBytes, ulong? TotalMemoryBytes,
        double? DiskReadBytesPerSecond, double? DiskWriteBytesPerSecond, DateTimeOffset SampledAt);

    private const uint PdhFormatDouble = 0x00000200;
    private const uint PdhStatusValidData = 0;
    private const uint PdhStatusNewData = 1;
    private const int SampleIntervalSeconds = 10;
    private readonly CancellationTokenSource stop = new();
    private readonly ResolverLogs logs;
    private readonly Dictionary<string, uint> failures = new(StringComparer.Ordinal);
    private IntPtr query;
    private IntPtr cpuCounter;
    private IntPtr diskReadCounter;
    private IntPtr diskWriteCounter;
    private Task? sampler;
    private Snapshot? current;
    private int disposed;

    public HostPerformance(ResolverLogs logs) => this.logs = logs;

    public Snapshot? Current => Volatile.Read(ref current);

    public void Start()
    {
        if (!OperatingSystem.IsWindows())
            return;

        ReadMemory(out ulong? used, out ulong? total);
        Volatile.Write(ref current, new Snapshot(null, used, total, null, null, DateTimeOffset.Now));

        uint status = PdhOpenQuery(null, UIntPtr.Zero, out query);
        if (status != PdhStatusValidData)
        {
            ReportFailure("PDH query", "PdhOpenQueryW", status);
            return;
        }

        cpuCounter = AddCounter("\\Processor(_Total)\\% Processor Time");
        diskReadCounter = AddCounter("\\PhysicalDisk(_Total)\\Disk Read Bytes/sec");
        diskWriteCounter = AddCounter("\\PhysicalDisk(_Total)\\Disk Write Bytes/sec");
        status = PdhCollectQueryData(query);
        if (status == PdhStatusValidData)
            sampler = Task.Run(SampleLoop);
        else
            ReportFailure("PDH query", "PdhCollectQueryData", status);
    }

    private IntPtr AddCounter(string path)
    {
        uint status = PdhAddEnglishCounter(query, path, UIntPtr.Zero, out IntPtr counter);
        if (status != PdhStatusValidData)
            ReportFailure(path, "PdhAddEnglishCounterW", status);
        else
            ReportRecovery(path);
        return status == PdhStatusValidData ? counter : IntPtr.Zero;
    }

    private async Task SampleLoop()
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(SampleIntervalSeconds));
        try
        {
            while (await timer.WaitForNextTickAsync(stop.Token))
            {
                uint status = PdhCollectQueryData(query);
                if (status != PdhStatusValidData)
                {
                    ReportFailure("PDH query", "PdhCollectQueryData", status);
                    continue;
                }
                ReportRecovery("PDH query");

                ReadMemory(out ulong? used, out ulong? total);
                Volatile.Write(ref current, new Snapshot(
                    ReadCounter(cpuCounter, "\\Processor(_Total)\\% Processor Time"), used, total,
                    ReadCounter(diskReadCounter, "\\PhysicalDisk(_Total)\\Disk Read Bytes/sec"),
                    ReadCounter(diskWriteCounter, "\\PhysicalDisk(_Total)\\Disk Write Bytes/sec"), DateTimeOffset.Now));
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
        }
    }

    private double? ReadCounter(IntPtr counter, string path)
    {
        if (counter == IntPtr.Zero)
            return null;
        uint status = PdhGetFormattedCounterValue(counter, PdhFormatDouble, out _, out CounterValue value);
        if (status != PdhStatusValidData)
        {
            ReportFailure(path, "PdhGetFormattedCounterValue", status);
            return null;
        }
        if (value.Status > PdhStatusNewData)
        {
            ReportFailure(path, "Counter data status", value.Status);
            return null;
        }
        ReportRecovery(path);
        return value.Value;
    }

    private void ReportFailure(string name, string call, uint status)
    {
        bool changed = !failures.TryGetValue(name, out uint previous) || previous != status;
        failures[name] = status;
        if (changed)
            logs.WriteTrace(TraceLevel.Warning, "Host metrics", "Windows performance counter unavailable",
                $"{name}; {call} returned status 0x{status:X8}.");
    }

    private void ReportRecovery(string name)
    {
        if (failures.Remove(name, out uint previous))
            logs.WriteTrace(TraceLevel.Information, "Host metrics", "Windows performance counter recovered",
                $"{name}; previous status was 0x{previous:X8}.");
    }

    private static void ReadMemory(out ulong? used, out ulong? total)
    {
        var status = new MemoryStatus { Length = (uint)Marshal.SizeOf<MemoryStatus>() };
        if (!GlobalMemoryStatusEx(ref status))
        {
            used = null;
            total = null;
            return;
        }

        used = status.TotalPhysical - status.AvailablePhysical;
        total = status.TotalPhysical;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
            return;
        stop.Cancel();
        sampler?.GetAwaiter().GetResult();
        if (query != IntPtr.Zero)
            PdhCloseQuery(query);
        stop.Dispose();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CounterValue
    {
        public uint Status;
        public double Value;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryStatus
    {
        public uint Length;
        public uint MemoryLoad;
        public ulong TotalPhysical;
        public ulong AvailablePhysical;
        public ulong TotalPageFile;
        public ulong AvailablePageFile;
        public ulong TotalVirtual;
        public ulong AvailableVirtual;
        public ulong AvailableExtendedVirtual;
    }

    [DllImport("pdh.dll", EntryPoint = "PdhOpenQueryW", CharSet = CharSet.Unicode)]
    private static extern uint PdhOpenQuery(string? dataSource, UIntPtr userData, out IntPtr query);

    [DllImport("pdh.dll", EntryPoint = "PdhAddEnglishCounterW", CharSet = CharSet.Unicode)]
    private static extern uint PdhAddEnglishCounter(IntPtr query, string counterPath, UIntPtr userData,
        out IntPtr counter);

    [DllImport("pdh.dll")]
    private static extern uint PdhCollectQueryData(IntPtr query);

    [DllImport("pdh.dll")]
    private static extern uint PdhGetFormattedCounterValue(IntPtr counter, uint format, out uint counterType,
        out CounterValue value);

    [DllImport("pdh.dll")]
    private static extern uint PdhCloseQuery(IntPtr query);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalMemoryStatusEx(ref MemoryStatus buffer);
}
