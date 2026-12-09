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
    private IntPtr query;
    private IntPtr cpuCounter;
    private IntPtr diskReadCounter;
    private IntPtr diskWriteCounter;
    private Task? sampler;
    private Snapshot? current;
    private int disposed;

    public Snapshot? Current => Volatile.Read(ref current);

    public void Start()
    {
        if (!OperatingSystem.IsWindows())
            return;

        ReadMemory(out ulong? used, out ulong? total);
        Volatile.Write(ref current, new Snapshot(null, used, total, null, null, DateTimeOffset.Now));

        if (PdhOpenQuery(null, UIntPtr.Zero, out query) != 0)
            return;

        cpuCounter = AddCounter("\\Processor(_Total)\\% Processor Time");
        diskReadCounter = AddCounter("\\PhysicalDisk(_Total)\\Disk Read Bytes/sec");
        diskWriteCounter = AddCounter("\\PhysicalDisk(_Total)\\Disk Write Bytes/sec");
        if (PdhCollectQueryData(query) == 0)
            sampler = Task.Run(SampleLoop);
    }

    private IntPtr AddCounter(string path) =>
        PdhAddEnglishCounter(query, path, UIntPtr.Zero, out IntPtr counter) == 0 ? counter : IntPtr.Zero;

    private async Task SampleLoop()
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(SampleIntervalSeconds));
        try
        {
            while (await timer.WaitForNextTickAsync(stop.Token))
            {
                if (PdhCollectQueryData(query) != 0)
                    continue;

                ReadMemory(out ulong? used, out ulong? total);
                Volatile.Write(ref current, new Snapshot(ReadCounter(cpuCounter), used, total,
                    ReadCounter(diskReadCounter), ReadCounter(diskWriteCounter), DateTimeOffset.Now));
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
        }
    }

    private static double? ReadCounter(IntPtr counter)
    {
        if (counter == IntPtr.Zero || PdhGetFormattedCounterValue(counter, PdhFormatDouble,
            out _, out CounterValue value) != 0 || value.Status > PdhStatusNewData)
            return null;
        return value.Value;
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
