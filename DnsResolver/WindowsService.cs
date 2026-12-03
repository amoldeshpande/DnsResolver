using System.ComponentModel;
using System.Runtime.InteropServices;

internal static class WindowsService
{
    private const string Name = "DnsFilter";
    private const int StartPending = 2;
    private const int StopPending = 3;
    private const int Running = 4;
    private const int Stopped = 1;

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void MainCallback(int count, IntPtr arguments);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate int ControlCallback(int control, int eventType, IntPtr eventData, IntPtr context);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ServiceEntry
    {
        public string? Name;
        public MainCallback? Callback;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Status
    {
        public int Type, State, Accepted, ExitCode, SpecificCode, Checkpoint, WaitHint;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartServiceCtrlDispatcher([In] ServiceEntry[] entries);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr RegisterServiceCtrlHandlerEx(string name, ControlCallback callback, IntPtr context);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetServiceStatus(IntPtr handle, ref Status status);

    public static int Run(Action<CancellationToken, Action> work, string directory)
    {
        int result = 0;
        MainCallback main = (_, _) =>
        {
            using var stop = new CancellationTokenSource();
            IntPtr handle = IntPtr.Zero;
            var gate = new object();
            bool stopping = false;
            ControlCallback control = (command, _, _, _) =>
            {
                if (command is 1 or 5)
                {
                    lock (gate)
                    {
                        stopping = true;
                        Report(StopPending, 0);
                    }
                    _ = stop.CancelAsync();
                }
                return 0;
            };
            handle = RegisterServiceCtrlHandlerEx(Name, control, IntPtr.Zero);
            if (handle == IntPtr.Zero)
            {
                result = Marshal.GetLastWin32Error();
                return;
            }

            try
            {
                Report(StartPending, 0);
                work(stop.Token, () =>
                {
                    lock (gate)
                        if (!stopping)
                            Report(Running, 0);
                });
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            catch (Exception error)
            {
                result = 1;
                try { File.WriteAllText(Path.Combine(directory, "startup-error.txt"), error.ToString()); }
                catch (Exception writeError) when (writeError is IOException or UnauthorizedAccessException) { }
            }
            finally
            {
                Report(Stopped, result == 0 ? 0 : 1066);
                GC.KeepAlive(control);
            }

            void Report(int state, int exitCode)
            {
                var value = new Status
                {
                    Type = 0x10, State = state, Accepted = state == Running ? 5 : 0,
                    ExitCode = exitCode, SpecificCode = exitCode == 0 ? 0 : 1,
                    Checkpoint = state is StartPending or StopPending ? 1 : 0,
                    WaitHint = state is StartPending or StopPending ? 30000 : 0
                };
                SetServiceStatus(handle, ref value);
            }
        };
        if (!StartServiceCtrlDispatcher([new ServiceEntry { Name = Name, Callback = main }, new ServiceEntry()]))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        GC.KeepAlive(main);
        return result;
    }
}
