using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

// Only the three fixed services. No ChangeServiceConfig, no process termination.
public static class WuraScm {
    [StructLayout(LayoutKind.Sequential)]
    public struct Status {
        public uint Type, State, Accepted, Win32Exit, ServiceExit, CheckPoint, WaitHint, Pid, Flags;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct BasicStatus {
        public uint Type, State, Accepted, Win32Exit, ServiceExit, CheckPoint, WaitHint;
    }
    private sealed class Handle : SafeHandleZeroOrMinusOneIsInvalid {
        private Handle() : base(true) {}
        protected override bool ReleaseHandle() { return CloseServiceHandle(handle); }
    }
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern Handle OpenSCManagerW(string machine, string database, uint access);
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern Handle OpenServiceW(Handle manager, string name, uint access);
    [DllImport("advapi32.dll", SetLastError=true, ExactSpelling=true)]
    private static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("advapi32.dll", SetLastError=true, ExactSpelling=true)]
    private static extern bool QueryServiceStatusEx(Handle service, int level, out Status status, uint size, out uint needed);
    [DllImport("advapi32.dll", SetLastError=true, ExactSpelling=true)]
    private static extern bool ControlService(Handle service, uint control, out BasicStatus status);
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern bool StartServiceW(Handle service, uint argc, IntPtr argv);
    private static Handle Manager() {
        Handle h=OpenSCManagerW(null,null,1); int err=Marshal.GetLastWin32Error();
        if(h.IsInvalid){h.Dispose();throw new Win32Exception(err,"OpenSCManager");} return h;
    }
    private static Handle Open(Handle manager, string name, uint access) {
        if(name!="bits" && name!="wuauserv" && name!="cryptsvc") throw new ArgumentException("Service not allowed");
        Handle h=OpenServiceW(manager,name,access); int err=Marshal.GetLastWin32Error();
        if(h.IsInvalid){h.Dispose();throw new Win32Exception(err,"OpenService "+name);} return h;
    }
    public static Status Query(string name) {
        using(Handle m=Manager()) using(Handle h=Open(m,name,4)) {
            Status s; uint needed;
            if(!QueryServiceStatusEx(h,0,out s,(uint)Marshal.SizeOf(typeof(Status)),out needed)) throw new Win32Exception(Marshal.GetLastWin32Error(),"QueryServiceStatusEx "+name);
            if(s.State<1 || s.State>7) throw new InvalidOperationException("Unknown SCM state");
            return s;
        }
    }
    public static void Stop(string name) {
        using(Handle m=Manager()) using(Handle h=Open(m,name,32)) {
            BasicStatus s;
            if(!ControlService(h,1,out s)) throw new Win32Exception(Marshal.GetLastWin32Error(),"ControlService STOP "+name);
        }
    }
    public static void Start(string name) {
        using(Handle m=Manager()) using(Handle h=Open(m,name,16)) {
            if(!StartServiceW(h,0,IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error(),"StartService "+name);
        }
    }
}
