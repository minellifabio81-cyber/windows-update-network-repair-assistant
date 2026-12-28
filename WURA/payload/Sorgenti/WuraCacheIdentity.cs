// WURA production cache identity adapter; Windows-only.
// Fixed Windows cache names only. No arbitrary path input.
using System;
using System.IO;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Collections.Generic;
using Microsoft.Win32.SafeHandles;
using System.Text;

public sealed class WuraCacheIdentity : IDisposable {
    const uint ListDirectory=0x1, ReadAttributes=0x80, Delete=0x10000, ShareReadWrite=3, ShareAll=7;
    const uint PinAccess=ListDirectory|ReadAttributes;
    const int SharingViolation=32;
    const uint OpenExisting=3, BackupSemantics=0x02000000, OpenReparse=0x00200000;
    const uint DirectoryAttribute=0x10, ReparseAttribute=0x400;
    [StructLayout(LayoutKind.Sequential)]
    struct FileInfo {
        public uint Attributes, CreationLow, CreationHigh, AccessLow, AccessHigh,
            WriteLow, WriteHigh, Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true, ExactSpelling=true)]
    static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    static extern bool GetFileInformationByHandle(SafeFileHandle h,out FileInfo info);
    [DllImport("kernel32.dll", SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int cls,[Out] byte[] buffer,uint size);
    [DllImport("kernel32.dll", SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    static extern bool SetFileInformationByHandle(SafeFileHandle h,int cls,IntPtr buffer,uint size);
    readonly List<SafeFileHandle> pins=new List<SafeFileHandle>();
    readonly string root;
    readonly string rootIdentity;
    readonly string currentName, backupName, savedName;
    bool disposed;
    public string Root { get { return root; } }
    public string RootIdentity { get { CheckRoot(); return rootIdentity; } }
    static SafeFileHandle Open(string p,uint access,uint share,bool absentOK) {
        SafeFileHandle h=CreateFileW(p,access,share,IntPtr.Zero,OpenExisting,BackupSemantics|OpenReparse,IntPtr.Zero);
        if(h.IsInvalid){int err=Marshal.GetLastWin32Error();h.Dispose();if(absentOK && err==2)return null;throw new Win32Exception(err,"Open directory: "+p);}
        try { FileInfo i=Info(h); if((i.Attributes&DirectoryAttribute)==0||(i.Attributes&ReparseAttribute)!=0)throw new IOException("Non-directory or reparse: "+p);return h; }
        catch {h.Dispose();throw;}
    }
    static FileInfo Info(SafeFileHandle h) { FileInfo i; if(!GetFileInformationByHandle(h,out i))throw new Win32Exception(Marshal.GetLastWin32Error());return i; }
    static string Identity(SafeFileHandle h) {
        FileInfo i=Info(h);
        if((i.Attributes&DirectoryAttribute)==0||(i.Attributes&ReparseAttribute)!=0)throw new IOException("Not a safe directory");
        byte[] b=new byte[24]; // FILE_ID_INFO: volume serial + 128-bit file ID
        if(!GetFileInformationByHandleEx(h,18,b,(uint)b.Length))throw new Win32Exception(Marshal.GetLastWin32Error(),"FileIdInfo unavailable");
        bool zero=true; for(int k=8;k<24;k++)if(b[k]!=0)zero=false;
        if(zero)throw new IOException("Zero file identity");
        return BitConverter.ToString(b).Replace("-","")+":"+i.CreationHigh.ToString("X8")+i.CreationLow.ToString("X8");
    }
    // Only the two fixed Windows Update directories, never a caller-supplied path.
    public WuraCacheIdentity(string tag,string backupStamp,string savedStamp) : this(tag,backupStamp,savedStamp,false) {}
    public WuraCacheIdentity(string tag,string backupStamp,string savedStamp,bool backupIsSaved) {
        if(tag!="SD"&&tag!="CR")throw new ArgumentException("Cache tag");
        if(!System.Text.RegularExpressions.Regex.IsMatch(backupStamp??"",@"\A[0-9]{8}_[0-9]{6}_[0-9]{1,5}\z"))throw new ArgumentException("Backup stamp");
        if(!System.Text.RegularExpressions.Regex.IsMatch(savedStamp??"",@"\A[0-9]{8}_[0-9]{6}_[0-9]{1,5}\z"))throw new ArgumentException("Saved stamp");
        string win=Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        if(!String.Equals(win,Path.GetFullPath(Environment.GetEnvironmentVariable("SystemRoot")),StringComparison.OrdinalIgnoreCase))throw new IOException("Windows root mismatch");
        root=tag=="SD"?win:Path.Combine(win,"System32");
        currentName=tag=="SD"?"SoftwareDistribution":"catroot2";
        backupName=currentName+(backupIsSaved?".WURA_SAVED_":".WURA_")+backupStamp;
        savedName=currentName+".WURA_SAVED_"+savedStamp;
        if(root.StartsWith("\\\\",StringComparison.Ordinal)||!new DriveInfo(Path.GetPathRoot(root)).DriveFormat.Equals("NTFS",StringComparison.OrdinalIgnoreCase))throw new IOException("Local NTFS required");
        var ancestors=new List<string>();for(DirectoryInfo p=new DirectoryInfo(root);p!=null;p=p.Parent)ancestors.Add(p.FullName);
        ancestors.Reverse();
        try {
            foreach(string p in ancestors)pins.Add(Open(p,PinAccess,ShareReadWrite,false));
            rootIdentity=Identity(pins[pins.Count-1]);
            // Same share-access denial as the native-tested fixture.
            CheckRoot();
        } catch {Dispose();throw;}
    }
    void CheckRoot() {
        if(disposed)throw new ObjectDisposedException("WuraCacheIdentity");
        using(SafeFileHandle h=Open(root,ReadAttributes,ShareAll,false)){
            if(Identity(h)!=rootIdentity)throw new IOException("Fixture root identity changed");
        }
    }
    public string PathFor(string name) {
        CheckRoot();
        switch(name){case "current":return Path.Combine(root,currentName);case "backup":return Path.Combine(root,backupName);case "preserved":return Path.Combine(root,savedName);default:throw new ArgumentException("Fixed cache name only");}
    }
    public string Id(string name) {
        using(SafeFileHandle h=Open(PathFor(name),ReadAttributes,ShareAll,true)){return h==null?"ABSENT":Identity(h);}
    }
    public void Move(string source,string destination,string expected) {
        string src=PathFor(source),dst=PathFor(destination);
        if(src==dst||String.IsNullOrEmpty(expected)||expected=="ABSENT")throw new ArgumentException("Invalid move");
        // DELETE access, deny shared DELETE: subsequent path replacement is not allowed while source is pinned.
        using(SafeFileHandle h=Open(src,ReadAttributes|Delete,ShareReadWrite,false)){
            if(!String.Equals(Identity(h),expected,StringComparison.Ordinal))throw new IOException("Source identity mismatch");
            if(Id(destination)!="ABSENT")throw new IOException("Destination occupied");
            byte[] name=Encoding.Unicode.GetBytes(dst+"\0");
            // FILE_RENAME_INFO alignment: x86 RootDirectory=4, length=8, name=12;
            // x64 RootDirectory=8, length=16, name=20. Zero ReplaceIfExists and RootDirectory.
            int rootOffset=IntPtr.Size==8?8:4, lenOffset=rootOffset+IntPtr.Size, nameOffset=lenOffset+4;
            int size=Math.Max(nameOffset+name.Length,IntPtr.Size==8?24:16);
            IntPtr mem=Marshal.AllocHGlobal(size);
            try {
                for(int k=0;k<size;k++)Marshal.WriteByte(mem,k,0);
                Marshal.WriteInt32(mem,lenOffset,name.Length-2);
                Marshal.Copy(name,0,IntPtr.Add(mem,nameOffset),name.Length);
                if(!SetFileInformationByHandle(h,3,mem,(uint)size))throw new Win32Exception(Marshal.GetLastWin32Error(),"Rename failed");
            } finally {Marshal.FreeHGlobal(mem);}
            if(Identity(h)!=expected||Id(destination)!=expected||Id(source)!="ABSENT")throw new IOException("Rename postcondition uncertain");
        }
    }
    public void Dispose(){if(disposed)return;disposed=true;for(int i=pins.Count-1;i>=0;i--)if(pins[i]!=null)pins[i].Dispose();pins.Clear();}
}

