// Read-only transport catalog observation. No install, reset, replay, or socket creation.
// API references: Microsoft Learn WSCEnumProtocols, WSCEnumProtocols32,
// WSCGetProviderPath32, WSAPROTOCOL_INFOW, WSAPROTOCOLCHAIN.
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace NraEngineering {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct ProtocolInfo {
        public uint ServiceFlags1, ServiceFlags2, ServiceFlags3, ServiceFlags4, ProviderFlags;
        public Guid ProviderId;
        public uint CatalogEntryId;
        public int ChainLength;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst=7)] public uint[] ChainEntries;
        public int Version, AddressFamily, MaxSockAddr, MinSockAddr, SocketType, Protocol, ProtocolMaxOffset, NetworkByteOrder, SecurityScheme;
        public uint MessageSize, ProviderReserved;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst=256)] public string Name;
    }
    public sealed class TransportRow {
        public int Architecture {get;set;}
        public uint CatalogEntryId {get;set;}
        public string ProviderId {get;set;}
        public string ProviderPath {get;set;}
        public string Name {get;set;}
        public uint[] ServiceFlags {get;set;}
        public uint ProviderFlags {get;set;}
        public int ChainLength {get;set;}
        public uint[] ChainEntries {get;set;}
        public int[] ProtocolFields {get;set;}
        public uint MessageSize {get;set;}
        public uint ProviderReserved {get;set;}
    }
    public static class TransportCatalog {
        const int WSAENOBUFS=10055, Limit=4*1024*1024, MaxRows=2048;
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("Ws2_32.dll", ExactSpelling=true)] static extern int WSAStartup(ushort version, IntPtr data);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("Ws2_32.dll", ExactSpelling=true)] static extern int WSACleanup();
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("Ws2_32.dll", ExactSpelling=true)] static extern int WSCEnumProtocols(IntPtr protocols, IntPtr buffer, ref uint length, out int error);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("Ws2_32.dll", ExactSpelling=true)] static extern int WSCEnumProtocols32(IntPtr protocols, IntPtr buffer, ref uint length, out int error);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("Ws2_32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern int WSCGetProviderPath(ref Guid id, [Out] StringBuilder path, ref int length, out int error);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("Ws2_32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern int WSCGetProviderPath32(ref Guid id, [Out] StringBuilder path, ref int length, out int error);
        public static void AssertLayout() {
            if(IntPtr.Size!=8 || Marshal.SizeOf(typeof(ProtocolInfo))!=628 || Marshal.OffsetOf(typeof(ProtocolInfo),"ProviderId").ToInt32()!=20 || Marshal.OffsetOf(typeof(ProtocolInfo),"CatalogEntryId").ToInt32()!=36 || Marshal.OffsetOf(typeof(ProtocolInfo),"ChainLength").ToInt32()!=40 || Marshal.OffsetOf(typeof(ProtocolInfo),"Version").ToInt32()!=72 || Marshal.OffsetOf(typeof(ProtocolInfo),"Name").ToInt32()!=116) throw new InvalidOperationException("Unsupported protocol ABI");
        }
        static string PathFor(Guid id, int architecture) {
            int size=32768, error; var p=new StringBuilder(size);
            int rc=architecture==32 ? WSCGetProviderPath32(ref id,p,ref size,out error) : WSCGetProviderPath(ref id,p,ref size,out error);
            if(rc!=0 || p.Length<1 || p.Length>=32768 || size<1 || size>32768) throw new InvalidOperationException("Provider path unavailable: "+architecture+" error="+error);
            return p.ToString(); // Never expand or load this DLL.
        }
        static List<TransportRow> Read(int architecture) {
            int stride=Marshal.SizeOf(typeof(ProtocolInfo)); uint capacity=65536;
            for(int attempt=0;attempt<2;attempt++) {
                IntPtr buffer=Marshal.AllocHGlobal((int)capacity);
                try {
                    uint size=capacity; int error;
                    int count=architecture==32 ? WSCEnumProtocols32(IntPtr.Zero,buffer,ref size,out error) : WSCEnumProtocols(IntPtr.Zero,buffer,ref size,out error);
                    if(count==-1 && error==WSAENOBUFS && attempt==0 && size>capacity && size<=Limit){capacity=size;continue;}
                    if(count<1 || count>MaxRows || (long)count*stride>capacity || (long)count*stride>size || size>capacity) throw new InvalidOperationException("Catalog capture incomplete: "+architecture+" error="+error);
                    var rows=new List<TransportRow>(); var ids=new HashSet<uint>(); var paths=new Dictionary<Guid,string>();
                    for(int i=0;i<count;i++) {
                        var p=(ProtocolInfo)Marshal.PtrToStructure(IntPtr.Add(buffer,checked(i*stride)),typeof(ProtocolInfo));
                        if(p.CatalogEntryId==0 || !ids.Add(p.CatalogEntryId) || p.ProviderId==Guid.Empty || p.ChainLength<0 || p.ChainLength>7 || p.ChainEntries==null || p.ChainEntries.Length!=7 || String.IsNullOrEmpty(p.Name)) throw new InvalidOperationException("Invalid or ambiguous protocol entry");
                        string path;if(!paths.TryGetValue(p.ProviderId,out path)){path=PathFor(p.ProviderId,architecture);paths.Add(p.ProviderId,path);}
                        rows.Add(new TransportRow{Architecture=architecture,CatalogEntryId=p.CatalogEntryId,ProviderId=p.ProviderId.ToString("D"),ProviderPath=path,Name=p.Name,ServiceFlags=new[]{p.ServiceFlags1,p.ServiceFlags2,p.ServiceFlags3,p.ServiceFlags4},ProviderFlags=p.ProviderFlags,ChainLength=p.ChainLength,ChainEntries=p.ChainEntries,ProtocolFields=new[]{p.Version,p.AddressFamily,p.MaxSockAddr,p.MinSockAddr,p.SocketType,p.Protocol,p.ProtocolMaxOffset,p.NetworkByteOrder,p.SecurityScheme},MessageSize=p.MessageSize,ProviderReserved=p.ProviderReserved});
                    }
                    return rows;
                } finally {Marshal.FreeHGlobal(buffer);}
            }
            throw new InvalidOperationException("Catalog changed during allocation");
        }
        public static TransportRow[] Observe() {
            if(Environment.OSVersion.Platform!=PlatformID.Win32NT) throw new PlatformNotSupportedException();
            AssertLayout();IntPtr data=Marshal.AllocHGlobal(1024);bool started=false;
            try {
                int rc=WSAStartup(0x0202,data);if(rc!=0) throw new InvalidOperationException("WSAStartup error="+rc);started=true;
                if(Marshal.ReadInt16(data)!=0x0202)throw new InvalidOperationException("Winsock version mismatch");
                var rows=Read(64);rows.AddRange(Read(32));return rows.ToArray();
            } finally {try{if(started && WSACleanup()!=0)throw new InvalidOperationException("WSACleanup failed");}finally{Marshal.FreeHGlobal(data);}}
        }
    }
}
