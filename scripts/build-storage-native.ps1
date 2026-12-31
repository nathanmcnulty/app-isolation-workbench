#Requires -Version 7.6
#Requires -PSEdition Core
# Only the explicit local prune action loads these ordinary Windows file
# handles. Nothing here creates a file, follows a reparse point or deletes a
# pathname. Hold every ancestor and delete the exact revalidated leaf handle.
function Initialize-AiwBuildPruneNative {
    if ('AiwBuildPruneNative' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class AiwBuildPruneNative {
    private const uint ListDirectory = 1, ReadAttributes = 0x80, Delete = 0x10000, GenericRead = 0x80000000;
    private const uint ShareRead = 1, OpenExisting = 3;
    private const uint BackupSemantics = 0x02000000, OpenReparsePoint = 0x00200000;
    private const uint Directory = 0x10, ReparsePoint = 0x400;

    [StructLayout(LayoutKind.Sequential)]
    private struct FileInformation {
        public uint Attributes;
        public uint CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
        public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct FileIdentity {
        public ulong Volume, Low, High;
    }
    public sealed class Snapshot {
        public string Identity { get; set; }
        public long Bytes { get; set; }
        public long Ticks { get; set; }
    }

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true, ExactSpelling=true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInformation information);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int informationClass, out FileIdentity identity, uint size);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle file, int informationClass, ref int deleteFile, uint size);

    private static FileInformation InspectKind(SafeFileHandle handle, bool directory) {
        FileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) throw new Win32Exception(Marshal.GetLastWin32Error());
        if ((info.Attributes & ReparsePoint) != 0 || ((info.Attributes & Directory) != 0) != directory)
            throw new IOException("Generated library cleanup requires ordinary expected file/directory handles.");
        return info;
    }
    private static SafeFileHandle Open(string path, uint access, uint share, bool directory) {
        SafeFileHandle handle=CreateFileW(path,access,share,IntPtr.Zero,OpenExisting,
            OpenReparsePoint | (directory ? BackupSemantics : 0),IntPtr.Zero);
        if (handle.IsInvalid) {
            int error=Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new Win32Exception(error);
        }
        try { InspectKind(handle,directory); return handle; }
        catch { handle.Dispose(); throw; }
    }
    public static SafeFileHandle HoldDirectory(string path) {
        // Directory list access participates in Windows sharing checks; an
        // attribute-only handle does not reliably prevent a rename.
        return Open(path, ReadAttributes | ListDirectory, ShareRead, true);
    }
    public static SafeFileHandle HoldCargoLock(string path) {
        return Open(path, GenericRead, 0, false);
    }
    private static Snapshot Measure(SafeFileHandle handle) {
        FileInformation info=InspectKind(handle,false);
        FileIdentity id;
        if (!GetFileInformationByHandleEx(handle,18,out id,(uint)Marshal.SizeOf<FileIdentity>()))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        if (id.Low==0 && id.High==0) throw new IOException("Stable file identity is unavailable.");
        ulong size=((ulong)info.SizeHigh<<32)|info.SizeLow;
        long time=unchecked((long)(((ulong)info.WriteHigh<<32)|info.WriteLow));
        return new Snapshot { Identity=$"{id.Volume:x16}:{id.High:x16}{id.Low:x16}",
            Bytes=checked((long)size), Ticks=DateTime.FromFileTimeUtc(time).Ticks };
    }
    public static Snapshot InspectLibrary(string path) {
        using (SafeFileHandle handle=Open(path,ReadAttributes,ShareRead,false)) return Measure(handle);
    }
    public static void DeleteMatchingLibrary(string path, string identity, long bytes, long ticks) {
        // Request delete access on the exact leaf, disallow write/delete
        // sharing, and perform disposition on that handle after comparison.
        using (SafeFileHandle handle=Open(path,ReadAttributes|Delete,ShareRead,false)) {
            Snapshot current=Measure(handle);
            if (current.Identity!=identity || current.Bytes!=bytes || current.Ticks!=ticks)
                throw new IOException("Selected generated library identity changed; cleanup refused.");
            int deleteFile=1;
            if (!SetFileInformationByHandle(handle,4,ref deleteFile,4))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }
    }
}
'@
}
