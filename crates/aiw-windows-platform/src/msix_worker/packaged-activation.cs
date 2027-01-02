using System;
using System.Runtime.InteropServices;
using System.ComponentModel;

// The real Windows packaged activation route. No direct file launch fallback.
[ComImport, Guid("2E941141-7F97-4756-BA1D-9DECDE894A3D"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IAiwApplicationActivationManager {
 [PreserveSig] int ActivateApplication([MarshalAs(UnmanagedType.LPWStr)] string appUserModelId,
  [MarshalAs(UnmanagedType.LPWStr)] string arguments, uint options, out uint processId);
}
public sealed class AiwPackagedActivation : IDisposable {
 [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenProcess(uint access,bool inherit,uint processId);
 [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetProcessTimes(IntPtr process,out long creation,out long exit,out long kernel,out long user);
 [DllImport("kernel32.dll", SetLastError=true)] static extern bool IsWow64Process2(IntPtr process,out ushort processMachine,out ushort nativeMachine);
 [DllImport("kernel32.dll", SetLastError=true)] static extern uint WaitForSingleObject(IntPtr process,uint milliseconds);
 [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr process,out uint code);
 [DllImport("kernel32.dll", SetLastError=true)] static extern bool TerminateProcess(IntPtr process,uint code);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
 [DllImport("user32.dll", SetLastError=true)] static extern bool PostMessageW(IntPtr window,uint message,IntPtr wparam,IntPtr lparam);
 IntPtr handle;
 bool mayTerminate;
 public uint Pid {get;private set;}
 public int OpenError {get;private set;}
 public long ActivationStarted {get;private set;}
 public IntPtr Handle {get{return handle;}}
 public static AiwPackagedActivation Activate(string aumid) {
  var result=new AiwPackagedActivation();
  var manager=(IAiwApplicationActivationManager)Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("45BA127D-10A8-46EA-8AB7-56EA9078943C")));
  try {
   uint pid;
   result.ActivationStarted=DateTime.UtcNow.ToFileTimeUtc();
   int hr=manager.ActivateApplication(aumid,null,0,out pid);
   if(hr<0)Marshal.ThrowExceptionForHR(hr);
   result.Pid=pid;
   if(pid==0)throw new InvalidOperationException("Activation returned no PID");
   // Open the returned process immediately rather than waiting for the script caller.
   result.handle=OpenProcess(0x101001,false,pid);
   result.mayTerminate=result.handle!=IntPtr.Zero;
   if(result.handle==IntPtr.Zero)result.handle=OpenProcess(0x101000,false,pid);
   if(result.handle==IntPtr.Zero)result.OpenError=Marshal.GetLastWin32Error();
   return result;
  } finally {Marshal.ReleaseComObject(manager);}
 }
 // Query the exact held AUMID activation handle. A package manifest or the
 // worker's own architecture cannot establish the architecture of this root.
 public ushort[] Wow64Machines() {
  ushort processMachine,nativeMachine;
  if(handle==IntPtr.Zero || !IsWow64Process2(handle,out processMachine,out nativeMachine))throw new Win32Exception(Marshal.GetLastWin32Error());
  return new ushort[]{processMachine,nativeMachine};
 }
 public long CreationTime() {
  long created,exit,kernel,user;
  if(handle==IntPtr.Zero || !GetProcessTimes(handle,out created,out exit,out kernel,out user))throw new Win32Exception(Marshal.GetLastWin32Error());
  return created;
 }
 public bool Wait(uint milliseconds) {
  if(handle==IntPtr.Zero)throw new InvalidOperationException("No activation process handle");
  uint status=WaitForSingleObject(handle,milliseconds);
  if(status==0)return true;
  if(status==258)return false;
  throw new Win32Exception(Marshal.GetLastWin32Error());
 }
 public uint ExitCode() {
  uint code;
  if(!Wait(0) || !GetExitCodeProcess(handle,out code))throw new InvalidOperationException("No observed process exit");
  return code;
 }
 IntPtr VisibleOwnedWindow() {
  if(Wait(0))return IntPtr.Zero;
  try {
   using(var process=System.Diagnostics.Process.GetProcessById((int)Pid)) {
    IntPtr window=process.MainWindowHandle;
    // The original activated process remains held; do not admit a recycled PID.
    return AiwMsixNative.VisibleOwnedWindow(window,Pid) && !Wait(0)?window:IntPtr.Zero;
   }
  } catch(ArgumentException) {
   if(Wait(0))return IntPtr.Zero;
   throw;
  }
 }
 public bool HasVisibleOwnedWindow() {return VisibleOwnedWindow()!=IntPtr.Zero;}
 public bool CloseOwnedWindow() {
  IntPtr window=VisibleOwnedWindow();
  return window!=IntPtr.Zero && !Wait(0) && AiwMsixNative.VisibleOwnedWindow(window,Pid)
         && PostMessageW(window,0x0010,IntPtr.Zero,IntPtr.Zero);
 }
 public string TerminateOwned() {
  if(Wait(0))return "alreadyExited";
  if(!mayTerminate)return "notPermitted";
  if(!TerminateProcess(handle,1))return Wait(0)?"alreadyExited":"terminationRequestFailed";
  return Wait(5000)?"terminationRequestedAndStopped":"terminationUnconfirmed";
 }
 public void Dispose() {if(handle!=IntPtr.Zero){CloseHandle(handle);handle=IntPtr.Zero;}}
}

// Closed package-local file check. No ACL change, arbitrary guest path, or
// launch mechanism. The ordinary worker holds the directory namespace through
// observation and releases it before the existing registration cleanup.
public sealed class AiwPackageLocalArtifact : IDisposable {
 const long Limit=16*1024*1024-1;
 const uint ReadAttributes=0x80, Synchronize=0x100000, ReadData=1, WriteData=2;
 const uint ShareRead=1, ShareReadWrite=3, Directory=0x10, Reparse=0x400, Device=0x40;
 const uint OpenExisting=1, CreateNew=2;
 [StructLayout(LayoutKind.Sequential)] struct UnicodeString {public ushort length, maximumLength;public IntPtr buffer;}
 [StructLayout(LayoutKind.Sequential)] struct ObjectAttributes {public uint length;public IntPtr root,name;public uint attributes;public IntPtr security,quality;}
 [StructLayout(LayoutKind.Sequential)] struct IoStatusBlock {public IntPtr status;public UIntPtr information;}
 [StructLayout(LayoutKind.Sequential)] struct Info {
  public uint attributes,creationLow,creationHigh,accessLow,accessHigh,writeLow,writeHigh,volume,sizeHigh,sizeLow,links,indexHigh,indexLow;
  public long Size {get{return ((long)sizeHigh<<32)|sizeLow;}}
 }
 [DllImport("ntdll.dll")] static extern int NtCreateFile(out IntPtr handle,uint access,ref ObjectAttributes attributes,out IoStatusBlock status,IntPtr allocation,uint fileAttributes,uint shares,uint disposition,uint options,IntPtr ea,uint eaLength);
 [DllImport("ntdll.dll")] static extern uint RtlNtStatusToDosError(int status);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string name,uint access,uint shares,IntPtr security,uint disposition,uint flags,IntPtr template);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern uint GetDriveTypeW(string root);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle file,out Info info);
 [DllImport("kernel32.dll",SetLastError=true)] static extern uint GetFileType(Microsoft.Win32.SafeHandles.SafeFileHandle file);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandleEx(Microsoft.Win32.SafeHandles.SafeFileHandle file,int informationClass,[Out] byte[] data,uint size);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern uint GetFinalPathNameByHandleW(Microsoft.Win32.SafeHandles.SafeFileHandle file,StringBuilder path,uint size,uint flags);
 readonly System.Collections.Generic.List<Microsoft.Win32.SafeHandles.SafeFileHandle> held=new System.Collections.Generic.List<Microsoft.Win32.SafeHandles.SafeFileHandle>();
 string scenarioPath,inputLeaf,inputSha,outputLeaf,outputSha;
 long inputSize,outputSize;
 Microsoft.Win32.SafeHandles.SafeFileHandle Scenario {get{return held[held.Count-1];}}
 static void Component(string value,bool ascii) {
  if(String.IsNullOrEmpty(value)||value.Length>255||value=="."||value==".."||value.EndsWith(".",StringComparison.Ordinal)||value.EndsWith(" ",StringComparison.Ordinal))throw new InvalidOperationException("Unsafe artifact path component.");
  foreach(char c in value)if(Char.IsControl(c)||(ascii&&c>127)||"\\/:<>\"|?*".IndexOf(c)>=0)throw new InvalidOperationException("Unsafe artifact path component.");
  string stem=value.Split('.')[0].TrimEnd(' ').ToUpperInvariant();
  if(stem=="CON"||stem=="PRN"||stem=="AUX"||stem=="NUL"||stem=="CONIN$"||stem=="CONOUT$"||
     (stem.Length==4&&(stem.StartsWith("COM",StringComparison.Ordinal)||stem.StartsWith("LPT",StringComparison.Ordinal))&&"123456789¹²³".IndexOf(stem[3])>=0))throw new InvalidOperationException("Reserved artifact path component.");
 }
 static void Contract(string leaf,long size,string sha) {
  Component(leaf,true);
  if(size<0||size>Limit||sha==null||sha.Length!=64)throw new InvalidOperationException("Reviewed artifact exceeds its fixed size or SHA-256 bound.");
  foreach(char c in sha)if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))throw new InvalidOperationException("Invalid reviewed artifact SHA-256.");
 }
 static Info Inspect(Microsoft.Win32.SafeHandles.SafeFileHandle file,bool directory,string path) {
  Info info;
  if(file.IsInvalid||GetFileType(file)!=1||!GetFileInformationByHandle(file,out info))throw new Win32Exception(Marshal.GetLastWin32Error(),"Artifact object could not be measured.");
  if((info.attributes&(Reparse|Device))!=0||((info.attributes&Directory)!=0)!=directory||info.volume==0||(info.indexHigh==0&&info.indexLow==0)||(!directory&&info.links!=1))throw new InvalidOperationException("Artifact path is not an ordinary single-link local object.");
  var name=new StringBuilder(32768);
  uint length=GetFinalPathNameByHandleW(file,name,(uint)name.Capacity,0);
  if(length==0||length>=(uint)name.Capacity)throw new Win32Exception(Marshal.GetLastWin32Error(),"Artifact path identity could not be resolved.");
  if(!String.Equals(name.ToString(),@"\\?\"+path,StringComparison.OrdinalIgnoreCase))throw new InvalidOperationException("Artifact path alias or identity mismatch.");
  if(!directory) {
   // FILE_STREAM_INFO: one unnamed NTFS data stream only. A too-small
   // buffer/error or additional named stream is a refusal, not acceptance.
   var streams=new byte[4096];
   if(!GetFileInformationByHandleEx(file,7,streams,(uint)streams.Length)||BitConverter.ToUInt32(streams,0)!=0||BitConverter.ToUInt32(streams,4)!=14||BitConverter.ToInt64(streams,8)!=info.Size||System.Text.Encoding.Unicode.GetString(streams,24,14)!="::$DATA")throw new InvalidOperationException("Artifact named stream or unobservable stream inventory refused.");
  }
  return info;
 }
 static bool Same(Info a,Info b) {return a.attributes==b.attributes&&a.volume==b.volume&&a.indexHigh==b.indexHigh&&a.indexLow==b.indexLow&&a.links==b.links&&a.Size==b.Size;}
 static Microsoft.Win32.SafeHandles.SafeFileHandle Relative(Microsoft.Win32.SafeHandles.SafeFileHandle parent,string name,string path,bool directory,uint dataAccess,uint shares,uint disposition,bool allowAbsent=false) {
  Component(name,false);
  IntPtr buffer=Marshal.StringToHGlobalUni(name), unicode=IntPtr.Zero;
  try {
   var value=new UnicodeString{length=(ushort)(name.Length*2),maximumLength=(ushort)(name.Length*2+2),buffer=buffer};
   unicode=Marshal.AllocHGlobal(Marshal.SizeOf<UnicodeString>());Marshal.StructureToPtr(value,unicode,false);
   var attributes=new ObjectAttributes{length=(uint)Marshal.SizeOf<ObjectAttributes>(),root=parent.DangerousGetHandle(),name=unicode,attributes=0x40};
   IntPtr raw;IoStatusBlock result;
   int status=NtCreateFile(out raw,dataAccess|ReadAttributes|Synchronize,ref attributes,out result,IntPtr.Zero,0x80,shares,disposition,0x00200020u|(directory?1u:0x40u),IntPtr.Zero,0);
   if(status<0){if(allowAbsent&&(status==unchecked((int)0xC0000034)||status==unchecked((int)0xC000003A)))return null;throw new Win32Exception((int)RtlNtStatusToDosError(status),"Open/create exact artifact object failed.");}
   var file=new Microsoft.Win32.SafeHandles.SafeFileHandle(raw,true);
   try {Inspect(file,directory,path);return file;}catch{file.Dispose();throw;}
  } finally {if(unicode!=IntPtr.Zero)Marshal.FreeHGlobal(unicode);Marshal.FreeHGlobal(buffer);}
 }
 static string HoldDirectory(string path,System.Collections.Generic.List<Microsoft.Win32.SafeHandles.SafeFileHandle> handles) {
  if(path==null||path.Length<4||path[1]!=':'||path[2]!='\\'||!Char.IsAsciiLetter(path[0])||path.IndexOf('/')>=0||!String.Equals(System.IO.Path.GetFullPath(path),path,StringComparison.OrdinalIgnoreCase))throw new InvalidOperationException("Fixed local artifact directory required.");
  string current=path.Substring(0,3);
  if(GetDriveTypeW(current)!=3)throw new InvalidOperationException("Fixed local artifact volume required.");
  var root=CreateFileW(current,ReadData|ReadAttributes|Synchronize,ShareReadWrite,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
  try {Inspect(root,true,current);handles.Add(root);}catch{root.Dispose();throw;}
  foreach(string part in path.Substring(3).Split('\\')) {
   Component(part,false);current=System.IO.Path.Combine(current,part);
   handles.Add(Relative(handles[handles.Count-1],part,current,true,ReadData,ShareReadWrite,OpenExisting));
  }
  return current;
 }
 static void VerifyChain(System.Collections.Generic.List<Microsoft.Win32.SafeHandles.SafeFileHandle> handles,string path) {
  for(int i=handles.Count-1;i>=0;i--){Inspect(handles[i],true,path);if(i>0)path=System.IO.Path.GetDirectoryName(path);}
 }
 static byte[] ReadExact(Microsoft.Win32.SafeHandles.SafeFileHandle handle,string path,long size,string sha) {
  Info before=Inspect(handle,false,path);
  if(before.Size!=size)throw new InvalidOperationException("Reviewed artifact byte count differs.");
  var bytes=new byte[(int)size];
  using(var file=new System.IO.FileStream(handle,System.IO.FileAccess.Read)) {
   int position=0;
   while(position<bytes.Length){int count=file.Read(bytes,position,bytes.Length-position);if(count==0)throw new InvalidOperationException("Reviewed artifact truncated.");position+=count;}
   if(file.ReadByte()!=-1||!Same(before,Inspect(handle,false,path))||!String.Equals(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)).ToLowerInvariant(),sha,StringComparison.Ordinal))throw new InvalidOperationException("Reviewed artifact bytes or identity differ.");
  }
  return bytes;
 }
 static byte[] ReadHandoff(string path,long size,string sha) {
  if(!String.Equals(System.IO.Path.GetFileName(path),"operator-input.bin",StringComparison.Ordinal))throw new InvalidOperationException("Fixed reviewed input handoff required.");
  var handles=new System.Collections.Generic.List<Microsoft.Win32.SafeHandles.SafeFileHandle>();
  try {
   string parent=HoldDirectory(System.IO.Path.GetDirectoryName(path),handles);
   byte[] bytes;
   using(var file=Relative(handles[handles.Count-1],"operator-input.bin",System.IO.Path.Combine(parent,"operator-input.bin"),false,ReadData,ShareRead,OpenExisting))bytes=ReadExact(file,path,size,sha);
   VerifyChain(handles,parent);return bytes;
  }finally{Release(handles);}
 }
 static void Release(System.Collections.Generic.List<Microsoft.Win32.SafeHandles.SafeFileHandle> handles) {for(int i=handles.Count-1;i>=0;i--)handles[i].Dispose();handles.Clear();}
 static void WriteFresh(Microsoft.Win32.SafeHandles.SafeFileHandle file,string path,byte[] bytes) {
  Info before=Inspect(file,false,path);
  if(before.Size!=0)throw new InvalidOperationException("Artifact destination must be empty.");
  using(var stream=new System.IO.FileStream(file,System.IO.FileAccess.Write)) {
   stream.Write(bytes,0,bytes.Length);stream.Flush(true);
   Info after=Inspect(file,false,path);
   if(after.Size!=bytes.Length||after.volume!=before.volume||after.indexHigh!=before.indexHigh||after.indexLow!=before.indexLow)throw new InvalidOperationException("Artifact destination identity or length changed.");
  }
 }
 public static AiwPackageLocalArtifact Prepare(string family,string inputPath,string inputLeaf,long inputSize,string inputSha,string outputLeaf,long outputSize,string outputSha) {
  if(String.IsNullOrEmpty(family)||family.Length>255||!System.Text.RegularExpressions.Regex.IsMatch(family,@"\A[A-Za-z0-9.-]+_[A-Za-z0-9]+\z"))throw new InvalidOperationException("Exact registered package family required.");
  string local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
  return PrepareInLocalState(System.IO.Path.Combine(local,"Packages",family,"LocalState"),inputPath,inputLeaf,inputSize,inputSha,outputLeaf,outputSize,outputSha);
 }
 internal static AiwPackageLocalArtifact PrepareInLocalState(string localState,string inputPath,string inputLeaf,long inputSize,string inputSha,string outputLeaf,long outputSize,string outputSha) {
  Contract(outputLeaf,outputSize,outputSha);
  if(!String.IsNullOrEmpty(inputLeaf)) {Contract(inputLeaf,inputSize,inputSha);if(String.Equals(inputLeaf,outputLeaf,StringComparison.OrdinalIgnoreCase)||String.IsNullOrEmpty(inputPath))throw new InvalidOperationException("Distinct reviewed input and output required.");}
  else if(!String.IsNullOrEmpty(inputPath)||inputSize!=0||!String.IsNullOrEmpty(inputSha))throw new InvalidOperationException("Unexpected reviewed input handoff.");
  var artifact=new AiwPackageLocalArtifact{inputLeaf=inputLeaf,inputSha=inputSha,inputSize=inputSize,outputLeaf=outputLeaf,outputSha=outputSha,outputSize=outputSize};
  try {
   byte[] input=String.IsNullOrEmpty(inputLeaf)?null:ReadHandoff(inputPath,inputSize,inputSha);
   string parent=HoldDirectory(localState,artifact.held);
   string aiw=System.IO.Path.Combine(parent,"AIW");
   artifact.held.Add(Relative(artifact.Scenario,"AIW",aiw,true,ReadData,ShareReadWrite,CreateNew));
   artifact.scenarioPath=System.IO.Path.Combine(aiw,"Scenario");
   artifact.held.Add(Relative(artifact.Scenario,"Scenario",artifact.scenarioPath,true,ReadData,ShareReadWrite,CreateNew));
   if(input!=null) {
    string path=System.IO.Path.Combine(artifact.scenarioPath,inputLeaf);
    using(var file=Relative(artifact.Scenario,inputLeaf,path,false,WriteData,ShareRead,CreateNew))WriteFresh(file,path,input);
   }
   artifact.VerifyInitial();return artifact;
  }catch{artifact.Dispose();throw;}
 }
 public string Path {get{return scenarioPath;}}
 public void VerifyInitial() {
  VerifyChain(held,scenarioPath);
  if(!String.IsNullOrEmpty(inputLeaf)) {
   string path=System.IO.Path.Combine(scenarioPath,inputLeaf);
   using(var file=Relative(Scenario,inputLeaf,path,false,ReadData,ShareRead,OpenExisting))ReadExact(file,path,inputSize,inputSha);
  }
  using(var output=Relative(Scenario,outputLeaf,System.IO.Path.Combine(scenarioPath,outputLeaf),false,ReadData,ShareRead,OpenExisting,true))if(output!=null)throw new InvalidOperationException("Reviewed output must be absent before activation.");
  VerifyChain(held,scenarioPath);
 }
 public byte[] ObserveOutput() {
  VerifyChain(held,scenarioPath);
  string path=System.IO.Path.Combine(scenarioPath,outputLeaf);
  byte[] bytes;
  using(var file=Relative(Scenario,outputLeaf,path,false,ReadData,ShareRead,OpenExisting))bytes=ReadExact(file,path,outputSize,outputSha);
  VerifyChain(held,scenarioPath);return bytes;
 }
 // The Rust wrapper owns the exact empty candidate and holds it across this
 // call. Open existing only, with compatible share-read/write (never delete).
 // Retained result and final artifact are independently linked by Rust.
 public static void PublishCandidate(string path,byte[] bytes,long size,string sha) {
  if(!String.Equals(System.IO.Path.GetFileName(path),"operator-output-candidate.bin",StringComparison.Ordinal)||bytes==null||bytes.LongLength!=size||size>Limit||!String.Equals(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)).ToLowerInvariant(),sha,StringComparison.Ordinal))throw new InvalidOperationException("Exact matching candidate bytes required.");
  var handles=new System.Collections.Generic.List<Microsoft.Win32.SafeHandles.SafeFileHandle>();
  try {
   string parent=HoldDirectory(System.IO.Path.GetDirectoryName(path),handles);
   using(var file=Relative(handles[handles.Count-1],"operator-output-candidate.bin",System.IO.Path.Combine(parent,"operator-output-candidate.bin"),false,WriteData,ShareReadWrite,OpenExisting))WriteFresh(file,path,bytes);
   VerifyChain(handles,parent);
  }finally{Release(handles);}
 }
 public sealed class StateFile {
  public string relativePath {get;private set;}
  public long sizeBytes {get;private set;}
  public string sha256 {get;private set;}
  internal StateFile(string path,long size,string hash){relativePath=path;sizeBytes=size;sha256=hash;}
 }
 public sealed class StateSnapshot {
  public string status {get;private set;}
  public StateFile[] files {get;private set;}
  internal StateSnapshot(string value,StateFile[] entries){status=value;files=entries;}
 }
 const int StateEntryLimit=64, StateDepthLimit=8;
 const long StateFileLimit=16L*1024*1024, StateTotalLimit=64L*1024*1024;
 sealed class StateHeld {
  internal Microsoft.Win32.SafeHandles.SafeFileHandle handle;
  internal string path;
  internal bool directory;
  internal Info info;
  internal string[] children;
 }
 static void StateComponent(string name) {
  Component(name,true);
  if(name.StartsWith(" ",StringComparison.Ordinal))throw new InvalidOperationException("Unsafe state path component.");
  foreach(char ch in name)if(!Char.IsAsciiLetterOrDigit(ch)&&"_+(). -".IndexOf(ch)<0)throw new InvalidOperationException("Unsafe state path component.");
 }
 static string[] StateScope(string scope) {
  if(String.IsNullOrEmpty(scope)||scope.Length>256)throw new InvalidOperationException("A bounded state folder is required.");
  var parts=scope.Split('/');
  if(parts.Length>StateDepthLimit)throw new InvalidOperationException("State scope depth exceeds limit.");
  foreach(string part in parts)StateComponent(part);
  return parts;
 }
 static void StateDeadline(System.Diagnostics.Stopwatch watch) {
  if(watch.ElapsedMilliseconds>=10000)throw new InvalidOperationException("State observation deadline elapsed.");
 }
 static bool StateSame(Info a,Info b) {
  return Same(a,b)&&a.creationLow==b.creationLow&&a.creationHigh==b.creationHigh&&a.writeLow==b.writeLow&&a.writeHigh==b.writeHigh;
 }
 static string[] StateChildren(string directory,System.Diagnostics.Stopwatch watch) {
  // All ancestors and this directory have held no-delete, no-follow leases.
  // Enumerate only their names; all child contents are opened handle-relative.
  var names=new System.Collections.Generic.SortedSet<string>(StringComparer.OrdinalIgnoreCase);
  var options=new System.IO.EnumerationOptions{AttributesToSkip=0,IgnoreInaccessible=false,RecurseSubdirectories=false,ReturnSpecialDirectories=false};
  foreach(string child in System.IO.Directory.EnumerateFileSystemEntries(directory,"*",options)) {
   StateDeadline(watch);
   string name=System.IO.Path.GetFileName(child);
   StateComponent(name);
   if(names.Count>=StateEntryLimit||!names.Add(name))throw new InvalidOperationException("State entry limit or ambiguous name.");
  }
  var result=new string[names.Count];names.CopyTo(result);return result;
 }
 static string StateHash(Microsoft.Win32.SafeHandles.SafeFileHandle handle,string path,Info before,System.Diagnostics.Stopwatch watch) {
  byte[] buffer=new byte[65536];
  using(var hash=System.Security.Cryptography.IncrementalHash.CreateHash(System.Security.Cryptography.HashAlgorithmName.SHA256)) {
   long offset=0;
   while(offset<before.Size) {
    StateDeadline(watch);
    int want=(int)Math.Min(buffer.Length,before.Size-offset);
    int count=System.IO.RandomAccess.Read(handle,buffer.AsSpan(0,want),offset);
    if(count<=0)throw new InvalidOperationException("State file truncated.");
    hash.AppendData(buffer,0,count);offset+=count;
   }
   StateDeadline(watch);
   if(System.IO.RandomAccess.Read(handle,buffer.AsSpan(0,1),offset)!=0||!StateSame(before,Inspect(handle,false,path)))throw new InvalidOperationException("State file identity or length changed.");
   StateDeadline(watch);
   return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
  }
 }
 static void CollectState(StateHeld directory,string prefix,int depth,System.Collections.Generic.List<StateHeld> measured,System.Collections.Generic.List<StateFile> files,ref int entries,ref long total,System.Diagnostics.Stopwatch watch) {
  StateDeadline(watch);
  directory.children=StateChildren(directory.path,watch);
  foreach(string name in directory.children) {
   StateDeadline(watch);
   string relative=prefix.Length==0?name:prefix+"/"+name;
   if(++entries>StateEntryLimit||depth>=StateDepthLimit||relative.Length>512)throw new InvalidOperationException("State observation scope exceeds limit.");
   string path=System.IO.Path.Combine(directory.path,name);
   var attributes=System.IO.File.GetAttributes(path);
   if((attributes&(System.IO.FileAttributes.ReparsePoint|System.IO.FileAttributes.Device))!=0)throw new InvalidOperationException("Unsafe state entry.");
   bool isDirectory=(attributes&System.IO.FileAttributes.Directory)!=0;
   var child=new StateHeld{path=path,directory=isDirectory};
   child.handle=Relative(directory.handle,name,path,isDirectory,ReadData,isDirectory?ShareReadWrite:ShareRead,OpenExisting);
   measured.Add(child); // Keep all identities leased until both inventory passes settle.
   child.info=Inspect(child.handle,isDirectory,path);
   if(isDirectory)CollectState(child,relative,depth+1,measured,files,ref entries,ref total,watch);
   else {
    long size=child.info.Size;
    if(size<0||size>StateFileLimit||total>StateTotalLimit-size)throw new InvalidOperationException("State observation byte limit exceeded.");
    total+=size;
    files.Add(new StateFile(relative,size,StateHash(child.handle,path,child.info,watch)));
   }
  }
 }
 static StateSnapshot ObserveStateUnder(string anchor,string[] prefix,string relativePath) {
  var ancestry=new System.Collections.Generic.List<Microsoft.Win32.SafeHandles.SafeFileHandle>();
  var measured=new System.Collections.Generic.List<StateHeld>();
  var watch=System.Diagnostics.Stopwatch.StartNew();
  try {
   string[] scope=StateScope(relativePath);
   string current=HoldDirectory(anchor,ancestry);
   foreach(string part in System.Linq.Enumerable.Concat(prefix,scope)) {
    StateDeadline(watch);
    string path=System.IO.Path.Combine(current,part);
    var child=Relative(ancestry[ancestry.Count-1],part,path,true,ReadData,ShareReadWrite,OpenExisting,true);
    if(child==null) {
     VerifyChain(ancestry,current);
     using(var check=Relative(ancestry[ancestry.Count-1],part,path,true,ReadData,ShareReadWrite,OpenExisting,true)) {
      if(check!=null)throw new InvalidOperationException("State folder appeared during observation.");
     }
     StateDeadline(watch);
     return new StateSnapshot("absent",Array.Empty<StateFile>());
    }
    ancestry.Add(child);current=path;
   }
   var selected=new StateHeld{handle=ancestry[ancestry.Count-1],path=current,directory=true};
   selected.info=Inspect(selected.handle,true,current);
   var files=new System.Collections.Generic.List<StateFile>();
   int entries=0;long total=0;
   CollectState(selected,"",0,measured,files,ref entries,ref total,watch);
   // Re-read exact held identities and directory rosters before publication.
   // No directory is followed from untrusted input, and incomplete scans never
   // report a partial inventory as a complete observation.
   foreach(StateHeld item in System.Linq.Enumerable.Concat(new StateHeld[]{selected},measured)) {
    StateDeadline(watch);
    if(!StateSame(item.info,Inspect(item.handle,item.directory,item.path)))throw new InvalidOperationException("State observation changed during measurement.");
    if(item.directory&&!System.Linq.Enumerable.SequenceEqual(item.children,StateChildren(item.path,watch),StringComparer.Ordinal))throw new InvalidOperationException("State directory roster changed during measurement.");
   }
   VerifyChain(ancestry,current);
   StateDeadline(watch);
   files.Sort((a,b)=>StringComparer.OrdinalIgnoreCase.Compare(a.relativePath,b.relativePath));
   return new StateSnapshot("complete",files.ToArray());
  }catch{return new StateSnapshot("unavailable",Array.Empty<StateFile>());}
  finally {
   for(int i=measured.Count-1;i>=0;i--)measured[i].handle.Dispose();
   Release(ancestry);
  }
 }
 // LocalState is derived from the actual registered package family and this
 // interactive worker's LocalApplicationData; never accept an absolute guest path.
 public static StateSnapshot ObserveState(string family,string relativePath) {
  if(String.IsNullOrEmpty(family)||family.Length>255||!System.Text.RegularExpressions.Regex.IsMatch(family,@"\A[A-Za-z0-9.-]+_[A-Za-z0-9]+\z"))return new StateSnapshot("unavailable",Array.Empty<StateFile>());
  try {
   string local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
   return ObserveStateUnder(local,new string[]{"Packages",family,"LocalState"},relativePath);
  }catch{return new StateSnapshot("unavailable",Array.Empty<StateFile>());}
 }
 // Test-only facade uses an owned scratch LocalState without registration.
 internal static StateSnapshot ObserveStateInLocalState(string localState,string relativePath) {
  return ObserveStateUnder(localState,Array.Empty<string>(),relativePath);
 }

 public void Dispose(){Release(held);}
}
