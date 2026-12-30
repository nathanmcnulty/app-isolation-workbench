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
