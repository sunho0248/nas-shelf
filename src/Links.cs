using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;
using Microsoft.Win32.SafeHandles;

static class Links {
 const string K="kernel32.dll";
 [StructLayout(LayoutKind.Sequential)]struct Security {public int length;public IntPtr descriptor;public int inherit;}
 [DllImport(K,CharSet=CharSet.Unicode,SetLastError=true)]static extern bool CreateDirectory(string path,ref Security sec);
 [DllImport(K,CharSet=CharSet.Unicode,SetLastError=true)] [return:MarshalAs(UnmanagedType.U1)]static extern bool CreateSymbolicLink(string link,string target,int flags);
 [DllImport(K,CharSet=CharSet.Unicode,SetLastError=true)]static extern SafeFileHandle CreateFile(string path,int access,int share,IntPtr sa,int open,int flags,IntPtr template);
 [DllImport(K,SetLastError=true)]static extern bool DeviceIoControl(SafeFileHandle file,uint code,IntPtr input,int size,byte[] result,int capacity,out int used,IntPtr overlap);
 internal static bool ValidId(string id){return id!=null&&Regex.IsMatch(id,@"\A[0-9a-f]{32}\z");}
 internal static string PublicRoot(string id){
  if(!ValidId(id))throw new InvalidDataException();
  string parent=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
  if(!String.Equals(parent,Path.GetPathRoot(Environment.SystemDirectory)+"ProgramData",StringComparison.OrdinalIgnoreCase)||(File.GetAttributes(parent)&FileAttributes.ReparsePoint)!=0)throw new IOException("기본 ProgramData 위치를 사용할 수 없습니다.");
  return Path.Combine(parent,"NasShelfE41-"+id);
 }
 internal static bool Points(string link,string dest){
  using(var handle=CreateFile(link,0,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){
   if(handle.IsInvalid)return false;
   byte[] bytes=new byte[16384];int used;
   if(!DeviceIoControl(handle,0x900a8,IntPtr.Zero,0,bytes,bytes.Length,out used,IntPtr.Zero)||used<20)return false;
   uint tag=BitConverter.ToUInt32(bytes,0);bool unc=dest.StartsWith(@"\\",StringComparison.Ordinal);
   if(tag!=0xa000000c&&(unc||tag!=0xa0000003))return false;
   int start=(tag==0xa000000c?20:16)+BitConverter.ToUInt16(bytes,8),len=BitConverter.ToUInt16(bytes,10);
   string expected=unc?@"\??\UNC\"+dest.Substring(2):@"\??\"+dest;
   return start+len<=used&&String.Equals(Encoding.Unicode.GetString(bytes,start,len),expected,StringComparison.OrdinalIgnoreCase);
  }
 }
 internal static bool Try(string link,string dest){
  if(CreateSymbolicLink(link,dest,3))return true;
  int e=Marshal.GetLastWin32Error();if(e==1314||e==87)return false;throw new Win32Exception(e);
 }
 internal static string Pack(string id,string h,string[] names){
  string raw=WindowsIdentity.GetCurrent().User.Value+"\n"+id+"\n"+h+"\n"+String.Join("\n",names);
  string payload=Convert.ToBase64String(Encoding.Unicode.GetBytes(raw));
  if(payload.Length>31000)throw new IOException("폴더가 많아 한 번에 승인할 수 없습니다.");return payload;
 }
 internal static string[] Parse(string payload){
  string[] fields=new UnicodeEncoding(false,false,true).GetString(Convert.FromBase64String(payload)).Split('\n');
  if(fields.Length<4||!ValidId(fields[1])||Shelf.Host(fields[2])!=fields[2]||fields.Skip(3).Any(n=>!Shelf.Safe(n)||n.Any(c=>Char.IsControl(c)||Char.GetUnicodeCategory(c)==System.Globalization.UnicodeCategory.Format)))throw new InvalidDataException();
  SecurityIdentifier sid=new SecurityIdentifier(fields[0]);if(sid.Value!=fields[0]||(!sid.IsAccountSid()&&!fields[0].StartsWith("S-1-12-1-")))throw new InvalidDataException();return fields;
 }
 // No input path is accepted. Atomically create a fresh directory; never write into an existing one.
 internal static int Helper(string token){try{
  string[] a=Parse(token);string folder=PublicRoot(a[1]);
  if(!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))return 5;
  if(MessageBox.Show("서버: "+a[2]+"\n폴더 링크 "+(a.Length-3)+"개를 이 PC에 만듭니다.\nNAS의 파일이나 권한은 변경하지 않습니다.\n\n계속할까요?","NAS 모아보기 · 링크 생성 승인",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return 1223;
  var acl=new DirectorySecurity();acl.SetAccessRuleProtection(true,false);
  foreach(var account in new[]{new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null),new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null),new SecurityIdentifier(a[0])}){
   var rights=account.Value==a[0]?FileSystemRights.ReadAndExecute:FileSystemRights.FullControl;
   acl.AddAccessRule(new FileSystemAccessRule(account,rights,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));}
  GCHandle pin=GCHandle.Alloc(acl.GetSecurityDescriptorBinaryForm(),GCHandleType.Pinned);
  try{Security sec=new Security{length=Marshal.SizeOf(typeof(Security)),descriptor=pin.AddrOfPinnedObject()};if(!CreateDirectory(folder,ref sec))return Marshal.GetLastWin32Error();}finally{pin.Free();}
  foreach(string name in a.Skip(3))if(!CreateSymbolicLink(Path.Combine(folder,name),a[2]+@"\"+name,1))return Marshal.GetLastWin32Error();return 0;
 }catch(Exception e){MessageBox.Show(e.Message,"링크 생성 실패");return 1;}}
 internal static string Elevate(string id,string h,string[] names){
  string dir=PublicRoot(id);var info=new ProcessStartInfo(Application.ExecutablePath,"--make-links "+Pack(id,h,names)){UseShellExecute=true,Verb="runas",WorkingDirectory=Environment.SystemDirectory};
  try{using(var proc=Process.Start(info)){proc.WaitForExit();if(proc.ExitCode!=0)throw new Win32Exception(proc.ExitCode);}}
  catch(Win32Exception ex){if(ex.NativeErrorCode==1223)throw new OperationCanceledException("관리자 승인을 취소했습니다. 기존 연결은 그대로입니다.");throw;}
  return dir;
 }
}
