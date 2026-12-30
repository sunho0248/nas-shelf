using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.IO;

// No managed password strings. Only the exact app-owned, per-server credential is addressed.
sealed class Secret : IDisposable {
 internal const int Capacity=514;
 internal IntPtr Buffer=Marshal.AllocHGlobal(Capacity);
 internal int Length;
 internal string User;
 internal Secret(){Wipe(Buffer,Capacity);}
 internal static void Wipe(IntPtr p,int n){if(p!=IntPtr.Zero)for(int i=0;i<n;i++)Marshal.WriteByte(p,i,0);}
 public void Dispose(){if(Buffer!=IntPtr.Zero){Wipe(Buffer,Capacity);Marshal.FreeHGlobal(Buffer);Buffer=IntPtr.Zero;}GC.SuppressFinalize(this);}
 ~Secret(){Dispose();}
}
static class Vault {
 const string Api="advapi32.dll";
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]struct Entry {
  public int Flags,Type;public string TargetName,Comment;public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
  public int Size;public IntPtr Blob;public int Persist,Count;public IntPtr Attributes,Alias;public string User;
 }
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]struct Info {public int Size;public IntPtr Parent;public string Message,Caption;public IntPtr Banner;}
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]struct Resource {public int Scope,Type,DisplayType,Usage;public string Local,Remote,Comment,Provider;}
 [DllImport(Api,CharSet=CharSet.Unicode,SetLastError=true)]static extern bool CredRead(string target,int type,int flags,out IntPtr entry);
 [DllImport(Api,CharSet=CharSet.Unicode,SetLastError=true)]static extern bool CredWrite(ref Entry e,int flags);
 [DllImport(Api,CharSet=CharSet.Unicode,SetLastError=true)]static extern bool CredDelete(string name,int type,int flags);
 [DllImport(Api)]static extern void CredFree(IntPtr p);
 [DllImport("credui.dll",CharSet=CharSet.Unicode)]static extern int CredUIPromptForCredentials(ref Info info,string target,IntPtr reserved,int error,[In,Out]StringBuilder user,int userLength,IntPtr password,int chars,ref int save,int flags);
 [DllImport("mpr.dll",CharSet=CharSet.Unicode)]static extern int WNetAddConnection2(ref Resource net,IntPtr password,string user,int flags);
 static string Target(string h){if(String.IsNullOrEmpty(h)||h!=Shelf.Host(h))throw new ArgumentException("NAS 주소가 올바르지 않습니다.");return "NasShelfE41:SMB:"+h.Substring(2).ToLowerInvariant();}
 static void Error(int code){throw new IOException("Windows 자격 증명 관리자 오류 ("+code+"): "+new Win32Exception(code).Message);}
 internal static Secret Load(string h){IntPtr p;
  if(!CredRead(Target(h),1,0,out p)){int code=Marshal.GetLastWin32Error();if(code==1168)return null;Error(code);}
  try{var e=(Entry)Marshal.PtrToStructure(p,typeof(Entry));
   try{if(e.Size<2||e.Size>512||e.Size%2!=0||e.Blob==IntPtr.Zero||String.IsNullOrWhiteSpace(e.User))throw new IOException("저장된 계정 형식 오류입니다. NAS 계정 저장을 다시 하세요.");
    var a=new Secret{User=e.User,Length=e.Size};for(int i=0;i<e.Size;i++)Marshal.WriteByte(a.Buffer,i,Marshal.ReadByte(e.Blob,i));return a;
   }finally{Secret.Wipe(e.Blob,e.Size);}
  }finally{CredFree(p);}
 }
 internal static void Store(string h,Secret a){if(a==null||a.Buffer==IntPtr.Zero||a.Length<2||a.Length>512||a.Length%2!=0||String.IsNullOrWhiteSpace(a.User))throw new ArgumentException("NAS 계정과 비밀번호를 모두 입력하세요.");
  var e=new Entry{Type=1,TargetName=Target(h),Comment="NAS 모아보기 · SMB",Persist=2,User=a.User,Size=a.Length,Blob=a.Buffer};if(!CredWrite(ref e,0))Error(Marshal.GetLastWin32Error());}
 internal static void Forget(string h){if(!CredDelete(Target(h),1,0)){int code=Marshal.GetLastWin32Error();if(code!=1168)Error(code);}}
 internal static Secret Ask(IntPtr parent,string h,bool again){
  var ui=new Info{Size=Marshal.SizeOf(typeof(Info)),Parent=parent,Caption="NAS 모아보기 · "+h,Message=(again?"인증 실패. NAS 계정을 다시 입력하세요.":"NAS 계정과 비밀번호를 입력하세요.")+"\n"+h+" 연결 확인 후 Windows 자격 증명 관리자에 저장합니다."};
  int save=0;var name=new StringBuilder(514);var a=new Secret();
  try{int rc=CredUIPromptForCredentials(ref ui,Target(h),IntPtr.Zero,0,name,name.Capacity,a.Buffer,Secret.Capacity/2,ref save,0x40000|0x80|0x2);
   if(rc==1223)throw new OperationCanceledException("계정 입력을 취소했습니다. 저장된 정보는 변경되지 않았습니다.");if(rc!=0)Error(rc);
   a.User=name.ToString();while(a.Length<Secret.Capacity&&Marshal.ReadInt16(a.Buffer,a.Length)!=0)a.Length+=2;
   if(a.Length<2||a.Length>512||String.IsNullOrWhiteSpace(a.User))throw new ArgumentException("NAS 계정과 비밀번호를 모두 입력하세요.");return a;
  }catch{a.Dispose();throw;}
 }
 internal static void Connect(string h,Secret a){Target(h);var net=new Resource{Remote=h+@"\IPC$"};
  int rc=WNetAddConnection2(ref net,a.Buffer,a.User,4);if(rc!=0)throw new Win32Exception(rc);}
}
