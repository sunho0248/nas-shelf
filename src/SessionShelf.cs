using System.Threading.Tasks;
using System;
using System.ComponentModel;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Windows.Forms;
using Microsoft.Win32;
using System.Threading;

class Shelf:Form {
 const string K="kernel32.dll", N="netapi32.dll", AppTag="NasShelfE41", Run=@"Software\Microsoft\Windows\CurrentVersion\Run";
 [DllImport(K,CharSet=CharSet.Unicode,SetLastError=true)] static extern int QueryDosDevice(string name,[Out] char[] buffer,int size);
 [DllImport(K,CharSet=CharSet.Unicode,SetLastError=true)] static extern bool DefineDosDevice(int flags,string name,string dest);
 [DllImport(K,CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateDirectory(string dir,IntPtr security);
 [DllImport(N,CharSet=CharSet.Unicode)] static extern int NetShareEnum(string host,int level,out IntPtr ptr,int max,out int read,out int total,ref int resume);
 [DllImport(N)] static extern int NetApiBufferFree(IntPtr ptr);
 [StructLayout(LayoutKind.Sequential)] struct Share {public IntPtr name;public uint type;public IntPtr remark;}
 public static string Host(string s){
  s=s.Trim();if(s.StartsWith(@"\\"))s=s.Substring(2);s=s.TrimEnd('\\');
  return s.Length<=253 && Regex.IsMatch(s,@"\A[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?(?:\.[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?)*\z") ? @"\\"+s:null;
 }
 public static bool Safe(string s){return !String.IsNullOrWhiteSpace(s)&&s.Length<=180&&s.Trim()==s&&!s.EndsWith(".")&&!s.EndsWith("$")&&s.IndexOfAny(Path.GetInvalidFileNameChars())<0&&!Regex.IsMatch(s,@"^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]) *(\.|$)",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);}
 public static string[] Scan(string h){
  var names=new SortedSet<string>(StringComparer.OrdinalIgnoreCase);int r=0,rc,transient=0;
  do{IntPtr p;int count,total;rc=NetShareEnum(h,1,out p,-1,out count,out total,ref r);
   try{if(rc!=0&&rc!=234)throw new Win32Exception(rc,"공유 목록 조회 실패 ("+rc+")  "+new Win32Exception(rc).Message);
    for(int i=0;i<count;i++){
     var a=(Share)Marshal.PtrToStructure(IntPtr.Add(p,i*Marshal.SizeOf(typeof(Share))),typeof(Share));
     string n=Marshal.PtrToStringUni(a.name);if((a.type&0x8000ffff)!=0||!Safe(n))continue;
     try{Directory.EnumerateFileSystemEntries(h+@"\"+n).Any();names.Add(n);}catch(UnauthorizedAccessException){}catch(IOException io){int code=NetworkCode(io.HResult);if(code!=0)transient=code;}
    }
   }finally{if(p!=IntPtr.Zero)NetApiBufferFree(p);}
  }while(rc==234);if(names.Count==0&&transient!=0)throw new Win32Exception(transient);return names.ToArray();
 }
 public static string Query(string d){char[] b=new char[32768];if(QueryDosDevice(d,b,b.Length)>0)return new string(b,0,Array.IndexOf(b,'\0'));int err=Marshal.GetLastWin32Error();if(err!=2)throw new Win32Exception(err);return null;}
 public static bool Free(string d){return Regex.IsMatch(d,"^[A-Z]:$")&&Query(d)==null&&!Environment.GetLogicalDrives().Contains(d+@"\")&&!Remembered(d);}
 static bool Remembered(string d){using(var k=Registry.CurrentUser.OpenSubKey(@"Network\"+d[0]))return k!=null;}
 readonly string root,key,run;
 readonly Func<string,string[]> scan;readonly Func<string,string,string> target;
 string Get(string name){return Registry.GetValue(@"HKEY_CURRENT_USER\"+key,name,null) as string;}
 void Set(string name,string value){Registry.SetValue(@"HKEY_CURRENT_USER\"+key,name,value);}
 string MapRoot(string id){return Get("Area"+id)=="shared"?Links.PublicRoot(id):Path.Combine(root,id);}
 string Identity(string d,string path){
  if(path==null||path.Length<32)return null;
  string id=path.Substring(path.Length-32);
  return Links.ValidId(id)&&Get("Letter"+id)==d&&path==@"\??\"+MapRoot(id)?id:null;
 }
 public bool Owned(string d){return Identity(d,Query(d))!=null;}
 void SameServer(string d,string path,string h){
  string id=Identity(d,path);
  if(id==null||!String.Equals(Get("Server"+id),h,StringComparison.OrdinalIgnoreCase))throw new Exception("다른 NAS로 변경하려면 먼저 연결을 해제하세요.");
 }
 static void Remove(string d,string path){if(!DefineDosDevice(7,d,path))throw new Win32Exception();}
 static void Add(string d,string path){if(!Free(d))throw new Exception(d+" 사용 중입니다. 다른 문자를 선택하세요.");if(!DefineDosDevice(1,d,path))throw new Win32Exception();}
 internal Func<string,string,string[],string> provision=Links.Elevate;
 internal Func<string,bool> reserved=Remembered;
 bool Matches(string dir,string h,string[] names){
  if(!Directory.Exists(dir)||(File.GetAttributes(dir)&FileAttributes.ReparsePoint)!=0)return false;
  return names.All(n=>Links.Points(Path.Combine(dir,n),target(h,n)));
 }
 string Existing(string d,string h,string[] names,string id){
  if(!Links.ValidId(id)||Get("Letter"+id)!=d||!String.Equals(Get("Server"+id),h,StringComparison.OrdinalIgnoreCase))return null;
  string saved=Get("Names"+id);
  if(saved==null||!new HashSet<string>(saved.Split('\n'),StringComparer.OrdinalIgnoreCase).SetEquals(names))return null;
  string dir=MapRoot(id);return Matches(dir,h,names)?dir:null;
 }
 string Mount(string d,string h,string[] names,string previous){
  if(previous!=null){
   SameServer(d,previous,h);
   string old=Get("Names"+Identity(d,previous));
   if(String.IsNullOrEmpty(old)||old.Split('\n').Except(names,StringComparer.OrdinalIgnoreCase).Any())throw new IOException("기존 공유 일부가 조회되지 않아 연결을 유지했습니다. 권한과 네트워크를 확인하세요.");
  }
  if(names.Any(n=>!Safe(n)))throw new IOException("지원하지 않는 공유 이름입니다.");
  string id=previous==null?Get("Cache"+d[0]):Identity(d,previous);
  string dir=Existing(d,h,names,id);
  if(dir!=null&&previous!=null)return d+" 폴더 경로 유지 중  ·  "+names.Length+"개  ·  변경 없음";
  if(reserved(d))throw new IOException("Windows에 예약된 드라이브입니다. 기존 연결을 유지합니다.");
  if(dir==null){
   Directory.CreateDirectory(root);if((File.GetAttributes(root)&FileAttributes.ReparsePoint)!=0)throw new IOException("로컬 저장소 경로를 확인하세요.");
   id=Guid.NewGuid().ToString("N");dir=Path.Combine(root,id);
   if(!CreateDirectory(dir,IntPtr.Zero))throw new Win32Exception();
   foreach(var n in names){
    if(Links.Try(Path.Combine(dir,n),target(h,n)))continue;
    if(run==Run&&MessageBox.Show(this,h+" 공유폴더를 드라이브 경로로 열려면 새 폴더 링크가 필요합니다.\n링크를 만들 때만 Windows 관리자 승인을 요청합니다.\n취소하면 연결을 바꾸지 않습니다.","폴더 링크 만들기",MessageBoxButtons.OKCancel,MessageBoxIcon.Information)!=DialogResult.OK)throw new OperationCanceledException("기존 연결을 유지했습니다.");
    dir=provision(id,h,names);break;
   }
   if(!Matches(dir,h,names))throw new IOException("폴더 링크를 확인할 수 없어 연결을 변경하지 않았습니다.");
   if(dir!=Path.Combine(root,id)){if(dir!=Links.PublicRoot(id))throw new IOException("링크 위치 오류");Set("Area"+id,"shared");}
   Set("Server"+id,h);Set("Names"+id,String.Join("\n",names));Set("Letter"+id,d);
  }
  string path=@"\??\"+dir;
  if(previous==null){Set("Cache"+d[0],id);Add(d,path);}
  else{
   if(reserved(d)||!Owned(d)||previous!=Query(d))throw new IOException("연결 상태가 변경되어 중단했습니다.");
   // DOS device definitions stack. Keep the old definition until the new one is live.
   if(!DefineDosDevice(1,d,path))throw new Win32Exception();
   try{
    if(Query(d)!=path||reserved(d))throw new IOException("다른 연결이 감지되어 중단했습니다.");
    Set("Cache"+d[0],id);
    Remove(d,previous);
   }catch{Remove(d,path);throw;}
  }
  return d+" 폴더 연결 완료  ·  "+names.Length+"개  ·  "+d+@"\"+names[0];
 }
 public TextBox host=new TextBox();public ComboBox drive=new ComboBox(),managed=new ComboBox();public CheckBox auto=new CheckBox();public ListBox list=new ListBox();public Button connect,refresh,disconnect,save;public Label status=new Label();
 bool login;string command {get{return "\""+Application.ExecutablePath+"\" --login";}}
 string Startup(){using(var k=Registry.CurrentUser.OpenSubKey(run)){if(k==null)return null;var value=k.GetValue(AppTag,null,RegistryValueOptions.DoNotExpandEnvironmentNames);return value==null?null:value as string??"?";}}
 void SaveSettings(){string h=Host(host.Text);if(h==null)throw new Exception(@"서버 주소만 입력하세요. 예: \\192.0.2.10");
  string selected=ValidateDrive();if(managed.SelectedIndex>=0)SameServer(selected,Query(selected),h);
  string old=Startup();if(old!=null&&old!=command)throw new Exception("다른 위치에서 등록한 자동 연결이 있습니다. 해당 프로그램에서 먼저 해제하세요.");
  if(auto.Checked&&command.Length>259)throw new Exception("자동 연결을 등록하려면 EXE 경로를 줄이세요.");
  if(!auto.Checked&&old!=null)using(var k=Registry.CurrentUser.OpenSubKey(run,true))k.DeleteValue(AppTag);
  Set("Settings",selected+h);if(auto.Checked&&old==null)using(var k=Registry.CurrentUser.CreateSubKey(run))k.SetValue(AppTag,command);
  Say("설정 저장 완료  ·  로그인 자동 연결 "+(auto.Checked?"켜짐":"꺼짐"),false);
 }
 void Say(string s,bool error){status.ForeColor=error?Color.Firebrick:Color.FromArgb(0,92,100);status.Text=s;}
 void Guard(Action a){try{a();}catch(Exception e){Say(e.Message,true);}}
 T Place<T>(T c,string text,int x,int y,int w,int h)where T:Control{c.Text=text;c.SetBounds(x,y,w,h);Controls.Add(c);return c;}
 Button Btn(string s,int x,int w,Action a){var b=Place(new Button(),s,x,159,w,40);b.FlatStyle=FlatStyle.Flat;b.FlatAppearance.BorderColor=Color.LightSteelBlue;b.BackColor=Color.White;b.Click+=delegate{Guard(a);};return b;}
 bool updating,working;
 string Current {get{return managed.SelectedItem as string??drive.SelectedItem as string??"";}}
 internal Func<string,bool> available=Free;
 static void Fill(ComboBox box,List<string> items){
  if(box.Items.Cast<string>().SequenceEqual(items))return;
  box.BeginUpdate();try{box.Items.Clear();box.Items.AddRange(items.ToArray());}finally{box.EndUpdate();}
 }
 internal void Letters(string preferred,bool initial=false,bool poll=false){
  var unused=new List<string>();var own=new List<string>();
  for(char c='Z';c>='A';c--){string d=c+":";
   try{if(available(d))unused.Add(d);else if(Owned(d))own.Add(d);}catch(Win32Exception){}catch(System.Security.SecurityException){}catch(UnauthorizedAccessException){}
  }
  if(initial&&preferred==""&&!login)preferred=own.FirstOrDefault()??unused.FirstOrDefault()??"";
  if(poll&&drive.Items.Cast<string>().SequenceEqual(unused)&&managed.Items.Cast<string>().SequenceEqual(own))return;
  updating=true;
  try{
   Fill(drive,unused);Fill(managed,own);
   drive.SelectedIndex=unused.IndexOf(preferred);managed.SelectedIndex=own.IndexOf(preferred);
   drive.Enabled=unused.Count>0;managed.Enabled=own.Count>0;
  }finally{updating=false;}
  State();
 }
 void Recheck(){
  if(working||updating)return;
  string old=Current;bool wasManaged=managed.SelectedIndex>=0;
  Letters(old,false,true);
  if(old!=""&&(old!=Current||wasManaged!=(managed.SelectedIndex>=0))){Letters("");Say("드라이브 상태가 변경되었습니다. 다시 선택하세요.",true);}
 }
 void Choose(ComboBox box){
  if(updating||working||box.SelectedIndex<0)return;
  string d=box.SelectedItem as string;
  if((box==drive&&!Free(d))||(box==managed&&!Owned(d))){Letters("");Say("드라이브 상태가 변경되었습니다. 다시 선택하세요.",true);return;}
  updating=true;try{(box==drive?managed:drive).SelectedIndex=-1;}finally{updating=false;}
  if(box==managed)LoadServer();State();
 }
 void LoadServer(){if(managed.SelectedIndex>=0){string id=Identity(Current,Query(Current));host.Text=id==null?"":Get("Server"+id)??"";}}
 void State(){
  string d=Current;bool on=managed.SelectedIndex>=0&&Owned(d);
  disconnect.Enabled=on;connect.Enabled=drive.SelectedIndex>=0&&Free(d);save.Enabled=refresh.Enabled=on||connect.Enabled;list.Items.Clear();
  Say(on?d+" 연결됨  ·  새로 연결하려면 ‘빈 문자’를 선택하세요.":connect.Enabled?"주소를 입력하고 연결을 누르세요.":drive.Items.Count==0?"사용 가능한 드라이브 문자가 없습니다.":"빈 문자 또는 내 연결을 선택하세요.",!on&&!connect.Enabled);
 }
 string ValidateDrive(){string d=Current;
  if(d.Length!=2||!(managed.SelectedIndex>=0?Owned(d):Free(d))){Letters("");throw new IOException("드라이브 상태가 변경되었습니다. 다시 선택하세요.");}return d;
 }
 void Work(bool attach){string h=Host(host.Text),d=ValidateDrive();if(h==null)throw new Exception(@"NAS 주소를 확인하세요. 예: \\192.0.2.10");
  string prev=Query(d);if(Identity(d,prev)==null)prev=null;
  if(prev!=null)SameServer(d,prev,h);
  if(attach&&prev==null&&!Free(d))throw new Exception("이미 사용 중인 문자입니다.");
  if(prev!=null&&!login&&run==Run&&MessageBox.Show(this,"열린 파일을 닫아 주세요. 새로 조회한 목록으로 다시 연결할까요?\n기존 연결은 새 폴더 링크가 준비된 후에만 교체됩니다.","새로고침",MessageBoxButtons.YesNo,MessageBoxIcon.Question)!=DialogResult.Yes)return;
  RunNetwork(h,d,prev,attach,false);
 }
 internal Button account,stop;
 internal Func<IntPtr,string,bool,Secret> ask=Vault.Ask;
 internal Action<string,Secret> authorize=Vault.Connect;
 internal bool Busy{get{return working;}}
 CancellationTokenSource pending;
 internal static int NetworkCode(int hr){
  if(((uint)hr>>16)!=0x8007)return 0;
  int code=hr&65535;
  // Propagate session-wide failures even when another share was already readable.
  switch(code){case 86:case 1326:case 2202:case 1219:case 1330:case 1907:case 1909:case 1331:throw new Win32Exception(code);}
  return Temporary(code)?code:0;
 }
 static bool Temporary(int n){switch(n){
  case 51:case 53:case 54:case 58:case 59:case 64:case 121:case 1231:case 1232:case 1236:case 1222:case 1311:case 1460:case 1722:case 10050:case 10051:case 10060:case 10065:case 11001:return true;
  default:return false;}}
 static string Reason(Exception ex){var w=ex as Win32Exception;if(w==null)return ex.Message;
  switch(w.NativeErrorCode){
   case 1219:return "다른 계정의 SMB 연결이 있어 중단했습니다 (1219). 기존 연결은 유지됩니다.";
   case 1909:return "계정이 잠겨 중단했습니다 (1909). NAS 관리자에게 문의하세요.";
   case 1330:case 1907:return "NAS에서 비밀번호를 먼저 변경한 후 ‘NAS 계정 저장’을 눌러 주세요.";
   case 1326:case 86:case 2202:return "NAS 인증 실패. 계정과 비밀번호를 확인한 후 ‘NAS 계정 저장’을 눌러 주세요.";
   case 5:return "접근이 거부되었습니다 (5). NAS 계정과 공유 권한을 확인하세요.";
   default:return "Windows 오류 "+w.NativeErrorCode+" · "+w.Message;
  }
 }
 void Register(){var h=Host(host.Text);if(h==null)throw new ArgumentException("NAS 주소를 먼저 입력하세요.");
  if(managed.SelectedIndex>=0)SameServer(Current,Query(Current),h);
  RunNetwork(h,Current,null,false,true);
 }
 void ClearAccount(){string h=Host(host.Text);if(h==null)throw new ArgumentException("NAS 주소를 먼저 입력하세요.");
  if(MessageBox.Show(this,h+" 에 대해 이 앱에 저장한 계정만 삭제할까요?\n현재 연결과 Windows의 다른 계정은 유지됩니다.","저장 계정 삭제",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
  Vault.Forget(h);Say("이 앱의 저장 계정을 삭제했습니다. 기존 연결은 유지됩니다.",false);
 }
 async void RunNetwork(string h,string d,string prev,bool attach,bool register){
  if(working)return;
  if(!(SynchronizationContext.Current is WindowsFormsSynchronizationContext))SynchronizationContext.SetSynchronizationContext(new WindowsFormsSynchronizationContext());
  bool automatic=login;login=false;working=true;
  pending=new CancellationTokenSource();var token=pending.Token;
  Secret entered=null;string message="";bool success=false;string[] names=null;
  try{
   foreach(Control c in Controls)if(!(c is Label))c.Enabled=false;
   list.Items.Clear();bool request=register,asked=false;
   for(int retries=0;;){
    token.ThrowIfCancellationRequested();
    if(!register){
     if(automatic&&(!String.Equals(Get("Settings"),d+h,StringComparison.OrdinalIgnoreCase)||Startup()!=command))throw new IOException("자동 연결 설정이 변경되어 중단했습니다.");
     if(prev==null?!Free(d):Query(d)!=prev||!Owned(d))throw new IOException("드라이브 상태가 변경되어 중단했습니다.");
    }
    if(request){entered=ask(Handle,h,!register);asked=true;request=false;}
    Say(h+"  ·  계정과 공유폴더를 확인하는 중입니다…",false);
    int delayCode=0;bool hasCredential=false;
    try{
     names=await Task.Run(delegate{
      token.ThrowIfCancellationRequested();
      using(Secret cached=entered==null?Vault.Load(h):null){
       Secret secret=entered??cached;hasCredential=secret!=null;
       if(hasCredential)authorize(h,secret);
       token.ThrowIfCancellationRequested();return scan(h);
      }
     });
     break;
    }catch(Win32Exception ex){
     int code=ex.NativeErrorCode;
     if(!asked&&(code==1326||code==86||code==2202||(!hasCredential&&code==5))){request=true;continue;}
     if(!automatic||!Temporary(code)||retries>=12)throw;
     delayCode=code;
    }
    token.ThrowIfCancellationRequested();retries++;
    Say("네트워크 대기 ("+delayCode+")  ·  10초 후 재시도  "+retries+" / 12",false);
    stop.Enabled=true;stop.Visible=true;
    await Task.Delay(10000,token);stop.Visible=false;
   }
   token.ThrowIfCancellationRequested();
   if(names==null||names.Length==0)throw new IOException("접근 가능한 공유폴더가 없습니다. NAS 권한을 확인하세요.");
   if(entered!=null)Vault.Store(h,entered);
   if(register)message=h+" 계정 저장 완료 · 로그인 자동 연결은 체크 후 설정 저장";
   else{
    if(automatic&&(!String.Equals(Get("Settings"),d+h,StringComparison.OrdinalIgnoreCase)||Startup()!=command))throw new IOException("자동 연결 설정이 변경되었습니다.");
    message=attach||prev!=null?Mount(d,h,names,prev):names.Length+"개 조회됨  ·  연결을 누르면 드라이브가 만들어집니다.";
   }
   success=true;
  }catch(OperationCanceledException e){message=token.IsCancellationRequested?"자동 연결을 중단했습니다.":e.Message;}
   catch(Exception e){message=Reason(e);}
  finally{
   if(entered!=null)entered.Dispose();pending.Dispose();pending=null;working=false;
   if(!IsDisposed&&!Disposing){
    stop.Visible=false;foreach(Control c in Controls)c.Enabled=true;
    Guard(delegate{Letters(d);if(success)list.Items.AddRange(names);Say(message,!success);});
    if(automatic&&success)Close();
   }
  }
 }
 public Shelf(string dir,string k,string startup,Func<string,string[]> scanner,Func<string,string,string> resolver,bool log=false){root=dir;key=k;run=startup;scan=scanner;target=resolver;login=log;
  Text="NAS 모아보기 · 폴더 경로";Font=new Font("Malgun Gothic",10);ClientSize=new Size(564,568);FormBorderStyle=FormBorderStyle.FixedSingle;MaximizeBox=false;StartPosition=FormStartPosition.CenterScreen;BackColor=Color.FromArgb(245,248,252);ForeColor=Color.FromArgb(27,48,72);
  Place(new Label(),"NAS 모아보기",24,17,300,40).Font=new Font(Font.FontFamily,18,FontStyle.Bold);
  Place(new Label(),"빈 문자",26,66,88,23);Place(new Label(),"내 연결",124,66,88,23);Place(new Label(),@"NAS 주소   예: \\192.0.2.10",223,66,316,23);
  drive.DropDownStyle=managed.DropDownStyle=ComboBoxStyle.DropDownList;
  Place(drive,"",26,94,86,32);Place(managed,"",124,94,86,32);Place(host,"",223,94,313,32);
  auto.AutoSize=true;Place(auto,"Windows 로그인 시 자동 연결  (설정 저장 후 적용)",26,126,510,27);
  connect=Btn("연결",26,105,delegate{Work(true);});connect.BackColor=Color.Teal;connect.ForeColor=Color.White;
  refresh=Btn("공유폴더 새로고침",140,166,delegate{Work(false);});
  disconnect=Btn("연결 해제",315,107,delegate{string d=ValidateDrive();string before=Query(d);if(before==null||!Owned(d)||Query(d)!=before)throw new Exception("이 앱에서 연결한 드라이브가 아닙니다.");Remove(d,before);Letters(d);Say(d+" 연결 해제 완료  ·  자동 연결 설정은 유지됩니다.",false);});
  save=Btn("설정 저장",431,105,SaveSettings);Place(status,"",26,212,514,50);
  list.IntegralHeight=false;list.HorizontalScrollbar=true;Place(list,"",26,264,510,148);
  Place(new Label(),"NAS 계정은 이 PC의 Windows 자격 증명 관리자에 저장됩니다.\n공유폴더 안에 저장하세요. 새 링크 생성 시 관리자 승인이 필요합니다.",26,421,528,51);
  var archive=Place(new LinkLabel(),"이전 연결 및 로컬 파일 보관함 열기",26,523,490,30);archive.Click+=delegate{Guard(delegate{Directory.CreateDirectory(root);System.Diagnostics.Process.Start(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"explorer.exe"),"\""+root+"\"");});};
  account=Place(new Button(),"NAS 계정 저장",26,471,148,36);account.Click+=delegate{Guard(Register);};
  var clear=Place(new Button(),"저장 계정 삭제",186,471,148,36);clear.Click+=delegate{Guard(ClearAccount);};
  stop=Place(new Button(),"재시도 중단",395,18,141,36);stop.Visible=false;stop.Click+=delegate{if(pending!=null)pending.Cancel();};
  FormClosing+=delegate{if(pending!=null)pending.Cancel();};
  string settings=Get("Settings")??"";auto.Checked=Startup()==command;
  string saved=settings.Length>2&&Regex.IsMatch(settings,@"^[A-Z]:")?settings.Substring(0,2):"";
  if(saved!="")host.Text=settings.Substring(2);
  foreach(var box in new[]{drive,managed}){
   box.SelectedIndexChanged+=delegate{Guard(delegate{Choose(box);});};
   box.DropDown+=delegate{Guard(Recheck);};
  }
  Letters(saved,true);
  if(!login&&Current==""&&managed.Items.Count>0)managed.SelectedIndex=0;
  LoadServer();
  if(saved!=""&&Current=="")Say(saved+" 사용 중 또는 예약됨  ·  다른 빈 문자를 선택하세요.",true);
  var timer=new System.Windows.Forms.Timer{Interval=2000};
  timer.Tick+=delegate{if(working||updating||drive.DroppedDown||managed.DroppedDown||!ContainsFocus)return;
   Guard(Recheck);};
  FormClosed+=delegate{timer.Dispose();};
  Shown+=delegate{timer.Start();if(login){if(!auto.Checked||managed.SelectedIndex>=0){Close();return;}
    if(saved==""||drive.SelectedIndex<0||Current!=saved){login=false;Say("저장된 문자를 사용할 수 없어 자동 연결하지 않았습니다.",true);return;}
    Guard(delegate{Work(true);});}};
 }
 [STAThread] static void Main(string[] args){
  if(args.Length==2&&args[0]=="--make-links"){Environment.ExitCode=Links.Helper(args[1]);return;}
  bool fresh;using(var m=new Mutex(true,@"Local\NasShelfE41",out fresh)){if(!fresh){if(args.Length==0)MessageBox.Show("기존 NAS 모아보기 창을 닫고 다시 실행하세요. 창을 닫아도 연결은 유지됩니다.");return;}
  Application.EnableVisualStyles();try{Application.Run(new Shelf(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),AppTag),@"Software\"+AppTag,Run,Scan,(h,n)=>h+@"\"+n,args.Contains("--login")));}catch(Exception ex){MessageBox.Show(ex.Message,AppTag);}GC.KeepAlive(m);}}
}
