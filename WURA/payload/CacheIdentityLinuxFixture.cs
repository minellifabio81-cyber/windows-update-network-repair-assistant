// Test double only: POSIX identity and real fixture directory moves, no Win32 pinning.
using System; using System.IO; using System.Diagnostics; using System.Text.RegularExpressions;
public sealed class WuraCacheIdentity : IDisposable {
 readonly string root, current, backup, preserved, rootId; bool disposed;
 public WuraCacheIdentity(string tag,string b,string s):this(tag,b,s,false){}
 public WuraCacheIdentity(string tag,string b,string s,bool saved){
 string n=Environment.GetEnvironmentVariable("WURA_STANDALONE_FIXTURE_NAME")??"";
 if(!Regex.IsMatch(n,@"\AWURA_Standalone_Fixture_[0-9a-f]{32}\z")||!Regex.IsMatch(b??"",@"\A[0-9]{8}_[0-9]{6}_[0-9]{1,5}\z")||!Regex.IsMatch(s??"",@"\A[0-9]{8}_[0-9]{6}_[0-9]{1,5}\z")||(tag!="SD"&&tag!="CR"))throw new IOException("Fixture arguments");
 root=Path.Combine(Path.GetTempPath(),n,"FakeWindows"); if(tag=="CR")root=Path.Combine(root,"System32"); current=tag=="SD"?"SoftwareDistribution":"catroot2"; backup=current+(saved?".WURA_SAVED_":".WURA_")+b; preserved=current+".WURA_SAVED_"+s; rootId=Identity(root);if(rootId=="ABSENT")throw new IOException("Missing root"); }
 static string Identity(string p){ if(!Directory.Exists(p)){if(File.Exists(p))throw new IOException("Not directory");return "ABSENT";} if((File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0)throw new IOException("Symlink"); var si=new ProcessStartInfo("/usr/bin/stat"){RedirectStandardOutput=true,UseShellExecute=false}; foreach(string a in new[]{"-c","%d:%i:%W","--",p})si.ArgumentList.Add(a); using(var pr=Process.Start(si)){string[] a=pr.StandardOutput.ReadToEnd().Trim().Split(':');pr.WaitForExit();if(pr.ExitCode!=0||a.Length!=3)throw new IOException("stat failed");return ulong.Parse(a[0]).ToString("X16")+ulong.Parse(a[1]).ToString("X32")+":"+long.Parse(a[2]).ToString("X16");}}
 void Check(){if(disposed||Identity(root)!=rootId)throw new IOException("Root changed");}
 public string Root{get{Check();return root;}} public string RootIdentity{get{Check();return rootId;}}
 public string PathFor(string role){Check();return Path.Combine(root,role=="current"?current:role=="backup"?backup:role=="preserved"?preserved:throw new ArgumentException("role"));}
 public string Id(string role)=>Identity(PathFor(role)); public void Move(string s,string d,string expected){if(s==d||expected=="ABSENT"||Id(s)!=expected||Id(d)!="ABSENT")throw new IOException("Precondition");Directory.Move(PathFor(s),PathFor(d));if(Id(d)!=expected||Id(s)!="ABSENT")throw new IOException("Postcondition");} public void Dispose(){disposed=true;}
}
