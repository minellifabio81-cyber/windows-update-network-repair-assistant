$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Integration/PackageIntegrity.psm1') -Force
$p=0;$f=0
function Check($n,$a,$e){if($a -ceq $e){$script:p++;"PASS $n"}else{$script:f++;"FAIL $n expected=$e actual=$a"}}
function TryPackage($dir){try{(Confirm-PackageIntegrity $dir).Status}catch{'BLOCKED'}}
$base=Join-Path ([IO.Path]::GetTempPath()) ('wura-manifest-tests-'+[guid]::NewGuid().ToString('N'))
try{
 foreach($case in @('valid','changed','extra','missing','duplicate','case_duplicate','case_mismatch','traversal','rooted','windows_device','manifest_self','nonascii','blank_line','bad_digest','empty','dir_member','backslash','trailing_dot','oversize','extra_empty_dir','nested_valid','case_dir_mismatch','crlf_valid','no_final_newline')){
  $dir=Join-Path $base $case;[void][IO.Directory]::CreateDirectory($dir)
  $file=Join-Path $dir 'Data.txt';[IO.File]::WriteAllText($file,'payload')
  $h=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
  $row="$h  Data.txt";$manifest=$row+"`n"
  switch($case){
   changed {[IO.File]::WriteAllText($file,'changed')}
   extra {[IO.File]::WriteAllText((Join-Path $dir 'extra.txt'),'extra')}
   missing {[IO.File]::Delete($file)}
   duplicate {$manifest+=$row+"`n"}
   case_duplicate {$manifest+="$h  DATA.TXT`n"}
   case_mismatch {$manifest="$h  data.txt`n"}
   traversal {$manifest="$h  ../Data.txt`n"}
   rooted {$manifest="$h  /Data.txt`n"}
   windows_device {$manifest="$h  CON.txt`n"}
   manifest_self {$manifest+="$h  SHA256SUMS.txt`n"}
   nonascii {$manifest+=[char]233}
   blank_line {$manifest+="`n"}
   bad_digest {$manifest=('x'*64)+"  Data.txt`n"}
   empty {$manifest=''}
   dir_member {[IO.File]::Delete($file);[void][IO.Directory]::CreateDirectory($file)}
   backslash {$manifest="$h  folder\Data.txt`n"}
   trailing_dot {$manifest="$h  Data.txt.`n"}
   oversize {$manifest='x'*1048577}
   extra_empty_dir {[void][IO.Directory]::CreateDirectory((Join-Path $dir 'extra'))}
   nested_valid {[void][IO.Directory]::CreateDirectory((Join-Path $dir 'sub'));[IO.File]::Move($file,(Join-Path $dir 'sub/Data.txt'));$manifest="$h  sub/Data.txt`n"}
   case_dir_mismatch {[void][IO.Directory]::CreateDirectory((Join-Path $dir 'sub'));[IO.File]::Move($file,(Join-Path $dir 'sub/Data.txt'));$manifest="$h  SUB/Data.txt`n"}
   crlf_valid {$manifest=$row+"`r`n"}
   no_final_newline {$manifest=$row}
  }
  [IO.File]::WriteAllText((Join-Path $dir 'SHA256SUMS.txt'),$manifest,[Text.UTF8Encoding]::new($false))
  Check $case (TryPackage $dir) $(if($case -in @('valid','nested_valid','crlf_valid','no_final_newline')){'PACKAGE_INTEGRITY_OK'}else{'BLOCKED'})
 }
}finally{if([IO.Directory]::Exists($base)){[IO.Directory]::Delete($base,$true)}}
"TOTAL=$($p+$f) PASS=$p FAIL=$f";if($f){exit 1};exit 0
