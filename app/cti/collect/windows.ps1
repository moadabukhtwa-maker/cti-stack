# CTI desk server check for Windows. Read only: it changes no setting and stops nothing.
# Run in PowerShell as administrator:  powershell -ExecutionPolicy Bypass -File server-check-windows.ps1
# It writes one file, server-check-NAME-DATE.zip, in the current folder. Send that file to your CERT.
# Not collected: passwords, password hashes, web.config, databases, users' documents.
param([int]$Days = 30)
$ErrorActionPreference = 'SilentlyContinue'; $ProgressPreference = 'SilentlyContinue'
$name = 'server-check-' + $env:COMPUTERNAME + '-' + (Get-Date -Format 'yyyyMMdd-HHmm')
$dir = Join-Path (Get-Location).Path $name
New-Item -ItemType Directory -Path $dir, "$dir\files", "$dir\logs" | Out-Null
$out = New-Object System.IO.StreamWriter("$dir\report.txt", $false, (New-Object System.Text.UTF8Encoding($false)))
$epoch = [datetime]'1970-01-01'
function Unix($t) { if ($t) { [int64]($t.ToUniversalTime() - $epoch).TotalSeconds } else { 0 } }
function One($t) { ("$t" -replace '[\r\n\t|]+', ' ' -replace '(?i)((password|passwd|pwd|token|secret)[=: ]+)\S+', '$1***').Trim() }
function Section($n) { $out.WriteLine("### $n"); Write-Host "  $n" }
function Row { $out.WriteLine((($args | ForEach-Object { One $_ }) -join '|')) }
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$admin = $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$since = (Get-Date).AddDays(-$Days)
Write-Host "Collecting from $env:COMPUTERNAME, last $Days days of logs. This can take a few minutes."
$out.WriteLine('#CTI-CHECK 1 windows')
Section 'meta'
$os = Get-WmiObject Win32_OperatingSystem
$out.WriteLine("host=$env:COMPUTERNAME"); $out.WriteLine("os=$($os.Caption)"); $out.WriteLine("kernel=$($os.Version)"); $out.WriteLine("now=$(Unix (Get-Date))")
$out.WriteLine('tz=+0000'); $out.WriteLine("uid=$(if ($admin) { 0 } else { 1 })"); $out.WriteLine("days=$Days")

Section 'winadmins'
$group = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
([ADSI]"WinNT://./$group,group").Invoke('Members') | ForEach-Object { Row $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) }

Section 'winps'
$procs = Get-WmiObject Win32_Process
foreach ($p in $procs) { Row $p.ProcessId $p.ParentProcessId $p.Name $p.ExecutablePath $p.CommandLine }
Section 'winservices'
foreach ($s in Get-WmiObject Win32_Service) { Row $s.Name $s.State $s.StartMode $s.PathName }
Section 'wintasks'
$svc = New-Object -ComObject Schedule.Service; $svc.Connect()
function Tasks($f) { foreach ($t in $f.GetTasks(1)) { foreach ($a in $t.Definition.Actions) { if ($a.Path) { Row (Unix ($t.Definition.RegistrationInfo.Date -as [datetime])) $t.Path "$($a.Path) $($a.Arguments)" } } }; foreach ($x in $f.GetFolders(1)) { Tasks $x } }
Tasks $svc.GetFolder('\')
Section 'winrun'
foreach ($k in 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon') {
  $i = Get-ItemProperty $k; if ($i) { foreach ($q in $i.PSObject.Properties) { if ($q.Name -notlike 'PS*' -and ($k -notlike '*Winlogon' -or $q.Name -in 'Shell', 'Userinit')) { Row $k $q.Name $q.Value } } } }
foreach ($x in 'sethc.exe', 'utilman.exe', 'osk.exe', 'magnify.exe', 'narrator.exe') { $d = (Get-ItemProperty "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$x").Debugger; if ($d) { Row 'IFEO' $x $d } }
Section 'winwmi'
Get-WmiObject -Namespace root\subscription -Class CommandLineEventConsumer | ForEach-Object { Row $_.Name $_.CommandLineTemplate }
Get-WmiObject -Namespace root\subscription -Class ActiveScriptEventConsumer | ForEach-Object { Row $_.Name $_.ScriptText }
Section 'defender'
$m = Get-MpPreference; foreach ($e in @($m.ExclusionPath) + @($m.ExclusionProcess) + @($m.ExclusionExtension)) { if ($e) { Row 'exclusion' 0 $e } }
if ($m.DisableRealtimeMonitoring) { Row 'off' 0 'real-time protection' }
foreach ($d in Get-MpThreatDetection) { Row 'found' (Unix $d.InitialDetectionTime) (($d.Resources | Select-Object -First 3) -join ' ') }
Section 'net'
netstat -ano | Select-Object -Skip 4 | ForEach-Object { $out.WriteLine($_.Trim()) }
Section 'hosts'
Get-Content "$env:windir\System32\drivers\etc\hosts" | Where-Object { $_ -notmatch '^\s*(#|$)' } | ForEach-Object { Row $_ }

Section 'events'
function Events($log, $ids) { Get-WinEvent -FilterHashtable @{ LogName = $log; Id = $ids; StartTime = $since } -MaxEvents 100000 }
# The rare events are asked for alone, so that a flood of wrong passwords cannot push them out. Newest first.
foreach ($e in @(Events 'Security' 4720, 4732, 4698, 1102) + @(Events 'Security' 4624) + @(Events 'Security' 4625)) {
  $x = [xml]$e.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
  if ($e.Id -eq 4624 -and $d['LogonType'] -notin '3', '10') { continue }
  if ($e.Id -eq 4624 -and ($d['IpAddress'] -in '-', '::1', '127.0.0.1', $null)) { continue }
  $extra = ''; if ($e.Id -eq 4698) { $extra = $d['TaskName'] + ' ' + ([regex]::Match($d['TaskContent'], '(?s)<Exec>.*?</Exec>').Value -replace '<[^>]+>', ' ') }; if ($e.Id -eq 4732) { $extra = "$($d['TargetSid']) $($d['MemberSid'])" }
  Row $e.Id (Unix $e.TimeCreated) $d['IpAddress'] $d['TargetUserName'] $d['LogonType'] $extra }
foreach ($e in Events 'System' 7045, 104) { $p = $e.Properties; Row $e.Id (Unix $e.TimeCreated) '' "$($p[0].Value)" '' "$($p[1].Value)" }
foreach ($e in Events 'Microsoft-Windows-PowerShell/Operational' 4104) { if ($e.Level -eq 3 -and $e.Message -notmatch 'CTI-CHECK') { $t = "$($e.Properties[2].Value)"; Row 4104 (Unix $e.TimeCreated) '' '' '' $t.Substring(0, [Math]::Min(500, $t.Length)) } }

$roots = @('C:\inetpub\wwwroot', 'C:\xampp\htdocs', 'C:\wamp\www', 'C:\wamp64\www'); $logdirs = @('C:\inetpub\logs\LogFiles', 'C:\xampp\apache\logs')
[xml]$iis = Get-Content "$env:windir\System32\inetsrv\config\applicationHost.config"
if ($iis) { foreach ($v in $iis.SelectNodes('//virtualDirectory')) { $roots += [Environment]::ExpandEnvironmentVariables($v.physicalPath) }; foreach ($l in $iis.SelectNodes('//logFile')) { if ($l.directory) { $logdirs += [Environment]::ExpandEnvironmentVariables($l.directory) } } }
foreach ($t in Get-ChildItem 'C:\Program Files\Apache Software Foundation', 'C:\') { if ($t.Name -like '*tomcat*') { $roots += "$($t.FullName)\webapps"; $logdirs += "$($t.FullName)\logs" } }
foreach ($x in 'V15', 'V14') { $roots += "C:\Program Files\Microsoft\Exchange Server\$x\FrontEnd\HttpProxy" }
$roots = $roots | Where-Object { $_ -and (Test-Path $_) } | Sort-Object -Unique
Section 'roots'; $roots | ForEach-Object { Row $_ }
Section 'web'
$risky = 'eval|Execute|assert|base64_decode|FromBase64String|gzinflate|shell_exec|passthru|system *\(|exec *\(|ProcessBuilder|defineClass|Process\.Start|ProcessStartInfo|Assembly\.Load|wscript\.shell'
$n = 0; $left = @(); $conf = '^(wp-)?(config|conf|conn|connect|connection|settings?|database|db|local|env|secrets?|credentials?|web\.config)'
foreach ($f in Get-ChildItem $roots -Recurse -Force -Include *.php, *.phtml, *.asp, *.aspx, *.ashx, *.asmx, *.asa, *.cer, *.jsp, *.jspx | Where-Object { -not $_.PSIsContainer -and $_.Length -lt 1MB -and $_.Length -gt 0 } | Sort-Object FullName -Unique | Sort-Object CreationTimeUtc -Descending) {
  $born = @($f.CreationTimeUtc, $f.LastWriteTimeUtc) | Sort-Object | Select-Object -Last 1
  Row ([int64]($born - $epoch).TotalSeconds) ([int64]($f.LastWriteTimeUtc - $epoch).TotalSeconds) $f.Length '' $f.FullName
  if ($f.Name -match $conf) { $left += $f.FullName; continue }
  if ($n -lt 4000 -and ($born -gt $since.ToUniversalTime() -or (Select-String -LiteralPath $f.FullName -Pattern $risky -Quiet))) {
    $to = Join-Path "$dir\files" ($f.FullName -replace ':', ''); New-Item -ItemType Directory -Force (Split-Path $to) | Out-Null; Copy-Item -LiteralPath $f.FullName $to; $n++ } }
Section 'notcopied'; $left | Select-Object -First 200 | ForEach-Object { Row $_ }
Section 'truncated'; if ($n -ge 4000) { Row 'more than 4000 scripts' }
Get-ChildItem $logdirs -Recurse -Include *.log, *access_log* | Where-Object { $_.LastWriteTime -gt $since -and $_.Length -ge 500MB } | ForEach-Object { Row 'log over 500 MB' $_.FullName }
$out.Close()
Write-Host '  logs'
foreach ($l in $logdirs | Sort-Object -Unique) { foreach ($f in Get-ChildItem $l -Recurse -Include u_ex*.log, *access*.log, *access_log* | Where-Object { $_.LastWriteTime -gt $since -and $_.Length -lt 500MB }) {
  $to = Join-Path "$dir\logs" ($f.FullName -replace ':', ''); New-Item -ItemType Directory -Force (Split-Path $to) | Out-Null; Copy-Item -LiteralPath $f.FullName $to } }
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory($dir, "$dir.zip")
if (Test-Path "$dir.zip") { Remove-Item $dir -Recurse -Force }
if (-not $admin) { Write-Host 'Warning: not run as administrator, so much is missing. Run it again as administrator.' }
Write-Host "`nDone: $dir.zip"
Write-Host 'Send this file protected. Do not delete anything on the server until your CERT answers.'
