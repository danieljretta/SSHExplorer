# Tests the Explorer permissions page outside Explorer, against the test VM. Run build-shell.ps1 and
# build src\App first. Uses a temporary data folder; registers nothing.
param([string]$Picture = "$env:TEMP\sshe-permissions.png")
$ErrorActionPreference = 'Stop'
$r = (Resolve-Path "$PSScriptRoot\..\..").Path
$exe = "$r\src\App\bin\Debug\net48\SSHExplorer.exe"
$key = "$r\vm\keys\id_ed25519"
$ssh = @('-p', '2222', '-i', $key, '-o', 'BatchMode=yes', '-o', "UserKnownHostsFile=$r\vm\known_hosts", 'test@127.0.0.1')
$work = 'shelltest-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
$d = "$env:TEMP\sshe-$work"
New-Item -ItemType Directory $d | Out-Null
$rule = @{ Pattern = '127.0.0.1'; User = 'test'; KeyFile = $key; UseAgent = $false; HostKeyPolicy = 'TrustOnFirstUse' }
[IO.File]::WriteAllText("$d\config.json", (@{ Rules = @($rule) } | ConvertTo-Json -Depth 5))
& ssh.exe @ssh "mkdir -p $work/dir/sub; echo a > $work/file; chmod 640 $work/file; echo b > $work/dir/plain; echo c > $work/dir/sub/run; chmod 600 $work/dir/plain; chmod 700 $work/dir/sub/run"

$env:SSHE_DATA_DIR = $d; $env:SSHE_NO_UI = '1'; $env:SSHE_NO_EXPLORER = '1'
try {
    $agent = Start-Process $exe -ArgumentList '--link', "sshe://127.0.0.1:2222/~/$work" -PassThru
    $unc = "\\sshe\test@127.0.0.1!2222\home\test\$work"
    for ($i = 0; $i -lt 75 -and -not (Test-Path -LiteralPath $unc); $i++) { Start-Sleep -Milliseconds 200 }
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $hash = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($d.ToUpperInvariant()))
    $env:SSHE_PIPE = "SSHExplorer-$sid-" + ([BitConverter]::ToString($hash) -replace '-', '').Substring(0, 8)
    $page = "$r\dist\shell\x64\host.exe"
    $dll = "$r\dist\shell\x64\SSHExplorer.Shell.dll"

    & $page $dll "$unc\file" "$d\a.bmp" 4754 | Out-Null
    & $page $dll "$unc\dir" "$d\dir.bmp" 750 r | Out-Null
    $got = (& ssh.exe @ssh "cd $work; stat -c '%a' file dir dir/sub dir/plain dir/sub/run") -join ' '
    $expected = '4754 750 750 640 750'
    if ($got -ne $expected) { throw "permissions on the server: got '$got', expected '$expected'" }
    $reopened = (& $page $dll "$unc\file" "$d\file.bmp") -join ' '
    if ($reopened -notmatch 'mode: 4754') { throw "reopened page shows: $reopened" }
    $buttons = (& $page $dll "$unc\file" "$d\buttons.bmp" buttons) -join ' '
    $wanted = '644=rw-r--r-- 755=rwxr-xr-x 600=rw------- 700=rwx------ 4754=rwsr-xr-- 7755=rwsr-sr-t'
    if (-not $buttons.Contains($wanted)) { throw "preset buttons show: $buttons" }
    $other = (& $page $dll "C:\Windows\notepad.exe" "$d\none.bmp") -join ' '
    if ($other -notmatch '0x80004005') { throw "page offered outside \\sshe: $other" }

    Add-Type -AssemblyName System.Drawing
    $image = [Drawing.Image]::FromFile("$d\dir.bmp"); $image.Save($Picture, [Drawing.Imaging.ImageFormat]::Png); $image.Dispose()
    "permissions page: passed ($got); picture: $Picture"
}
finally {
    Start-Process $exe -ArgumentList '--quit' -Wait
    if ($agent -and -not $agent.WaitForExit(8000)) { Stop-Process -Id $agent.Id -Force }
    $env:SSHE_DATA_DIR = $null; $env:SSHE_NO_UI = $null; $env:SSHE_NO_EXPLORER = $null; $env:SSHE_PIPE = $null
    & ssh.exe @ssh "rm -rf $work"
    Remove-Item $d -Recurse -Force
}
