# Watches a timed share expire and an "Always" share recover from an unreachable server, then stresses
# a share with random file operations while the connection is cut. Needs the test VM and a Debug build.
# Opens no windows. Uses a temporary data folder; registers nothing.
$ErrorActionPreference = 'Stop'
$r = (Resolve-Path "$PSScriptRoot\..\..").Path
$exe = "$r\src\App\bin\Debug\net48\SSHExplorer.exe"
$key = "$r\vm\keys\id_ed25519"
$ssh = @('-p', '2222', '-i', $key, '-o', 'BatchMode=yes', '-o', "UserKnownHostsFile=$r\vm\known_hosts")
$tag = 'sc-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
$d = "$env:TEMP\sshe-$tag"; New-Item -ItemType Directory "$d\mirror" | Out-Null
function Server([string]$command, [string]$user = 'test') { & ssh.exe @ssh "$user@127.0.0.1" $command }
function Say([string]$text) { '{0:HH:mm:ss} {1}' -f (Get-Date), $text }

# A plain TCP relay that can be started late, standing in for a network that is not there yet.
$relay = {
    param($listen, $target)
    $l = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback), $listen
    $l.Start()
    while ($true) {
        $a = $l.AcceptTcpClient(); $b = New-Object Net.Sockets.TcpClient '127.0.0.1', $target
        $null = $a.GetStream().CopyToAsync($b.GetStream()); $null = $b.GetStream().CopyToAsync($a.GetStream())
    }
}

$rules = @(
    @{ Pattern = '127.0.0.1'; Port = 2222; User = 'test'; KeyFile = $key; UseAgent = $false; HostKeyPolicy = 'TrustOnFirstUse'; Mount = 'Timed'; TimedMinutes = 1; IdleMinutes = 1 },
    @{ Pattern = '127.0.0.1'; Port = 2297; User = 'test'; KeyFile = $key; UseAgent = $false; HostKeyPolicy = 'TrustOnFirstUse'; Mount = 'Permanent' },
    @{ Pattern = '127.0.0.1'; Port = 2223; User = 'test'; KeyFile = $key; UseAgent = $false; HostKeyPolicy = 'TrustOnFirstUse' })
[IO.File]::WriteAllText("$d\config.json", (@{ Rules = $rules; Permanent = @('sshe://test@127.0.0.1:2297') } | ConvertTo-Json -Depth 5))
Server "mkdir -p $tag"
$env:SSHE_DATA_DIR = $d; $env:SSHE_NO_UI = '1'; $env:SSHE_NO_EXPLORER = '1'
$job = $null
try {
    $agent = Start-Process $exe -ArgumentList '--agent' -PassThru
    Say 'started with the "Always" server unreachable'
    Start-Sleep 3
    Start-Process $exe -ArgumentList '--link', 'sshe://127.0.0.1:2222/~' -Wait
    $timed = '\\sshe\test@127.0.0.1!2222\home\test'
    for ($i = 0; $i -lt 100 -and -not (Test-Path -LiteralPath $timed); $i++) { Start-Sleep -Milliseconds 200 }
    $mounted = Get-Date
    Say "timed share mounted (at least 1 min, then while used within 1 min)"

    Start-Process $exe -ArgumentList '--link', "sshe://127.0.0.1:2223/~/$tag" -Wait
    $u = "\\sshe\test@127.0.0.1!2223\home\test\$tag"
    for ($i = 0; $i -lt 100 -and -not (Test-Path -LiteralPath $u); $i++) { Start-Sleep -Milliseconds 200 }

    $job = Start-Job -ScriptBlock $relay -ArgumentList 2297, 2222
    Say 'network "back": relay to the "Always" server started'

    # ---- random operations, mirrored locally, with the connection cut twice ----
    $random = New-Object Random 20261220
    $names = @('a.txt', 'b.bin', 'c d.txt', "$([char]0x00e9)$([char]0x65e5).txt", 'e(1).log', 'f;g.dat', "h'i.txt", 'j&k.txt', 'l%m%.txt', 'n#o.txt')
    $dirs = @('', 'one', 'one\two', 'sp ace')
    foreach ($x in $dirs | Where-Object { $_ }) { New-Item -ItemType Directory -Force "$u\$x", "$d\mirror\$x" | Out-Null }
    $errors = @(); $done = 0
    for ($i = 0; $i -lt 220; $i++) {
        if ($i -eq 70 -or $i -eq 150) { Server "pkill -f 'sshd.pam.*: [t]est'; true" root; Start-Sleep 1; Say "connection cut at operation $i" }
        $rel = [IO.Path]::Combine($dirs[$random.Next($dirs.Count)], $names[$random.Next($names.Count)])
        $op = $random.Next(7); $size = @(0, 1, 100, 4096, 70000, 300000)[$random.Next(6)]
        $bytes = New-Object byte[] $size; $random.NextBytes($bytes)
        $apply = {
            param($base)
            $p = Join-Path $base $rel
            switch ($op) {
                0 { [IO.File]::WriteAllBytes($p, $bytes) }
                1 { $s = [IO.File]::Open($p, 'Append'); try { $s.Write($bytes, 0, $bytes.Length) } finally { $s.Dispose() } }
                2 { if ([IO.File]::Exists($p)) { [IO.File]::Delete($p) } }
                3 { if ([IO.File]::Exists($p)) { $to = Join-Path $base "moved-$i.tmp"; [IO.File]::Move($p, $to); if ([IO.File]::Exists($p)) { throw 'still there after move' }; [IO.File]::Move($to, $p) } }
                4 { if ([IO.File]::Exists($p)) { $s = [IO.File]::Open($p, 'Open'); try { $s.SetLength([Math]::Min($s.Length, $size)) } finally { $s.Dispose() } } }
                5 { if ([IO.File]::Exists($p)) { $s = [IO.File]::Open($p, 'Open'); try { $s.Position = [Math]::Floor($s.Length / 2); $s.Write($bytes, 0, $bytes.Length) } finally { $s.Dispose() } } }
                6 { [IO.File]::WriteAllBytes("$p.new", $bytes); if ([IO.File]::Exists($p)) { [IO.File]::Replace("$p.new", $p, [NullString]::Value) } else { [IO.File]::Move("$p.new", $p) } }
            }
        }
        try { & $apply "$d\mirror"; & $apply $u; $done++ }
        catch { $errors += "op $i kind $op $rel : $($_.Exception.InnerException.Message)" }
    }
    Say "random operations: $done ok, $($errors.Count) failed"
    $errors | Select-Object -First 8

    $want = Get-ChildItem "$d\mirror" -Recurse -File | ForEach-Object { '{0} {1}' -f (Get-FileHash $_.FullName).Hash.ToLower(), $_.FullName.Substring("$d\mirror".Length + 1).Replace('\', '/') }
    $manifest = "$d\want.sha"
    [IO.File]::WriteAllText($manifest, (($want | ForEach-Object { $_ -replace '^(\S+) ', '$1  ./' }) -join "`n") + "`n", (New-Object Text.UTF8Encoding $false))
    [IO.File]::Copy($manifest, "$u\..\$tag.sha", $true)
    $bad = Server "cd $tag && sha256sum -c ../$tag.sha 2>&1 | grep -v ': OK$' | head -5; echo count=`$(find . -type f | wc -l)"
    Say "server check against the local mirror: files here $($want.Count); $($bad -join ' | ')"
    $seen = (Get-ChildItem -LiteralPath $u -Recurse -File | Measure-Object).Count
    Say "files seen through the share: $seen"

    # ---- the "Always" share came up by itself once the server was reachable ----
    $always = '\\sshe\test@127.0.0.1!2297\home\test'
    for ($i = 0; $i -lt 120 -and -not (Test-Path -LiteralPath $always); $i++) { Start-Sleep 1 }
    Say "Always share restored after the server became reachable: $(Test-Path -LiteralPath $always)"

    # ---- timed share: stays while used, drops a minute after the last use, returns on use ----
    while (((Get-Date) - $mounted).TotalSeconds -lt 85) { [void](Test-Path -LiteralPath "$timed\$tag"); [void][IO.Directory]::GetFiles($timed); Start-Sleep 10 }
    $last = Get-Date
    Say "timed share last used (mounted $([int]($last - $mounted).TotalSeconds) s ago); waiting for it to drop"
    for ($i = 0; $i -lt 100; $i++) {
        if (Select-String -Path "$d\log.txt" -SimpleMatch 'disconnected \\sshe\test@127.0.0.1!2222' -Quiet) { break }
        Start-Sleep 1
    }
    Say "timed share dropped $([int]((Get-Date) - $last).TotalSeconds) s after the last use"
    Say "and reconnects on use: $([bool][IO.Directory]::GetDirectories($timed))"
    '--- log'; Get-Content "$d\log.txt" | Select-String -NotMatch ' show ' | ForEach-Object Line | Select-Object -Last 14
}
finally {
    Start-Process $exe -ArgumentList '--quit' -Wait
    if ($agent -and -not $agent.WaitForExit(20000)) { 'agent did not exit'; Stop-Process -Id $agent.Id -Force }
    if ($job) { Stop-Job $job; Remove-Job $job -Force }
    $env:SSHE_DATA_DIR = $null; $env:SSHE_NO_UI = $null; $env:SSHE_NO_EXPLORER = $null
    Server "rm -rf $tag $tag.sha"
    Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue
}
