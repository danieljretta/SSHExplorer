# Starts the test server (Alpine in QEMU, software emulation) without any window and waits until it
# answers. SSH: 127.0.0.1:2222 and :2223, user "test". Stop it with stop-vm.ps1.
# The first boot installs packages, so it takes a few minutes.
$ErrorActionPreference = 'Stop'
$vm = $PSScriptRoot
$qemu = "$env:ProgramFiles\qemu"
if (-not (Test-Path "$qemu\qemu-system-x86_64.exe")) { throw 'QEMU is not installed (winget install SoftwareFreedomConservancy.QEMU).' }

& "$vm\setup-vm.ps1"
$firstBoot = -not (Test-Path "$vm\disk.qcow2")
if ($firstBoot) {
    & "$qemu\qemu-img.exe" create -q -f qcow2 -b "$vm\download\alpine.qcow2" -F qcow2 "$vm\disk.qcow2" 4G
    Remove-Item "$vm\known_hosts" -ErrorAction SilentlyContinue
}

$fwd = $vm -replace '\\', '/'
$info = New-Object Diagnostics.ProcessStartInfo "$qemu\qemu-system-x86_64.exe"
$info.Arguments = "-name sshe-test -machine q35 -accel tcg,thread=multi -smp 2 -m 512 " +
    "-drive `"file=$fwd/disk.qcow2,if=virtio,format=qcow2`" " +
    "-drive `"if=virtio,format=raw,readonly=on,file.driver=vvfat,file.dir=$fwd/seed,file.label=cidata`" " +
    "-nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:2223-:2223 " +
    "-display none -serial `"file:$fwd/console.log`""
$info.UseShellExecute = $false
$info.CreateNoWindow = $true
$process = [Diagnostics.Process]::Start($info)
$process.Id | Set-Content "$vm\vm.pid"
"Started the test server, PID $($process.Id). Waiting for SSH..."

function Test-Banner($port) {
    try {
        $client = New-Object Net.Sockets.TcpClient('127.0.0.1', $port)
        $client.ReceiveTimeout = 2000
        $ok = $client.GetStream().Read((New-Object byte[] 4), 0, 4) -gt 0
        $client.Close()
        $ok
    } catch { $false }
}

# Port 2223 is set up last.
$deadline = (Get-Date).AddMinutes(10)
while (-not ((Test-Banner 2222) -and (Test-Banner 2223))) {
    if ($process.HasExited) { throw 'QEMU stopped. See vm\console.log.' }
    if ((Get-Date) -gt $deadline) { throw 'The test server did not come up. See vm\console.log.' }
    Start-Sleep 3
}

# Record its host key for the scripts that use ssh.exe.
if (-not (Test-Path "$vm\known_hosts")) {
    & ssh.exe -p 2222 -i "$vm\keys\id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$fwd/known_hosts" test@127.0.0.1 true
    if ($LASTEXITCODE -ne 0) { throw 'Could not sign in to the test server.' }
}
'The test server is ready.'
