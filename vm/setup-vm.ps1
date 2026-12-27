# Creates what the test server needs: the Alpine cloud image, a key pair and a random password.
# Everything it writes is ignored by git. Existing files are kept.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$vm = $PSScriptRoot
$image = 'alpine-3.25.1-x86_64-cloudinit-r0.qcow2'
$source = "https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/cloud/$image"
New-Item -ItemType Directory -Force "$vm\download", "$vm\keys", "$vm\seed" | Out-Null

if (-not (Test-Path "$vm\download\alpine.qcow2")) {
    "Downloading $image"
    Invoke-WebRequest $source -OutFile "$vm\download\alpine.qcow2.part" -UseBasicParsing
    Invoke-WebRequest "$source.sha512" -OutFile "$vm\download\alpine.qcow2.sha512" -UseBasicParsing
    $expected = ((Get-Content "$vm\download\alpine.qcow2.sha512" -Raw).Trim() -split '\s+')[0]
    if ((Get-FileHash "$vm\download\alpine.qcow2.part" -Algorithm SHA512).Hash -ne $expected) { throw 'The image does not match its checksum.' }
    Move-Item "$vm\download\alpine.qcow2.part" "$vm\download\alpine.qcow2"
}

if (-not (Test-Path "$vm\keys\id_ed25519")) {
    # The quoting gives ssh-keygen an empty passphrase from Windows PowerShell.
    & ssh-keygen.exe -q -t ed25519 -N '""' -C sshe-test -f "$vm\keys\id_ed25519"
}

if (-not (Test-Path "$vm\credentials.txt")) {
    $bytes = New-Object byte[] 15
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $password = [Convert]::ToBase64String($bytes) -replace '[+/=]', 'x'
    Set-Content "$vm\credentials.txt" "user: test", "password: $password" -Encoding ascii
}

$password = (Get-Content "$vm\credentials.txt" | Where-Object { $_ -like 'password: *' }).Substring(10)
$key = (Get-Content "$vm\keys\id_ed25519.pub" -Raw).Trim()
$data = (Get-Content "$vm\user-data.template" -Raw).Replace('{{PUBLIC_KEY}}', $key).Replace('{{PASSWORD}}', $password) -replace "`r", ''
[IO.File]::WriteAllText("$vm\seed\user-data", $data)
[IO.File]::WriteAllText("$vm\seed\meta-data", "instance-id: sshe-test`nlocal-hostname: sshe-test`n")
