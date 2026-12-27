# Builds dist\SSHExplorer.exe, the single file that installs, runs and uninstalls.
#   -Test   also runs all tests (the integration tests need the VM: vm\start-vm.ps1)
# Each build counts up the last number in version.txt. The other two are changed by hand.
param([switch]$Test)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = $PSScriptRoot
Set-Location $root
$dotnet = "$env:ProgramFiles\dotnet\dotnet.exe"

# The official, unmodified WinFsp installer, checked against its publisher's signature.
$msi = "$root\dist\payload\winfsp.msi"
if (-not (Test-Path $msi)) {
    New-Item -ItemType Directory -Force (Split-Path $msi) | Out-Null
    $release = Invoke-RestMethod https://api.github.com/repos/winfsp/winfsp/releases/latest -Headers @{ 'User-Agent' = 'build-script' }
    $asset = $release.assets | Where-Object name -match '^winfsp-.*\.msi$' | Select-Object -First 1
    Invoke-WebRequest $asset.browser_download_url -OutFile $msi -UseBasicParsing
}
$signature = Get-AuthenticodeSignature $msi
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'NAVIMATICS') {
    throw "The WinFsp installer's signature is not the expected one: $($signature.Status)"
}

& "$root\build-shell.ps1"

# Every build gets its own number, so the installer can tell copies apart.
$before = (Get-Content "$root\version.txt" -Raw).Trim()
$n = [version]$before
$version = "$($n.Major).$($n.Minor).$($n.Build + 1)"
[IO.File]::WriteAllText("$root\version.txt", "$version`n")
& $dotnet build SSHExplorer.slnx -c Release -nologo -v q
if ($LASTEXITCODE -ne 0) {
    [IO.File]::WriteAllText("$root\version.txt", "$before`n")
    throw 'build failed'
}
Copy-Item src\App\bin\Release\net48\SSHExplorer.exe dist\SSHExplorer.exe -Force
'{0}  {1}  {2:N1} MB' -f "$root\dist\SSHExplorer.exe", $version, ((Get-Item dist\SSHExplorer.exe).Length / 1MB)

if ($Test) {
    # Already built, so the suites can run side by side.
    $jobs = foreach ($suite in 'Unit', 'Setup', 'Integration') {
        Start-Job -Name $suite -ArgumentList $root, $dotnet, $suite {
            param($root, $dotnet, $suite)
            Set-Location $root
            & $dotnet test "tests\$suite" -c Release --no-build -nologo 2>&1 | ForEach-Object { "$_" }
            "exit:$LASTEXITCODE"
        }
    }
    $failed = @()
    foreach ($job in $jobs) {
        $output = Receive-Job $job -Wait
        $output | Select-String 'Passed!|Failed!|\[FAIL\]|Error Message' -Context 0, 2 | ForEach-Object { $_.Line }
        if ($output -notcontains 'exit:0') { $failed += $job.Name }
        Remove-Job $job
    }
    if ($failed) { throw "tests failed: $($failed -join ', ')" }
}
