# Builds the Explorer property page (x64 and ARM64) and its test host into dist\shell.
param([switch]$HostOnly)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$installer = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer"
# vcvarsall calls vswhere by name.
$env:PATH = "$env:PATH;$installer"
$vs = & "$installer\vswhere.exe" -latest -products * -property installationPath
if (-not $vs) { throw 'Visual Studio C++ build tools are not installed.' }

function Build($arch, $vcArch, $commands) {
    $out = "$root\dist\shell\$arch"
    New-Item -ItemType Directory -Force $out | Out-Null
    $script = "@echo off`r`ncall `"$vs\VC\Auxiliary\Build\vcvarsall.bat`" $vcArch >nul || exit /b 1`r`ncd /d `"$out`"`r`n" +
              (($commands | ForEach-Object { "$_ || exit /b 1" }) -join "`r`n")
    Set-Content "$out\build.cmd" $script -Encoding ascii
    cmd /c "$out\build.cmd"
    if ($LASTEXITCODE -ne 0) { throw "$arch build failed" }
}

$flags = '/nologo /W4 /O1 /MT /EHsc /DUNICODE /D_UNICODE /GS /guard:cf'
$libs = 'user32.lib gdi32.lib shell32.lib ole32.lib advapi32.lib comctl32.lib'
$dll = @(
    "rc /nologo /fo shell.res `"$root\src\Shell\shell.rc`"",
    "cl $flags /LD `"$root\src\Shell\shell.cpp`" shell.res /Fe:SSHExplorer.Shell.dll /link /DEF:`"$root\src\Shell\shell.def`" /guard:cf /DYNAMICBASE /NXCOMPAT $libs"
)
$testHost = "cl $flags `"$root\tests\ShellHost\host.cpp`" /Fe:host.exe /link $libs /MANIFEST:EMBED `"/MANIFESTDEPENDENCY:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'`""

Build 'x64' 'x64' ($dll + $testHost)
if (-not $HostOnly) { Build 'arm64' 'x64_arm64' $dll }
Get-ChildItem "$root\dist\shell\*\SSHExplorer.Shell.dll" | ForEach-Object { "{0}  {1:N0} KB" -f $_.FullName, ($_.Length / 1KB) }
