# Stops the test server started by start-vm.ps1.
$file = "$PSScriptRoot\vm.pid"
if (-not (Test-Path $file)) { 'Not running.'; return }
$process = Get-Process -Id ([int](Get-Content $file)) -ErrorAction SilentlyContinue
# The number may since have been given to another program.
if ($process -and $process.ProcessName -like 'qemu-system*') { $process.Kill(); 'Stopped.' } else { 'Not running.' }
Remove-Item $file
