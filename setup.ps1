[CmdletBinding()]
param(
    [string]$Python = 'python.exe',
    [switch]$DesktopShortcuts
)

$ErrorActionPreference = 'Stop'
$venv = Join-Path $PSScriptRoot '.venv'
$interpreter = Join-Path $venv 'Scripts\python.exe'
if (-not (Test-Path -LiteralPath $interpreter)) {
    & $Python -c "import sys, tkinter; sys.exit(0 if sys.version_info >= (3, 13) else 1)"
    if ($LASTEXITCODE) { throw 'Install Python 3.13 or newer with Tcl/Tk, or specify -Python.' }
    & $Python -m venv $venv
    if ($LASTEXITCODE) { throw 'Could not create the local Python environment.' }
}
& $interpreter -m pip install -r (Join-Path $PSScriptRoot 'requirements.txt')
if ($LASTEXITCODE) { throw 'Dependency installation failed.' }
Push-Location $PSScriptRoot
try {
    & $interpreter -B -c "import tkinter, vpn_backend, vpn_credentials; from cryptography.hazmat.primitives.serialization.pkcs7 import PKCS7EnvelopeBuilder"
    if ($LASTEXITCODE) { throw 'The installed runtime failed its import check.' }
} finally {
    Pop-Location
}
if ($DesktopShortcuts) {
    $shell = New-Object -ComObject WScript.Shell
    $desktop = [Environment]::GetFolderPath('DesktopDirectory')
    $gui = $shell.CreateShortcut((Join-Path $desktop 'UniVPN Desktop Manager.lnk'))
    $gui.TargetPath = Join-Path $venv 'Scripts\pythonw.exe'
    $gui.Arguments = '-B -X utf8 "' + (Join-Path $PSScriptRoot 'vpn-manager.pyw') + '"'
    $gui.WorkingDirectory = $PSScriptRoot
    $gui.Save()
    $connect = $shell.CreateShortcut((Join-Path $desktop 'UniVPN - Connect Labs.lnk'))
    $connect.TargetPath = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $connect.Arguments = '-NoProfile -ExecutionPolicy RemoteSigned -File "' + (Join-Path $PSScriptRoot 'connect-labs.ps1') + '"'
    $connect.WorkingDirectory = $PSScriptRoot
    $connect.Save()
}
Write-Host 'Setup complete. Open start-manager.cmd to launch the GUI.'
