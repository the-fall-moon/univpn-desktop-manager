# Run under PowerShell 7 on a Windows x64 build host with Go and NSIS.
[CmdletBinding()]
param(
    [string]$Python = 'python.exe',
    [string]$MakeNSIS = 'makensis.exe',
    [string]$WintunZip,
    [string]$OutputDir,
    [string]$WorkDir
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -lt 7) { throw 'Use PowerShell 7 on Windows.' }
$root = Split-Path $PSScriptRoot
$pythonExe = (Get-Command $Python -CommandType Application -ErrorAction Stop).Source
$nsis = (Get-Command $MakeNSIS -CommandType Application -ErrorAction Stop).Source
if (!$WorkDir) { $WorkDir = Join-Path $PSScriptRoot 'build' }
if (!$OutputDir) { $OutputDir = Join-Path $root 'dist' }
$work = Join-Path $WorkDir ([guid]::NewGuid().ToString('N'))
$work = (New-Item -ItemType Directory -Path $work -Force).FullName
$out = (New-Item -ItemType Directory -Path $OutputDir -Force).FullName
$stage = Join-Path $work 'UniVPN-Manager'
$preview = 5
$setup = Join-Path $out "UniVPN-Desktop-2.0.0-preview.$preview-x64-Setup.exe"
if (!$WintunZip) {
    $WintunZip = Join-Path $work 'wintun.zip'
    Invoke-WebRequest 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $WintunZip
}
if ((Get-FileHash -LiteralPath $WintunZip).Hash -ne '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51') {
    throw 'Wintun 0.14.1 archive checksum does not match the signed distribution.'
}
Expand-Archive -LiteralPath $WintunZip -DestinationPath $work
$dll = Join-Path $work 'wintun\bin\amd64\wintun.dll'
$sig = Get-AuthenticodeSignature -LiteralPath $dll
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'WireGuard LLC') { throw 'Invalid Wintun signature.' }
$icon = Join-Path $work 'uni.ico'
& (Join-Path $PSScriptRoot 'icon.ps1') -File $icon
Push-Location $root
try {
    & $pythonExe -B -c "import sys, tkinter, win32ctypes, PyInstaller; assert sys.maxsize > 2**32 and sys.version_info >= (3,12)"
    if ($LASTEXITCODE) { throw 'Check Python x64, Tk, and requirements-build.txt.' }
    & $pythonExe -B -m unittest discover -q
    if ($LASTEXITCODE) { throw 'Python regression tests failed.' }
    & $pythonExe -B -m PyInstaller --noconfirm --log-level WARN --onedir --windowed --noupx --name UniVPN-Manager --icon $icon --specpath $work --distpath $work --workpath "$work\pyi" --exclude-module vpn_backend --exclude-module cryptography --collect-submodules win32ctypes .\vpn-manager.pyw
    if ($LASTEXITCODE) { throw 'PyInstaller build failed.' }
    $licenses = (New-Item -ItemType Directory -Path "$stage\licenses" -Force).FullName
    Copy-Item -LiteralPath '.\LICENSE' -Destination "$stage\LICENSE.txt"
    Copy-Item -Path "$PSScriptRoot\licenses\*" -Destination $licenses
    Copy-Item -LiteralPath $icon,$dll -Destination $stage
    Copy-Item -LiteralPath "$work\wintun\LICENSE.txt" -Destination "$licenses\wintun-binary.txt"
    Copy-Item -LiteralPath "$PSScriptRoot\README.md" -Destination "$stage\README.md"
    $base = & $pythonExe -B -c "import sys; print(sys.base_prefix)"
    $credLicense = & $pythonExe -B -c "import importlib.metadata as m; print(next(p.locate() for p in m.files('pywin32-ctypes') if p.name=='LICENSE.txt'))"
    Copy-Item -LiteralPath $credLicense -Destination "$licenses\pywin32-ctypes.txt"
    Copy-Item -LiteralPath "$base\LICENSE.txt" -Destination "$licenses\Python.txt"
    Get-ChildItem -Path "$base\tcl\*\license.terms" | ForEach-Object {Copy-Item -LiteralPath $_.FullName -Destination "$licenses\$($_.Directory.Name).txt"}
    $env:CGO_ENABLED = '0'
    Set-Location -LiteralPath "$PSScriptRoot\engine"
    go mod download
    if ($LASTEXITCODE) { throw 'Module download failed.' }
    go mod verify
    if ($LASTEXITCODE) { throw 'Module validation failed.' }
    go vet ./...
    if ($LASTEXITCODE) { throw 'Go vet failed.' }
    go test -count=1 -timeout 90s ./...
    if ($LASTEXITCODE) { throw 'Go tests failed.' }
    go build -mod=readonly -trimpath -buildvcs=false -ldflags '-s -w' -o "$stage\UniVPN-Engine.exe" .
    if ($LASTEXITCODE) { throw 'Native engine build failed.' }
    Copy-Item -LiteralPath "$(go env GOROOT)\LICENSE" -Destination "$licenses\Go.txt"
    foreach ($module in 'github.com/danieljoos/wincred','golang.org/x/sys','golang.org/x/term','golang.zx2c4.com/wintun','golang.zx2c4.com/wireguard/windows') {
        $dir = go list -m -f '{{.Dir}}' $module
        $license = if ($module -like '*/windows') { 'COPYING' } else { 'LICENSE' }
        Copy-Item -LiteralPath "$dir\$license" -Destination "$licenses\$($module.Replace('/','-')).txt"
    }
    $check = Start-Process -FilePath "$stage\UniVPN-Manager.exe" -ArgumentList '--self-test' -WindowStyle Hidden -PassThru -Wait
    if ($check.ExitCode) { throw "Frozen application self-test failed: $($check.ExitCode)" }
    # Keep the uninstaller restricted to the files in this exact build.
    $delete = Join-Path $work 'installed-files.nsh'
    $commands = @('!macro RemovePayload Root')
    $commands += foreach ($item in Get-ChildItem -LiteralPath $stage -Recurse -File) {
        'Delete "${Root}\' + $item.FullName.Substring($stage.Length+1) + '"'
    }
    $commands += foreach ($dir in Get-ChildItem -LiteralPath $stage -Recurse -Directory | Sort-Object { $_.FullName.Length } -Descending) {
        'RMDir "${Root}\' + $dir.FullName.Substring($stage.Length+1) + '"'
    }
    $commands += '!macroend'
    Set-Content -LiteralPath $delete -Value $commands -Encoding utf8BOM
    & $nsis /V2 '/INPUTCHARSET' 'UTF8' "/DPREVIEW=$preview" "/DSTAGE=$stage" "/DOUTPUT=$setup" "/DICON=$icon" "/DDELETE_LIST=$delete" "$PSScriptRoot\setup.nsi"
    if ($LASTEXITCODE -or !(Test-Path -LiteralPath $setup)) { throw 'NSIS build failed.' }
    $digest = (Get-FileHash -LiteralPath $setup).Hash.ToLowerInvariant()
    "$digest  $(Split-Path -Leaf $setup)" | Set-Content -LiteralPath "$setup.sha256" -Encoding ascii
    Write-Output "App: $stage"
    Write-Output "Setup: $setup"
    Write-Output "SHA-256: $digest"
} finally { Pop-Location }
