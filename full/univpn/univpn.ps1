<#
.SYNOPSIS
One local profile: configure, connect, inspect, stop or remove its Windows entry.
.NOTES
Optional Windows vault login supplies the first factor. SMS remains interactive.
Stop keeps the dedicated Windows tunnel, keys and verified download cache.
Remove uninstalls only this named tunnel; it does not delete keys or volumes.
#>
[CmdletBinding()]
param(
    [ValidateSet('Connect','Reconnect','ReloadTunnel','CheckRoutes','Init','Status','Stop','Remove')][string]$Mode='Connect',
    [ValidatePattern('^[a-z][a-z0-9-]{0,23}$')][string]$Name='lab',
    [string]$RootDirectory,
    [string]$GatewayConfig,
    [string]$Image='javazero/univpn-docker-gateway:latest',
    [string]$AccessSubnet='10.203.0.0/30',
    [ValidateRange(1024,65535)][int]$UdpPort=51829
)

$ErrorActionPreference='Stop'
# Windows PowerShell 5.1 can evaluate this automatic variable before binding
# script defaults; resolve the default once execution has entered the file.
if ([string]::IsNullOrWhiteSpace($RootDirectory)) { $RootDirectory=$PSScriptRoot }
$script:UVPNClientDotSourced=$MyInvocation.InvocationName -eq '.'
$script:UVPNClientOptions=@{Action=$Mode;ProfileName=$Name;Root=$RootDirectory;Config=$GatewayConfig;ProfileImage=$Image;Subnet=$AccessSubnet;Port=$UdpPort}
. (Join-Path $PSScriptRoot 'windows-profile.ps1')
. (Join-Path $PSScriptRoot 'windows-prerequisites.ps1')

function Invoke-UVPNDocker {
    param([string[]]$Arguments)
    & docker @Arguments
    if ($LASTEXITCODE -ne 0) { throw 'Docker operation failed. Check Docker Desktop and this profile.' }
}

function Update-UVPNProxyBypass([string]$Root) {
    # Custom roots are separate from the desktop manager's profile directory.
    if ($Root -ne $PSScriptRoot) { return }
    $helper=Join-Path $PSScriptRoot '..\..\vpn_proxy.py'
    if (-not (Test-Path -LiteralPath $helper)) { return }
    $python=Join-Path $PSScriptRoot '..\..\.venv\Scripts\python.exe'
    try {
        & $python -B -X utf8 $helper
        if ($LASTEXITCODE) { Write-Warning 'Proxy bypass sync failed. Refresh the desktop manager.' }
    } catch { Write-Warning ('Proxy bypass sync failed: '+$_.Exception.Message) }
}

function Get-UVPNContainerState([string[]]$Compose) {
    $text = & docker @Compose exec -T vpn vpnctl status 2>$null
    if (-not $text) { throw 'VPN control is unavailable; check this profile container.' }
    try { return ($text -join "`n" | ConvertFrom-Json -ErrorAction Stop) }
    catch { throw 'VPN control returned an invalid status.' }
}

function Get-UVPNLoginFailure($Status) {
    $reason = switch ($Status.error) {
        'native_authentication_failed' { 'native_authentication_failed: native authentication ended before completion.' }
        'authentication_rejected' { 'authentication_rejected: the gateway rejected authentication.' }
        'certificate_verification_failed' { 'certificate_verification_failed: verify the certificate for this gateway.' }
        'first_connect_rejected' { 'first_connect_rejected: initial gateway connection rejected.' }
        'link_selection_rejected' { 'link_selection_rejected: gateway link selection failed.' }
        default { 'The login helper did not complete.' }
    }
    if ($Status.requires_restart) { return "$reason Stop this profile, then click Connect for a new attempt. Saved credentials are retained." }
    return "$reason Inspect the profile status before starting another attempt."
}

function Write-UVPNCompose([string]$Directory,[string]$ProfileImage) {
    $file=Join-Path $Directory 'compose.yml'
    if (Test-Path -LiteralPath $file) { return $file }
    $imageJson=ConvertTo-Json -InputObject $ProfileImage -Compress
    $metadata=Get-Content -LiteralPath (Join-Path $Directory 'profile.json') -Raw | ConvertFrom-Json
    $port=[int]$metadata.udp_port
    if ($port -lt 1024 -or $port -gt 65535) { throw 'Invalid profile UDP port.' }
    $yaml=@"
services:
  vpn:
    image: $imageJson
    cap_add: [NET_ADMIN]
    devices: [/dev/net/tun:/dev/net/tun]
    sysctls:
      net.ipv4.ip_forward: "1"
    ports: ["127.0.0.1:${port}:51820/udp"]
    volumes:
      - ./vpn.json:/config/vpn.json:ro
      - ./wg0.conf:/config/wg0.conf:ro
      - vendor-cache:/var/cache/univpn
    tmpfs:
      - /run
      - /tmp
      - /root/UniVPN:mode=0700
      - /usr/local/UniVPN/log:mode=0700
      - /usr/local/UniVPN/serviceclient/log:mode=0700
    mem_limit: 384m
    cpus: 0.5
    pids_limit: 128
    restart: "no"
    logging:
      driver: local
      options:
        max-size: 1m
        max-file: "1"
        compress: "false"
volumes:
  vendor-cache:
"@
    [IO.File]::WriteAllText($file,$yaml.Replace("`r`n","`n")+"`n",[Text.UTF8Encoding]::new($false))
    return $file
}

function Wait-UVPNRuntime([string[]]$Compose) {
    Write-Host 'Preparing the VPN runtime. First use downloads about 30 MB from the vendor; later starts use the verified cache.'
    $deadline=[DateTime]::UtcNow.AddMinutes(5)
    while ([DateTime]::UtcNow -lt $deadline) {
        & docker @Compose exec -T vpn test -S /run/univpn/control.sock 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { return }
        $container=& docker @Compose ps --all --format json
        if ($LASTEXITCODE -ne 0) { throw 'Cannot inspect this profile container.' }
        if ($container -and ($container -join "`n") -match '"State"\s*:\s*"exited"') {
            & docker @Compose logs --tail 10 vpn
            throw 'Runtime preparation failed. No login was submitted.'
        }
        Start-Sleep -Seconds 2
    }
    throw 'Runtime preparation timed out. Inspect the profile logs; no login was submitted.'
}

function Invoke-UVPNClient {
    param([string]$Action,[string]$ProfileName,[string]$Root,[string]$Config,[string]$ProfileImage,[string]$Subnet,[int]$Port)
    if ($ProfileName -cnotmatch '^[a-z][a-z0-9-]{0,23}$') { throw 'Invalid profile name.' }
    if ($Action -in @('Connect','Reconnect','ReloadTunnel','CheckRoutes','Init')) { $null=Ensure-UVPNWireGuard }
    $directory=Join-Path (Join-Path $Root 'private') $ProfileName
    $metadataPath=Join-Path $directory 'profile.json'
    if (-not (Test-Path -LiteralPath $metadataPath)) {
        if ($Action -notin @('Connect','Init')) { throw 'Profile not found. Run Connect first.' }
        $options=@{Mode='Init';Name=$ProfileName;RootDirectory=$Root;Image=$ProfileImage;AccessSubnet=$Subnet;UdpPort=$Port}
        if ($Config) { $options.GatewayConfig=$Config }
        $null=Invoke-UVPNProfile @options
    } elseif ($Action -eq 'Init') { throw 'Profile already exists; keys will not be overwritten.' }
    $metadata=Get-Content -LiteralPath $metadataPath -Raw | ConvertFrom-Json
    if ($metadata.schema_version -ne 1 -or $metadata.name -cne $ProfileName) { throw 'Profile metadata is invalid.' }
    $composeFile=Write-UVPNCompose $directory ([string]$metadata.image)
    $runtimeFile=Join-Path $PSScriptRoot 'tunnel-runtime.yml'
    $compose=@('compose','-f',$composeFile,'-f',$runtimeFile,'-p',('univpn-'+$ProfileName))
    $tunnel='univpn-'+$ProfileName
    $gatewayFile=Join-Path $directory 'vpn.json'
    $tunnelFile=Join-Path $directory ($tunnel+'.conf')
    $endpoint='127.0.0.1:'+([int]$metadata.udp_port)
    if ($Action -eq 'Init') { Write-Host ('Profile ready: '+$ProfileName); return }
    if ($Action -eq 'Stop') {
        Invoke-UVPNDocker ($compose+@('stop','vpn'))
        Update-UVPNProxyBypass $Root
        return
    }
    if ($Action -eq 'Remove') {
        $null=Invoke-UVPNGateway -Mode Uninstall -TunnelConfig $tunnelFile -Elevate
        Invoke-UVPNDocker ($compose+@('down'))
        Update-UVPNProxyBypass $Root
        return
    }
    if ($Action -eq 'Status') {
        $status=Get-UVPNContainerState $compose
        $status | Select-Object state,engine_alive,authenticated,tunnel_started,data_plane_ready | Format-List
        $plan=Invoke-UVPNGateway -Mode Plan -TunnelConfig $tunnelFile -GatewayConfig $gatewayFile -Endpoint $endpoint
        $plan.CurrentBestRoutes | Format-Table -AutoSize
        return
    }
    $null=Invoke-UVPNGateway -Mode Plan -TunnelConfig $tunnelFile -GatewayConfig $gatewayFile -Endpoint $endpoint
    # Recheck the state the user confirmed. Never turn a stale retry or route
    # check into a fresh login, or stop an authentication waiting for its SMS.
    $running=& docker @compose ps --status running --quiet vpn
    if ($LASTEXITCODE -ne 0) { throw 'Cannot inspect this profile container.' }
    if ($Action -in @('Reconnect','ReloadTunnel','CheckRoutes')) {
        if (-not $running) { throw 'Profile stopped. Refresh before connecting.' }
        $current=Get-UVPNContainerState $compose
        $loggedIn=$current.state -eq 'authenticated' -and $current.engine_alive -and $current.authenticated -and $current.tunnel_started
        $expected=switch ($Action) {
            'Reconnect'    { $current.state -eq 'failed' -and $current.requires_restart -and -not $current.authenticated }
            'ReloadTunnel' { $loggedIn -and $false -eq $current.data_plane_ready }
            'CheckRoutes'  { $loggedIn -and $current.data_plane_ready }
        }
        if (-not $expected -or $current.operation_in_progress) { throw 'Profile state changed. Refresh before continuing.' }
        if ($Action -ne 'CheckRoutes') {
            Invoke-UVPNDocker ($compose+@('stop','vpn'))
            Update-UVPNProxyBypass $Root
            $running=$null
        }
    }
    if (-not $running) { Invoke-UVPNDocker ($compose+@('up','-d','--pull','missing')) }
    Wait-UVPNRuntime $compose
    $status=Get-UVPNContainerState $compose
    if (-not $status.authenticated) {
        if ($Action -eq 'CheckRoutes') { throw 'Session ended. Refresh before connecting.' }
        $command=if ($status.state -eq 'awaiting_sms') { 'sms' } elseif ($status.state -eq 'idle') { 'login' } else {
            throw 'The previous authentication ended. Run Stop, then Connect for one new explicit login.'
        }
        $helper=Join-Path $PSScriptRoot '..\..\vpn_credentials.py'
        if ($command -eq 'login' -and (Test-Path -LiteralPath $helper)) {
            $python=Join-Path $PSScriptRoot '..\..\.venv\Scripts\python.exe'
            if (-not (Test-Path -LiteralPath $python)) { throw 'Run setup.ps1 in the repository first.' }
            & $python -B -X utf8 $helper $directory
            switch ($LASTEXITCODE) {
                0  { $command=$null }
                10 { $command='login' }
                11 { $command='sms' }
                default {
                    $status=Get-UVPNContainerState $compose
                    if ($status.state -eq 'awaiting_sms') { $command='sms' }
                    elseif ($status.authenticated) { $command=$null }
                    else { throw (Get-UVPNLoginFailure $status) }
                }
            }
        }
        if ($command) { Invoke-UVPNDocker ($compose+@('exec','vpn','vpnctl',$command)) }
    }
    $deadline=[DateTime]::UtcNow.AddSeconds(40)
    do {
        $status=Get-UVPNContainerState $compose
        if ($status.engine_alive -and $status.authenticated -and $status.tunnel_started) { break }
        if ($status.requires_restart -or -not $status.engine_alive) { throw (Get-UVPNLoginFailure $status) }
        Start-Sleep -Seconds 2
    } while ([DateTime]::UtcNow -lt $deadline)
    if (-not ($status.engine_alive -and $status.authenticated -and $status.tunnel_started)) {
        throw 'VPN tunnel did not start before the deadline.'
    }
    Write-Host ('Login successful; VPN tunnel started. Profile: '+$ProfileName)
    $existing=Get-Service -Name ('WireGuardTunnel$'+$tunnel) -ErrorAction SilentlyContinue
    if ($existing) {
        $plan=Invoke-UVPNGateway -Mode Plan -TunnelConfig $tunnelFile -GatewayConfig $gatewayFile -Endpoint $endpoint
        if ($existing.Status -ne 'Running' -or -not $plan.CurrentBestRoutes -or
            @($plan.CurrentBestRoutes | Where-Object { $_.Status -ne 'Resolved' -or $_.InterfaceAlias -cne $tunnel }).Count) {
            throw 'Existing dedicated tunnel is not ready. Inspect it or explicitly Remove; no service was overwritten.'
        }
    } else {
        $result=Join-Path $directory 'windows-result.json'
        $null=Invoke-UVPNGateway -Mode Install -TunnelConfig $tunnelFile -GatewayConfig $gatewayFile -Endpoint $endpoint -Elevate -ResultPath $result
        $installed=Get-Content -LiteralPath $result -Raw | ConvertFrom-Json
        if ($installed.Status -ne 'InstalledAndRoutesVerified') { throw 'Windows tunnel installation did not verify the target routes.' }
        $plan=Invoke-UVPNGateway -Mode Plan -TunnelConfig $tunnelFile -GatewayConfig $gatewayFile -Endpoint $endpoint
        if (-not $plan.CurrentBestRoutes -or
            @($plan.CurrentBestRoutes | Where-Object { $_.Status -ne 'Resolved' -or $_.InterfaceAlias -cne $tunnel }).Count) {
            throw 'The new Windows tunnel is not the best route to every target.'
        }
    }
    Write-Host ('Windows routes ready. Profile: '+$ProfileName)
    Update-UVPNProxyBypass $Root
}

if (-not $script:UVPNClientDotSourced) {
    try { Invoke-UVPNClient @script:UVPNClientOptions }
    catch { [Console]::Error.WriteLine('univpn: '+$_.Exception.Message); exit 1 }
}
