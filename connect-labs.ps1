$ErrorActionPreference = 'Stop'
$Host.UI.RawUI.WindowTitle = 'UniVPN - lab1 / lab2'
$env:DOCKER_CONTEXT = 'desktop-linux'
$launcher = Join-Path $PSScriptRoot 'full\univpn\univpn.cmd'
try {
    $names = @('lab1', 'lab2' | Where-Object {
        Test-Path -LiteralPath (Join-Path $PSScriptRoot "full\univpn\private\$_\profile.json")
    })
    if (!$names.Count) { throw 'lab1 和 lab2 均未配置。' }
    Write-Host '正在等待 Docker Desktop 就绪…'
    & docker desktop start --timeout 180
    if ($LASTEXITCODE -ne 0) { throw 'Docker Desktop 启动失败。' }
    $engine = & docker info --format '{{.OSType}}'
    if ($LASTEXITCODE -ne 0 -or $engine -ne 'linux') { throw 'Linux 容器引擎尚未就绪。' }

    $failed = @()
    foreach ($name in $names) {
        Write-Host "`n正在连接 $name，请按终端提示操作。"
        & $launcher -Name $name
        if ($LASTEXITCODE -ne 0) { $failed += $name }
    }
    if ($failed.Count) { throw "连接未完成：$($failed -join '、')。请查看上方对应实例的提示。" }
    Write-Host ("已连接：" + ($names -join '、'))
} catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    [void](Read-Host '按回车关闭')
    exit 1
}
[void](Read-Host '按回车关闭窗口，VPN 将继续运行')
