#Requires -Version 5.1
<#
.SYNOPSIS
    anyech 本地证书管理：生成 / 安装信任 / 卸载信任，三合一。

.DESCRIPTION
    anyech 要在本机以 HTTPS 提供 DoH 端点，浏览器才会接受它。浏览器只信任由
    受信任根证书签发的证书，所以需要两步：
      1. 安装本地 CA 到「受信任的根证书颁发机构」
      2. 用该 CA 签发覆盖 localhost 的证书
    本脚本用 mkcert 完成这两步，并提供反向卸载。

.PARAMETER Action
    install    生成证书并安装 CA 信任（默认）
    generate   只生成证书，不动信任库
    uninstall  从信任库移除本地 CA，并删除证书文件
    status     查看当前安装状态

.PARAMETER Force
    覆盖已存在的证书文件。

.EXAMPLE
    .\setup-cert.ps1
    生成证书并安装信任，一步到位（需要管理员权限）。

.EXAMPLE
    .\setup-cert.ps1 status
    检查是否已经安装。
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('install', 'generate', 'uninstall', 'status')]
    [string]$Action = 'install',

    [switch]$Force
)

$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$MkcertExe = Join-Path $ScriptDir 'mkcert.exe'
$CertFile  = Join-Path $ScriptDir 'localhost.pem'
$KeyFile   = Join-Path $ScriptDir 'localhost-key.pem'

# mkcert 生成的根 CA 的 subject 形如 "O=mkcert development CA, OU=<user>@<host>"。
$CaNamePattern = 'mkcert development CA'

# 三个名字都签上，浏览器填 localhost 或 127.0.0.1 都能用。
$CertNames = @('localhost', '127.0.0.1', '::1')

function Write-Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "    $msg" -ForegroundColor Green }
function Write-Warn2($msg){ Write-Host "    $msg" -ForegroundColor Yellow }
function Write-Err2($msg) { Write-Host "    $msg" -ForegroundColor Red }

function Assert-Mkcert {
    if (-not (Test-Path $MkcertExe)) {
        throw "找不到 mkcert.exe，应与本脚本放在同一目录：$ScriptDir"
    }
}

function Assert-Admin([string]$why) {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "$why 需要管理员权限。请右键 PowerShell 选择「以管理员身份运行」，再执行本脚本。"
    }
}

function Test-CaInstalled {
    if ($env:OS -ne 'Windows_NT') { return $false }
    foreach ($store in @('Cert:\LocalMachine\Root', 'Cert:\CurrentUser\Root')) {
        if (-not (Test-Path $store)) { continue }
        $found = Get-ChildItem $store -ErrorAction SilentlyContinue |
                 Where-Object { $_.Subject -like "*$CaNamePattern*" }
        if ($found) { return $true }
    }
    return $false
}

function Show-Status {
    Write-Step '当前状态'

    if (Test-Path $MkcertExe) { Write-Ok 'mkcert.exe: 已找到' }
    else                      { Write-Err2 'mkcert.exe: 缺失' }

    if (Test-CaInstalled) { Write-Ok 'CA 信任: 已安装' }
    else                   { Write-Warn2 'CA 信任: 未安装' }

    foreach ($f in @($CertFile, $KeyFile)) {
        if (Test-Path $f) { Write-Ok "$(Split-Path -Leaf $f): 已存在" }
        else               { Write-Warn2 "$(Split-Path -Leaf $f): 缺失" }
    }

    if ((Test-Path $CertFile) -and (Test-Path $KeyFile)) {
        Write-Host ''
        Write-Host '    anyech.conf 中对应配置：' -ForegroundColor Gray
        Write-Host '      tls-cert = localhost.pem'     -ForegroundColor Gray
        Write-Host '      tls-key  = localhost-key.pem' -ForegroundColor Gray
        Write-Host '      sni-allow = localhost'        -ForegroundColor Gray
    }
}

function Invoke-Generate {
    Assert-Mkcert

    if (((Test-Path $CertFile) -or (Test-Path $KeyFile)) -and -not $Force) {
        Write-Warn2 '证书已存在，跳过生成（用 -Force 覆盖）'
        return
    }

    Write-Step "生成证书: $($CertNames -join ', ')"
    Push-Location $ScriptDir
    try {
        & $MkcertExe -cert-file $CertFile -key-file $KeyFile @CertNames
        if ($LASTEXITCODE -ne 0) {
            throw "mkcert 生成证书失败（退出码 $LASTEXITCODE）"
        }
    } finally {
        Pop-Location
    }
    Write-Ok '证书已生成'
}

function Invoke-InstallTrust {
    Assert-Mkcert
    Assert-Admin '安装 CA 到系统信任库'

    if (Test-CaInstalled) {
        Write-Ok 'CA 已在信任库中，跳过安装'
        return
    }

    Write-Step '安装本地 CA 到「受信任的根证书颁发机构」'
    & $MkcertExe -install
    if ($LASTEXITCODE -ne 0) {
        throw "mkcert -install 失败（退出码 $LASTEXITCODE）"
    }
    Write-Ok 'CA 已安装'
}

function Invoke-Uninstall {
    Assert-Mkcert
    Assert-Admin '从信任库移除 CA'

    Write-Step '从信任库移除本地 CA'
    & $MkcertExe -uninstall
    if ($LASTEXITCODE -ne 0) {
        throw "mkcert -uninstall 失败（退出码 $LASTEXITCODE）"
    }
    Write-Ok 'CA 已移除'

    foreach ($f in @($CertFile, $KeyFile)) {
        if (Test-Path $f) {
            Remove-Item $f -Force
            Write-Ok "已删除 $(Split-Path -Leaf $f)"
        }
    }

    Write-Host ''
    Write-Warn2 '浏览器可能仍缓存证书状态，建议重启浏览器。'
}

try {
    switch ($Action) {
        'status'    { Show-Status }
        'generate'  { Invoke-Generate; Write-Host ''; Show-Status }
        'install'   { Invoke-InstallTrust; Invoke-Generate; Write-Host ''; Show-Status }
        'uninstall' { Invoke-Uninstall }
    }
} catch {
    Write-Host ''
    Write-Err2 $_.Exception.Message
    exit 1
}

if ($Action -eq 'install' -or $Action -eq 'generate') {
    Write-Host ''
    Write-Step '完成'
    Write-Host '    浏览器「安全 DNS / 自定义 DoH」填：' -ForegroundColor Gray
    Write-Host '      https://localhost:8080/dns-query' -ForegroundColor White
}
