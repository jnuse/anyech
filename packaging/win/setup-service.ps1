#Requires -Version 5.1
<#
.SYNOPSIS
    anyech Windows 服务管理：安装 / 卸载 / 启动 / 停止 / 重启 / 状态。

.DESCRIPTION
    使用分发包自带的 anyech-service.exe（WinSW）和 anyech-service.xml，
    把 anyech 注册成 Windows 服务。配置文件 anyech-service.xml 使用
    %BASE%，因此整个目录可以放在任意路径，不需要修改服务配置。

.PARAMETER Action
    install    安装服务并启动（默认）
    uninstall  停止并卸载服务
    start      启动服务
    stop       停止服务
    restart    重启服务
    status     查看服务状态

.EXAMPLE
    .\setup-service.ps1
    安装并启动 anyech 服务（需要管理员权限）。

.EXAMPLE
    .\setup-service.ps1 status
    查看服务状态。
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('install', 'uninstall', 'start', 'stop', 'restart', 'status')]
    [string]$Action = 'install'
)

$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$WinSWExe  = Join-Path $ScriptDir 'anyech-service.exe'
$WinSWXml  = Join-Path $ScriptDir 'anyech-service.xml'
$AnyechExe = Join-Path $ScriptDir 'anyech.exe'
$AnyechCfg = Join-Path $ScriptDir 'anyech.conf'

function Write-Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "    $msg" -ForegroundColor Green }
function Write-Warn2($msg){ Write-Host "    $msg" -ForegroundColor Yellow }
function Write-Err2($msg) { Write-Host "    $msg" -ForegroundColor Red }

function Assert-Files {
    if (-not (Test-Path $WinSWExe)) { throw "找不到 anyech-service.exe，应与本脚本放在同一目录：$ScriptDir" }
    if (-not (Test-Path $WinSWXml)) { throw "找不到 anyech-service.xml，应与本脚本放在同一目录：$ScriptDir" }
    if (-not (Test-Path $AnyechExe)) { throw "找不到 anyech.exe，应与本脚本放在同一目录：$ScriptDir" }
    if (-not (Test-Path $AnyechCfg)) {
        Write-Warn2 "未找到 anyech.conf；服务启动前请先创建配置文件"
    }
}

function Assert-Admin([string]$why) {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "$why 需要管理员权限。请右键 PowerShell 选择「以管理员身份运行」，再执行本脚本。"
    }
}

function Invoke-WinSW([string[]]$args, [string]$what) {
    Push-Location $ScriptDir
    try {
        & $WinSWExe @args
        if ($LASTEXITCODE -ne 0) {
            throw "$what 失败（退出码 $LASTEXITCODE）"
        }
    } finally {
        Pop-Location
    }
}

function Invoke-Install {
    Assert-Files
    Assert-Admin '安装 Windows 服务'

    Write-Step '安装 anyech 服务'
    Invoke-WinSW @('install') '安装服务'
    Write-Ok '服务已安装'

    Write-Step '启动 anyech 服务'
    Invoke-WinSW @('start') '启动服务'
    Write-Ok '服务已启动'
}

function Invoke-Uninstall {
    Assert-Files
    Assert-Admin '卸载 Windows 服务'

    Write-Step '停止并卸载 anyech 服务'
    try { & $WinSWExe stop 2>$null | Out-Null } catch {}
    Invoke-WinSW @('uninstall') '卸载服务'
    Write-Ok '服务已卸载'
}

function Invoke-Start {
    Assert-Files
    Assert-Admin '启动 Windows 服务'
    Write-Step '启动 anyech 服务'
    Invoke-WinSW @('start') '启动服务'
    Write-Ok '服务已启动'
}

function Invoke-Stop {
    Assert-Files
    Assert-Admin '停止 Windows 服务'
    Write-Step '停止 anyech 服务'
    Invoke-WinSW @('stop') '停止服务'
    Write-Ok '服务已停止'
}

function Invoke-Restart {
    Assert-Files
    Assert-Admin '重启 Windows 服务'
    Write-Step '重启 anyech 服务'
    Invoke-WinSW @('restart') '重启服务'
    Write-Ok '服务已重启'
}

function Invoke-Status {
    Assert-Files
    Write-Step 'anyech 服务状态'
    Push-Location $ScriptDir
    try {
        & $WinSWExe status
    } finally {
        Pop-Location
    }
}

try {
    switch ($Action) {
        'install'   { Invoke-Install }
        'uninstall' { Invoke-Uninstall }
        'start'     { Invoke-Start }
        'stop'      { Invoke-Stop }
        'restart'   { Invoke-Restart }
        'status'    { Invoke-Status }
    }
} catch {
    Write-Host ''
    Write-Err2 $_.Exception.Message
    exit 1
}

if ($Action -eq 'install' -or $Action -eq 'start' -or $Action -eq 'restart') {
    Write-Host ''
    Write-Step '完成'
    Write-Host '    修改 anyech.conf 后热重载：' -ForegroundColor Gray
    Write-Host '      .\anyech.exe reload' -ForegroundColor White
}
