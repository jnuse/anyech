# Windows 服务集成：WinSW

anyech 的配置文件固定为**可执行文件同目录**下的 `anyech.conf`。
下面以 WinSW 为例，把 anyech 注册成 Windows 服务。

## 目录与打包

发布包里直接带上 WinSW，和 `anyech.exe` 放在同一目录，不需要用户另外下载：

```text
anyech\
  anyech.exe
  anyech.conf
  anyech.conf.example
  anyech-service.exe        # WinSW，打包时一并放入
  anyech-service.xml        # WinSW 配置，与 exe 同名（%BASE%）
  setup-cert.ps1
  setup-service.ps1         # 一键安装/卸载/启停服务
  mkcert.exe
  README.md
```

`anyech-service.xml` 使用 WinSW 支持的 `%BASE%` 变量，因此整个目录可以放在任意
路径下，不需要把 `C:\anyech` 写死：

```xml
<service>
  <id>anyech</id>
  <name>anyech</name>
  <description>anyech mandatory-ECH reverse proxy</description>

  <executable>%BASE%\anyech.exe</executable>
  <workingdirectory>%BASE%</workingdirectory>

  <!-- anyech reload 使用同目录的 anyech.pid / anyech.pid.reload -->
  <stoptimeout>15 sec</stoptimeout>
  <startmode>Automatic</startmode>

  <log mode="roll-by-size">
    <sizeThreshold>10485760</sizeThreshold>
    <keepFiles>5</keepFiles>
  </log>

  <onfailure action="restart" delay="5 sec"/>
</service>
```

## 安装、启动、重载

**以管理员身份**打开 PowerShell，进入程序目录后直接运行自带脚本：

```powershell
cd <anyech目录>

# 安装并启动（默认）
.\setup-service.ps1

# 查看状态
.\setup-service.ps1 status

# 停止 / 启动 / 重启 / 卸载
.\setup-service.ps1 stop
.\setup-service.ps1 start
.\setup-service.ps1 restart
.\setup-service.ps1 uninstall
```

也可以直接使用 WinSW：

```powershell
.\anyech-service.exe install
.\anyech-service.exe start
.\anyech-service.exe status
.\anyech-service.exe stop
.\anyech-service.exe uninstall
```

修改 `anyech.conf` 后，热重载（不中断已有连接）：

```powershell
.\anyech.exe reload
```

也可以通过 Windows 服务管理器重启整个服务（用于 `listen` 或 HTTP Server
超时等必须重启的配置项）：

```powershell
Restart-Service anyech
```

## 权限与目录

anyech 使用可执行文件同目录下的 `anyech.pid` 和 `anyech.pid.reload` 实现
`anyech reload`。服务运行账户必须对程序目录有写权限，否则启动时会打印：

```text
warning: cannot write anyech.pid, 'anyech reload' will not work: ...
```

默认 `LocalSystem` 账户对该目录通常有权限；如果改用低权限账户，请先授予该
目录的修改权限。

## 配置检查

修改配置后、重启服务前，可以先校验配置和证书/ECH 输入（不绑定端口、不影响
正在运行的服务）：

```powershell
.\anyech.exe check
```

通过后再执行 `.\anyech.exe reload` 或 `Restart-Service anyech`。
