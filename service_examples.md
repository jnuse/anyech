# Windows 服务集成：WinSW

anyech 的配置文件固定为**可执行文件同目录**下的 `anyech.conf`。
下面以 WinSW 为例，把 anyech 注册成 Windows 服务。

## 目录准备

假设目录结构为：

```text
C:\anyech\
  anyech.exe
  anyech.conf
  anyech.conf.example
  anyech-service.exe        # WinSW（可重命名为任意服务名）
  anyech-service.xml        # 与 exe 同名的 WinSW 配置
```

WinSW 下载：<https://github.com/winsw/winsw/releases>

> 注意：WinSW 的可执行文件和配置文件必须同名，例如
> `anyech-service.exe` 对应 `anyech-service.xml`。

## WinSW 配置

创建 `C:\anyech\anyech-service.xml`：

```xml
<service>
  <id>anyech</id>
  <name>anyech</name>
  <description>anyech mandatory-ECH reverse proxy</description>

  <executable>C:\anyech\anyech.exe</executable>
  <workingdirectory>C:\anyech</workingdirectory>

  <!-- 让 anyech reload 能找到同目录的 anyech.pid / anyech.pid.reload -->
  <stoptimeout>15 sec</stoptimeout>
  <startmode>Automatic</startmode>

  <!-- 日志 -->
  <log mode="roll-by-size">
    <sizeThreshold>10485760</sizeThreshold>
    <keepFiles>5</keepFiles>
  </log>

  <onfailure action="restart" delay="5 sec"/>
</service>
```

如果使用 WinSW v2，`<log>` 写法相同；若你的版本要求旧字段名，可参考对应
版本的 WinSW 文档。

## 安装、启动、重载

在**管理员** PowerShell 或 CMD 中执行：

```powershell
cd C:\anyech

# 安装服务
.\anyech-service.exe install

# 启动
.\anyech-service.exe start

# 查看状态
.\anyech-service.exe status

# 停止
.\anyech-service.exe stop

# 卸载
.\anyech-service.exe uninstall
```

修改 `C:\anyech\anyech.conf` 后，热重载（不中断已有连接）：

```powershell
C:\anyech\anyech.exe reload
```

也可以通过 Windows 服务管理器重启整个服务（用于 `listen` 或 HTTP Server
超时等必须重启的配置项）：

```powershell
Restart-Service anyech
```

## 权限与目录

anyech 使用可执行文件同目录下的 `anyech.pid` 和 `anyech.pid.reload` 实现
`anyech reload`。服务运行账户必须对 `C:\anyech` 有写权限，否则启动时会打印：

```text
warning: cannot write anyech.pid, 'anyech reload' will not work: ...
```

默认 `LocalSystem` 账户对该目录通常有权限；如果改用低权限账户，请先授予该
目录的修改权限。

## 配置检查

修改配置后、重启服务前，可以先校验配置和证书/ECH 输入（不绑定端口、不影响
正在运行的服务）：

```powershell
C:\anyech\anyech.exe check
```

通过后再执行 `C:\anyech\anyech.exe reload` 或 `Restart-Service anyech`。
