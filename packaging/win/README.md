# anyech —— 浏览器 DoH 端点

本目录是一个可直接使用的 Windows 分发包。目标链路：

```
浏览器 --HTTPS--> anyech(本机 :8080) --HTTPS+ECH--> 私有 DoH
```

## 目录内容

| 文件 | 说明 |
| --- | --- |
| `anyech.exe` | 主程序 |
| `anyech.conf` | 配置，**使用前必须改 `upstream`** |
| `anyech.conf.example` | 带中文注释的完整配置参考 |
| `setup-cert.ps1` | 证书生成 / 安装信任 / 卸载，三合一 |
| `setup-service.ps1` | Windows 服务安装 / 卸载 / 启停 / 状态 |
| `mkcert.exe` | 本地 CA 工具（由 setup-cert.ps1 调用） |
| `anyech-service.exe` | WinSW，用于注册 Windows 服务 |
| `anyech-service.xml` | WinSW 服务配置（`%BASE%`，随目录移动） |
| `README.md` | 本文件 |
| `service_examples.md` | WinSW Windows 服务集成示例 |

## 三步上手

### 1. 改配置

编辑 `anyech.conf`，把 `upstream` 换成你的私有 DoH 域名：

```ini
upstream = https://你的私有DoH域名
```

其余项通常不用动。`ech-dns-name = crypto.cloudflare.com` 保留即可
—— Cloudflare 全网共用同一套 ECH key，DoH 域名本身不发布记录。

所有配置都只通过 `anyech.conf` 完成，不再提供配置命令行选项。
`anyech.conf.example` 是带中文注释的完整配置参考，列出了全部可选配置项。

### 2. 生成并安装证书

**以管理员身份**打开 PowerShell，切到本目录：

```powershell
cd <本目录>
.\setup-cert.ps1
```

它会：
- 把 mkcert 的本地 CA 装进「受信任的根证书颁发机构」
- 生成 `localhost.pem` / `localhost-key.pem`，覆盖 `localhost`、`127.0.0.1`、`::1`

### 3. 启动 anyech

前台运行：

```powershell
.\anyech.exe
```

看到这行就成功了：

```
anyech: listening on 127.0.0.1:8080 (https), forwarding to https://... with mandatory ECH
```

如果希望注册为 Windows 服务，**以管理员身份**运行：

```powershell
.\setup-service.ps1
```

它使用分发包自带的 `anyech-service.exe`（WinSW）和 `anyech-service.xml`
（基于 `%BASE%`，随目录移动），无需额外下载或修改路径。详细说明见
`service_examples.md`。

### 4. 配置浏览器

Chrome / Edge：`设置 → 隐私和安全 → 安全 → 使用安全 DNS → 自定义`

填：

```
https://localhost:8080/dns-query
```

`https://127.0.0.1:8080/dns-query` 也可以，证书两个名字都覆盖了。

## 验证是否真的生效

配好浏览器后打开任意网站。如果 anyech 控制台出现请求日志，说明浏览器真的在用它。
没有日志就是没生效 —— DoH 失败时浏览器会**静默回退**到普通 DNS，不会有提示。

## 分步操作

```powershell
.\setup-cert.ps1 status      # 查看当前状态
.\setup-cert.ps1 generate    # 只生成证书，不动信任库
.\setup-cert.ps1 install     # 生成 + 安装信任（默认）
.\setup-cert.ps1 uninstall   # 移除 CA 信任并删除证书
```

`-Force` 覆盖已存在的证书。

## 改了配置后热重载

先校验配置（不绑定端口、不影响正在运行的服务）：

```powershell
.\anyech.exe check
```

再热重载：

```powershell
.\anyech.exe reload
```

`reload` 会为每一项改动打印一行，明确告诉你是否已生效。

**立即生效**（重建上游侧，之后新建的上游连接使用新值）：

| 配置项 | |
| --- | --- |
| `upstream` | 同时重新解析地址 |
| `upstream-path` | |
| `upstream-addr` | |
| `ech-from-dns`、`ech-config-list`、`ech-dns-name`、`ech-refresh`、`doh` | ECH 配置会重新拉取并重新校验 |
| `outer-sni`、`hpke-public-key` | |
| `trusted-proxies` | |
| `upstream-addrs`、`hosts-file`、`upstream-failover-cooldown`、`upstream-dial-hedge` | |
| 上游/DoH 超时与连接池参数 | 新建连接/查询使用新值 |

`tls-cert`、`tls-key`、`sni-allow`、`tls-min-version` 也是**热生效**的：
证书、版本策略和白名单会原子替换，下一次握手就用新配置，已有连接保持自己
协商到的证书。

**以下项目必须重启**：

| 配置项 | 原因 |
| --- | --- |
| `listen` | 端口已经绑定，改端口意味着关掉再绑，会断开所有连接 |
| `read-header-timeout`、`read-timeout`、`write-timeout`、`idle-timeout`、`max-header-bytes` | 这些参数已经安装在运行中的 HTTP Server 上 |

没生效的改动**不会被忘记**：之后每次 `reload` 都会再提示一次，所以不会出现
「改了口但看起来生效了」的情况。

reload 是**全有或全无**的：证书读不到、或新配置校验不过，则什么都不应用，
旧配置继续服务，并且不会打印任何 `applied`。

注意：热重载只影响**新建**的上游连接。已在处理中的请求继续用原连接，
旧配置协商出的空闲连接会被关闭，以便用新配置重建。

## 常见问题

**浏览器提示证书无效**
`setup-cert.ps1` 需要管理员权限才能写系统信任库。用管理员 PowerShell 重跑。

**想用 127.0.0.1 而不是 localhost**
证书已覆盖，直接填即可。若仍报错，检查 `anyech.conf` 的 `sni-allow`。

**启动报 `contained no supported ECH configs`**
`ech-dns-name` 指向的域名没发布 ECH 记录。用 `crypto.cloudflare.com`。

**启动报 `dial tcp ... i/o timeout`**
`doh = https://223.5.5.5/dns-query` 只用于查询 ECH 配置。若这项失败，
换成能访问的 DoH 解析器。

**端口 8080 被占用**
VS Code 之类的工具可能自动转发了 8080。换一个端口：
```ini
listen = 127.0.0.1:9090
```
浏览器地址同步改成 `https://localhost:9090/dns-query`。

**卸载证书**
```powershell
.\setup-cert.ps1 uninstall
```
然后重启浏览器。

## 出问题时怎么查

在 `anyech.conf` 里打开详细运行记录：

```ini
trace-log = true
```

改完执行 `anyech.exe reload` 立即生效，不需要重启服务。程序会在
`anyech-service.exe` 同目录持续写入 `anyech-trace-<时间戳>.jsonl`，逐条记录
请求、上游选路、TCP 连接、TLS 握手、ECH 拉取、reload、健康探测，以及每秒一次
的 goroutine / 堆 / 句柄采样。

服务卡住时不需要猜位置：每个操作都有一个开始事件和对应的结束事件（共用同一个
`id`），**文件末尾没有配对结束事件的那一条，就是卡死的确切位置**。

常用操作（PowerShell）：

```powershell
# 看所有失败
Select-String -Path .\anyech-trace-*.jsonl -Pattern '"ok":false'

# 看每秒的句柄/goroutine 曲线
Select-String -Path .\anyech-trace-*.jsonl -Pattern '"name":"goroutines"'

# 导出成时间轴，用 Chrome 打开 chrome://tracing 查看
Get-Content .\anyech-trace-*.jsonl | Set-Content .\trace.jsonl
```

记录文件不会无限增长：单个文件默认 64MB 后切片，保留 5 个切片，更旧的自动
删除。凭据类请求头（`authorization`、`cookie` 等）始终写成 `<redacted>`。

## 连接假死的自动恢复

如果某个上游地址的 HTTP/2 连接还连着但不再回应，anyech 会自动处理：

- `upstream-h2-ping-interval`（默认 15s）：这么久没收到任何帧就发 PING
- `upstream-h2-ping-timeout`（默认 15s）：PING 没有回应就关闭连接，请求改走新连接
- `upstream-h2-write-byte-timeout`（默认 10s）：写不进数据就关闭连接
- `upstream-response-header-timeout`（默认 30s）：请求已发出但迟迟没有响应头就超时
- `upstream-conn-max-lifetime`（默认 10m）：连接最长复用时间，到期自动换新连接

这些都写在 `anyech.conf` 里即可，改完 `anyech.exe reload` 生效。
