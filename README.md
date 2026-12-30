# AScan

作者 [Acl0drek](https://github.com/Acl0drek/) · [GitHub 仓库](https://github.com/Acl0drek/ascan)

AScan 是一款面向**授权内网**的资产发现与风险自查 CLI 工具。一条流水线完成存活探测、端口扫描、服务识别、Web 资产识别、漏洞与弱口令检查，并将结果输出到终端、TXT/JSON/CSV、HTML、XLSX 与 SQLite。

> **仅用于获得明确授权的资产。** 端口扫描、弱口令尝试与漏洞验证可能触发 IDS/IPS、账号锁定或审计告警，请自行确认授权范围并遵守当地法律法规。

当前版本：**2.3.0**（以仓库根 `VERSION` 为准）

---

## 功能概览

- **目标输入**：单 IP、CIDR、IP 范围、域名、`host:port`、主机文件，支持排除主机与端口
- **端口扫描**：端口组 `main / web / db / service / all` 或自定义端口/区间；全端口自动分级；UDP 独立阶段
- **存活探测**：ICMP/Ping、TCP 快速探活（`-fast-alive`），可跳过探活（`-no-alive`）
- **服务与 Web 识别**：Nmap 风格指纹库、Banner/版本识别、FingerprintHub、wappalyzer、favicon hash、主动路径探测
- **风险检查**：54 个插件（数据库、远程服务、消息队列、工控协议、云原生、信息收集等）、统一弱口令框架、Web 轻量 POC（默认关闭）、Nuclei（可选）、受控利用（默认关闭）
- **性能与稳定**：自适应并发、速率限制、连接池、DNS 缓存、黑洞退避、流式任务生成、断点恢复
- **输出与任务**：终端摘要、TXT/JSON/CSV、HTML、XLSX、SQLite；支持暂停/恢复；提供 Go SDK `pkg/ascan`
- **代理**：HTTP / SOCKS5，覆盖端口扫描、Web 探测、POC、主动指纹与 Nuclei

---

## 安装与编译

- Go **1.25+**，支持 Windows / Linux / macOS
- 编译 `cmd/ascan` 需要 C 工具链（gcc / MinGW-w64）并保持 `CGO_ENABLED=1`（RDP 插件依赖的 `grdp` 使用 cgo）

```bash
# 直接编译
go build -buildvcs=false -o ascan.exe ./cmd/ascan

# 构建脚本（自动注入版本号）
./build.sh
./build.sh 2.3.1

# 交叉编译
GOOS=linux GOARCH=amd64 ./build.sh
```

> 数据库 `ascan.db` 默认创建在可执行文件同级目录，可用 `-db` 指定其他路径。

---

## 快速开始

```bash
# 单主机日常扫描
./ascan -target 192.168.1.10 -profile default

# 多 C 段快速摸底
./ascan -target 10.0.1.0/24,10.0.2.0/24 -profile quick -project 内网摸底

# 指定端口 / 显式端点
./ascan -target 192.168.1.10 -ports 22,80,443
./ascan -target 192.168.1.10:8080

# 从文件读取目标
./ascan -hf ips.txt -profile quick -o overview.txt

# 全端口扫描（自动分级）
./ascan -target 10.0.1.0/24 -profile full -gt 14400

# Web 资产识别 / 仅扫 URL
./ascan -target 10.0.1.0/24 -profile web -report web.html -o web.txt
./ascan -u https://10.0.1.10:8443 -profile web

# 查看最终生效配置
./ascan -target 10.0.1.0/24 -profile quick -sp

# 使用配置文件 / 恢复任务
./ascan -config scan.yaml
./ascan -resume 12 -db ascan.db
```

> `-h` 是**目标参数**（同 `-target`），帮助命令请使用 `./ascan --help`。

---

## Profile

| Profile | 适用场景 | 行为 |
| --- | --- | --- |
| `quick` | 多 C 段快速摸底 | 快速探活、常见端口、禁用弱口令/POC、2s 超时 |
| `default` | 日常内网扫描 | 默认端口组、服务识别、常规插件 |
| `deep` | 重点资产深度排查 | 更多端口、主动 Web 指纹、启用 WebPoc |
| `full` | 全端口扫描 | `all` 端口、自动分级、2 小时阶段预算 |
| `stealth` | 低速低扰动 | 低并发、限速、6s 超时、45 分钟预算 |
| `web` | Web 资产识别 | Web 端口、指纹识别、禁用弱口令 |

配置合并顺序：`内置默认值 < profile < config 文件 < CLI 显式参数`。`-sp` 可查看最终参数、来源与冲突提示。

---

## 目标与端口

目标支持：`192.168.1.10`、`192.168.1.0/24`、`192.168.1.1-192.168.1.50`、`192.168.1.1-50`、`example.com`、`192.168.1.10:8080`，多个目标逗号分隔；`-hf` 主机文件每行一个目标。

```bash
./ascan -target 10.0.0.0/24 -eh 10.0.0.1,10.0.0.1:22 -ep 9100,9200
./ascan -target 10.0.1.0/24 -p main
./ascan -target 10.0.1.0/24 -p 22,80,443,8000-8100 -pa 9000,9090
./ascan -target 10.0.1.0/24 -udp -udp-ports 53,161,123
```

- 不传 `-p` 时默认为 `main + web`；`-p all` 自动启用端口分级（Top10 → Top100 → Top1000 → 剩余端口，每个 `IP:端口` 只探测一次）。
- `/8` 简写（如 `10`、`172`、`192`）为抽样展开，需要完整覆盖时请写具体 CIDR 或文件；当前仅支持 IPv4。
- UDP 为独立阶段：结果标记 `protocol=udp`，预算耗尽会保留已发现结果并将任务标记为 `partial`。
- `-syn` 为实验能力，会告警并降级为 TCP connect。

---

## 常用参数

| 参数 | 说明 | 默认值 |
| --- | --- | --- |
| `-target`, `-h` | 目标主机/CIDR/范围，逗号分隔 | - |
| `-profile` | 扫描预设 | `default` |
| `-config` | YAML/JSON 配置文件 | - |
| `-ports`, `-p` | 端口或端口组 | `main+web` |
| `-threads`, `-t` | 端口扫描并发 | `600` |
| `-timeout`, `-time` | 单连接超时（秒） | `3` |
| `-global-timeout`, `-gt` | 阶段总超时（秒） | 按 profile/规模 |
| `-fast-alive` / `-no-alive` | TCP 快速探活 / 跳过探活 | `false` |
| `-no-brute`, `-nobr` | 禁用弱口令检查 | `false` |
| `-no-poc`, `-nopoc` | 禁用 POC（含 WebPoc） | `false` |
| `-m` | 插件模式：`all` 或插件名列表（如 `ssh,mysql`） | `all` |
| `-o` / `-f` | 输出文件 / 格式（`txt`/`json`/`csv`） | `result.txt` / `txt` |
| `-report` | HTML 报告路径 | - |
| `-proxy` / `-socks5` | HTTP / SOCKS5 代理 | - |
| `-user` / `-pwd` | 用户名 / 口令（逗号分隔，`<empty>` 为空口令） | 内置字典 |
| `-sp` | 输出最终扫描计划后退出 | `false` |
| `-resume` | 恢复扫描 ID | `0` |

其余参数（端口文件、凭据文件、Web/POC/Nuclei、本地扫描、日志与进度等）见 `./ascan --help`。

---

## 配置文件

`-config` 支持 YAML 与 JSON，命令行显式参数会覆盖配置文件。

```yaml
profile: quick
project: 内网摸底-一期

target:
  hosts: [10.0.1.0/24, 10.0.2.0/24]
  exclude: [10.0.1.1, 10.0.1.10:22]

port:
  ports: main
  add: 8080,8443
  exclude: 9100,9200

scan:
  threads: 800
  timeout: 2
  global_timeout: 600
  adaptive: true
  udp: false
  udp_ports: 53,161,123

alive:
  fast_alive: true
  ports: 80,443,22,445,3389

auth:
  username: admin,root
  passwords_file: passwords.txt
  timeout: 60

web:
  wappalyzer: true
  webpoc: false
  webpoc_level: safe

poc:
  no_poc: true
  no_brute: true
  nuclei: false

output:
  file: result.txt
  format: txt
  report: report.html
```

---

## 输出

- **终端摘要**：主机/端口/服务/漏洞数量、风险分布、服务与端口 Top10、Web 资产示例、风险主机。
- **原始结果**：`-f txt|json|csv`；TXT 按 Hosts / Ports / Services / Vulns 分类。
- **派生报告**：同名 XLSX（摘要、网段、资产、漏洞、高危端口、服务详情）、格式化 TXT；指定 `-report` 时生成 HTML。
- **SQLite**：扫描记录、日志、进度、断点与资产明细；`-no` 不保存原始与派生报告，任务记录仍写入。

结果状态：`open`（TCP 开放）、`open(udp)`（UDP 响应）、`open(suspected-echo)`（代理/中间设备回显可疑开放）、`partial`（存在未完成或异常检查，**不代表目标没有漏洞或弱口令**）。

---

## 插件与 SDK

内置 54 个插件，覆盖数据库/缓存、远程服务、消息/协调、文件共享、工控协议、漏洞检测、信息收集、云原生/微服务与本地扫描。

```bash
./ascan -target 10.0.1.0/24 -m ssh,mysql
./ascan -local -m localinfo
```

新增插件请遵循 [docs/PLUGIN_DEVELOPMENT.md](docs/PLUGIN_DEVELOPMENT.md)。

SDK 示例（默认安全能力集合，WebPoc/Nuclei/受控利用/本地高危需显式开启）：

```go
scan, err := ascan.Start(ctx, ascan.Options{
    Targets:      []string{"10.0.1.0/24"},
    Ports:        []int{22, 80, 443},
    Threads:      300,
    TimeoutSec:   2,
    OutputFormat: "txt",
    DBPath:       "ascan.db",
    OnFinding: func(f ascan.Finding) {
        fmt.Printf("%s %s:%d %s\n", f.Type, f.Host, f.Port, f.Status)
    },
})
if err == nil {
    err = scan.Wait()
}
```

---

## 已知限制

1. **仅限授权资产**：弱口令、POC 与利用能力可能产生真实副作用。
2. **仅支持 IPv4**：IPv6 目标会被忽略。
3. **SYN 扫描为实验能力**：`-syn` 会告警并降级为 TCP connect。
4. **代理失败会降级直连**：代理自检失败时告警并回退直连，需要严格出口边界时请在网络层限制。
5. **`partial` 不等于安全**：超时、预算耗尽或认证被拒绝都可能导致未覆盖，请以任务状态与日志为准。
6. **编译依赖 cgo**：无 C 工具链时无法构建 `cmd/ascan`、`pkg/ascan` 与插件包。

---

## 文档

- [AScan 实现笔记](docs/ASCAN_ENGINEERING.md)
- [插件开发指南](docs/PLUGIN_DEVELOPMENT.md)
- [代码审查报告](docs/CODE_REVIEW_REPORT.md)
- [ROADMAP](ROADMAP.md)

---

## 开发者验证

```bash
go test -buildvcs=false -count=1 ./...
go vet -buildvcs=false ./...
go build -buildvcs=false -o /tmp/ascan-verify ./cmd/ascan
```
