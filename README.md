# Overlight

Overlight 是一个带中文管理页的反向代理工具，可以发布 HTTP/HTTPS 网站、转发 TCP/UDP 端口、上传证书，或通过 Let's Encrypt 申请和续签证书。使用 JDK 27，单机运行，配置只保存到嵌入式 H2。

## 第一次运行

从 [GitHub Releases](https://github.com/Neglecton/overlight/releases) 下载 `overlight.jar`，安装 JDK 27，把 JAR 放到当前用户可写的独立目录。在该目录打开终端，运行以下命令。使用容器时可直接阅读 [Docker 部署](#docker-部署)，宿主机无需安装 Java。

```sh
java -jar overlight.jar
```

1. 打开控制台显示的管理地址。默认是 [本机管理页](http://127.0.0.1:8088/)，端口被占用时以控制台显示的地址为准。希望自动打开浏览器时，启动命令末尾加 `--open`。
2. 输入启动窗口中的一次性初始化码，设置 10 到 128 位管理员密码。初始化前重启会生成新码。初始化完成后只需输入密码。
3. 在“概览”选择“发布网站”或“转发端口”。关闭服务时，在启动窗口按 `Ctrl+C`。

用 `java -jar overlight.jar -h` 查看帮助。需要从源码打包时见[从源码构建](#从源码构建)，需要随系统启动时见 [Linux 系统服务](#linux-系统服务)。

直接运行 JAR 时，管理页默认只监听本机。远程管理建议保留回环监听，通过 SSH 隧道访问，例如 `ssh -L 8088:127.0.0.1:8088 user@server`。**管理页使用明文 HTTP，请勿把它暴露到公网。** 密码、证书和令牌都需要受保护的传输环境。

在可信网络中，可将“后台设置”中的管理地址改成 `0.0.0.0` 并重启，然后用服务器 IP 和端口访问。`0.0.0.0` 表示监听全部网卡，浏览器应填写实际 IP。若要使用域名，先通过 IP 登录，在“后台设置”添加自己控制的完整域名，例如 `admin.example.org`，再配置对应的 DNS 记录。域名列表最多 32 项，不含协议、端口或通配符，保存后立即生效。清空列表后仍可通过 IP 访问。允许的域名只控制请求的目标主机名，请另用防火墙或安全组限制客户端来源。

## Docker 部署

镜像面向 Linux x86-64。可从 GHCR 拉取 `ghcr.io/neglecton/overlight:latest`，或从华为云 SWR 拉取 `swr.cn-east-3.myhuaweicloud.com/suhoan/overlight:latest`。省略标签时，Docker 默认使用 `:latest`。生产部署建议固定版本，如下例中的 `:1.0.1`。若镜像仓库限制下载，先用有读取权限的账号登录对应仓库。

在 Docker 主机执行下列命令。示例只允许从宿主机回环地址访问管理页，将网站端口 80、443 映射到容器，并将数据保存到名为 `overlight-data` 的卷。

```sh
docker run -d --name overlight --restart unless-stopped --stop-timeout 20 \
  -p 127.0.0.1:8088:8088 -p 80:80 -p 443:443 \
  -v overlight-data:/var/lib/overlight \
  ghcr.io/neglecton/overlight:1.0.1
docker logs --tail 20 overlight
```

打开 [本机管理页](http://127.0.0.1:8088/)，使用日志中的一次性初始化码设置管理员密码。请勿公开日志。远程部署可用上面的 SSH 隧道。容器内管理服务监听 `0.0.0.0:8088`，同一容器网络中的其他服务也可能访问管理页，请仅与可信服务共享网络。要换宿主机管理端口，可把映射改为 `127.0.0.1:18088:8088`，浏览器相应访问 `http://127.0.0.1:18088/`。

- **通过宿主机 IP 访问**。容器默认传入 `--host 0.0.0.0 --port 8088`，优先于后台保存的值。需要在可信网络管理时，可将示例中的 `-p 127.0.0.1:8088:8088` 换成 `-p 192.168.1.10:8088:8088`，把示例 IP 换成宿主机的内网地址。`-p 8088:8088` 默认发布到全部网卡，务必先限制来源。后台设置分别显示浏览器使用的网址和容器内的监听地址。
- **代理端口**。只映射实际需要的端口。HTTP 验证需要公网 TCP 80 连到容器的 80。自定义转发可在镜像名之前加 `-p 9000:9000/tcp` 或 `-p 9001:9001/udp`，在管理页把对应规则的监听地址设为 `0.0.0.0`。新增映射需要停机后用原数据卷重建容器。
- **目标服务**。容器中的 `127.0.0.1` 指向容器自身。其他容器可以接入同一个自定义 Docker 网络，再用服务名和容器端口作为目标，例如 `http://app:3000`。
- **数据目录**。也可用 `-v /srv/overlight-data:/var/lib/overlight` 挂载宿主机上的专用可写目录。请使用空目录或已有的 Overlight 数据目录，避免与其他程序共享。自 1.0.1 起，默认入口先以 root 检查挂载，可自动处理 Docker 新建的 root 属主目录。它按需调整目录（`0700`）及已有的 `master.key`、`overlight.mv.db`（`0600`），不递归修改其他文件。随后切换到 `10001:10001` 运行 Java。密钥和数据库须为普通文件，不能是符号链接或硬链接。
- **受限环境**。若日志提示权限不足，先确认挂载可读写。若文件系统不允许容器修改属主，或要求从启动起就使用非 root 用户，请在宿主机预先为目录及上述文件设置容器内可见的属主 `10001:10001` 和对应权限，再在镜像名前加 `--user 10001:10001 --cap-drop ALL`。请勿把目录设为所有人可读写。
- **停机和升级**。用 `docker stop overlight` 停机，用 `docker start overlight` 恢复。即使使用 `:latest`，运行中的容器也不会自动升级。先用 `docker pull` 拉取目标镜像，再停机并备份整个数据目录，保留配对的 `master.key` 和 `overlight.mv.db`。用 `docker rm overlight` 移除旧容器，最后用新镜像和原挂载重建容器。容器内使用 `--no-watch`，由 Docker 负责重启。

## 先试一个本机网站

假设你的应用已经能在 `http://127.0.0.1:3000` 打开。

1. 选择“发布网站”，名称填“我的应用”，选择 HTTP，监听端口填 `8080`，域名留空。
2. 展开“监听地址与路径”，把监听地址改为 `127.0.0.1`，路径保留 `/`。这样只能在本机访问。面向其他设备提供服务时，选择具体网卡 IP 或 `0.0.0.0` 并检查防火墙。
3. 目标服务填 `http://127.0.0.1:3000`，测试连接后确认并启用。打开 [本机测试地址](http://127.0.0.1:8080/)。

目标网站只填协议、主机和可选端口。代理保留请求的原始路径和查询参数，路径前缀用于选择规则。先匹配精确域名，再匹配一级通配符域名，再匹配留空的默认规则，同一域名按最长前缀匹配。网站支持 HTTP/1.1、HTTPS、WebSocket 和流式请求与响应。HTTPS 目标使用系统 Java 信任库并校验主机名。代理会重建 `X-Forwarded-For`、`X-Forwarded-Host`、`X-Forwarded-Proto`、`X-Forwarded-Port` 和 `X-Real-IP`，来源以直接连接的客户端为准。

## 发布 HTTPS 和管理证书

在“证书管理”添加证书，等状态可用后，在网站向导选择 HTTPS、填写访问域名、选择相应证书。多个域名可共用同一 HTTPS 端口，客户端通过 SNI 选择证书。同一域名、端口的不同路径应选择同一张证书。删除证书前需先解除所有引用，包括已停用规则。

- **上传已有证书**。提供 PEM 格式的证书链和私钥，或含一份私钥的 PKCS#12 文件。证书链按服务器证书、中间证书的顺序排列，密钥加密时填写口令。证书需要包含正确的 SAN。手动证书到期前请使用替换功能更新，客户端是否信任取决于签发机构和完整证书链。
- **HTTP 验证**。填写域名和联系邮箱，将 A 记录及存在的 AAAA 记录指向本机公网入口，确保公网 TCP 80 映射到本机 80。已有 HTTP 网站可复用该端口。验证时接管 `/.well-known/acme-challenge/` 下的对应令牌路径，没有网站时临时启动监听。端口被其他服务占用、运营商封锁 80 或需要通配符时，请选择 DNS 验证。
- **DNS 验证**。填写托管的根域名，例如 `example.org`。`*.example.org` 覆盖 `www.example.org`，要同时访问根域名请一起申请 `example.org`。同一申请内的域名需属同一区域。程序通过提供商 API 写入 TXT，等待 DNS 可见并在验证后按记录 ID 删除。无需开放 80 端口。若网络中断、服务商写入后未返回 ID 或进程在验证中被强制终止，请在 DNS 控制台核查遗留的 `_acme-challenge` 记录，避免删除其他服务的验证记录。

| DNS 提供商 | 需要填写 | 最小权限范围 |
| --- | --- | --- |
| Cloudflare | API Token | 目标区域的 Zone Read 和 DNS Edit |
| 阿里云 DNS | AccessKey ID、AccessKey Secret | 目标域名的 `AddDomainRecord` 与 `DeleteDomainRecord` |
| 腾讯云 DNSPod | 腾讯云 SecretId、SecretKey | 目标域名的 `CreateRecord` 与 `DeleteRecord` |

自动申请需同意 [Let's Encrypt 服务条款](https://letsencrypt.org/repository/)，先用测试环境确认网络与权限。测试环境证书不受普通浏览器信任，正式使用时切回生产环境重新申请。程序会持久化账户、订单和重试时间，启动时补查未完成任务，此后每分钟检查。一般在剩余有效期约三分之一时自动续签，最长提前约 30 天，并随机错峰。签发或换证失败时保留原有证书，按退避时间再试。已有连接不需要重新握手，新连接使用新证书。

## 转发端口

选择 TCP 或 UDP，输入监听地址和端口，目标填 `主机:端口`，IPv6 用 `[地址]:端口`。例如将本机 TCP `127.0.0.1:15432` 转发到内网服务 `192.168.1.10:5432`。不要把未受保护的数据库或远程桌面直接发布到公网。TCP 转发保留双向字节流和半关闭语义。UDP 按客户端地址和端口分别维护映射，超时后释放，单条规则最多 1024 个活跃映射。UDP 没有连接握手，测试按钮只能验证地址解析，请使用真实应用验证收发。

目标主机名在端口规则加载、保存时解析。上游地址变动时重新保存对应规则。每条规则最多同时维护 4096 条 TCP 连接，每个连接的两个方向共用空闲计时。高级选项可以设置超时，单位为秒。监听地址、协议和端口相同的目标修改仅影响后续新 TCP 连接，UDP 修改会清理旧映射。停用或删除可能断开仍未排空的长连接。

## 数据、启动与恢复

直接运行 JAR 时，默认数据目录为当前工作目录下的 `data`。若需从不同目录启动，请用 `--data` 指定同一个绝对路径。H2 以单机文件方式运行，规则、设置、凭据和证书记录采用 AES-256-GCM 加密。管理员密码使用 PBKDF2-HMAC-SHA256 加盐散列。`master.key` 只供当前服务账户使用，限制整个数据目录的访问权限。取得数据库和主密钥的人可以恢复敏感配置。后台只保留本次运行最近 200 条事件，不保存请求内容。

**备份时先正常停机，完整复制整个数据目录**，尤其是 `overlight.mv.db` 和 `master.key`。恢复时使用同一份备份中的两个文件，设置正确的文件所有者和访问权限，然后启动。两份文件不得分别从不同备份拼接。丢失主密钥无法解密旧库。升级时停机并备份数据，再替换 `overlight.jar`，保持原数据目录不变。旧版的 `lib` 目录不再需要。不要让两个实例共用数据目录。

正常启动无需参数。需要恢复管理入口或指定独立目录时可以直接运行以下命令。

```sh
java -jar overlight.jar --data ./data --host 127.0.0.1 --port 8088
```

| 选项 | 用途 |
| --- | --- |
| `-h`、`--help` | 显示构建、运行和服务命令并退出，不创建数据目录。 |
| `--data <目录>` | 指定配置和证书数据目录，默认 `./data`。 |
| `--host <地址>` | 指定管理页监听地址。`127.0.0.1` 仅供本机访问，`0.0.0.0` 监听全部网卡。 |
| `--port <端口>` | 管理端口为 1 到 65535，填 `0` 自动分配。 |
| `--open`、`--no-open` | 启动后尝试打开浏览器或保持关闭。默认不打开。 |
| `--no-watch` | 禁用内置监护进程，供外部服务管理器使用。 |

命令行指定的管理地址和端口只对本次运行生效。启动时如果一条规则的端口被占用或证书不可用，可登录后台检查并修改，其他可用规则会继续恢复。

监护进程通过独立 JVM 运行工作进程。工作进程异常退出后从 1 秒开始退避重启，连续失败时最长等待 60 秒，稳定运行两分钟后清零。正常停止、启动参数错误和无法打开数据库等启动错误会停止重试。异常退出时原连接会中断。监护进程本身退出、宿主机重启及进程卡死需要系统级管理或运维介入。`--no-watch` 用于已有外部服务管理器的环境。

## Linux 系统服务

适用于运行 systemd 的 Linux 主机。先停止手动启动的实例，确认 `sudo java -version` 使用 JDK 27，且服务账户能访问这份 Java。可先用 `java -jar overlight.jar service install --dry-run` 预览服务配置，无需管理员权限，也不会写入文件。

在可信的 `overlight.jar` 所在目录执行以下命令。安装会启动服务并启用开机自启。第二条命令可查看实际管理地址和首次初始化码，请勿公开日志。

```sh
sudo java -jar overlight.jar service install
sudo journalctl -u overlight -n 25 --no-pager
```

安装命令将程序复制到 `/usr/local/lib/overlight.jar`，写入 `/etc/systemd/system/overlight.service`，遇到同名文件会停止。systemd 使用非 root 的 `overlight` 身份运行程序，负责故障重启，并授予监听 80、443 等低端口所需的权限。

**服务数据保存在 `/var/lib/overlight`，不会自动导入手动运行时的 `./data`。** 如需迁移，先停掉两个实例，完整备份两个目录，再将原数据复制到服务数据目录，并保持服务身份可读写。不要覆盖尚未备份的数据。

| 操作 | 命令 |
| --- | --- |
| 查看状态 | `sudo systemctl status overlight` |
| 停止 | `sudo systemctl stop overlight` |
| 启动 | `sudo systemctl start overlight` |
| 重启 | `sudo systemctl restart overlight` |
| 卸载并保留数据 | `sudo java -jar overlight.jar service uninstall` |

卸载只移除本命令安装的服务单元和程序副本。若已移走下载的 JAR，可使用 `sudo java -jar /usr/local/lib/overlight.jar service uninstall`。升级服务时，先停机并备份数据，卸载旧服务，再用新版 JAR 安装。重新安装会读取原服务数据。

## 从源码构建

准备 JDK 27 和 Maven。先用 `mvn -v` 确认 Maven 运行在 JDK 27 上，然后在包含 `pom.xml` 的项目根目录执行以下命令。

```sh
mvn clean verify
java -jar target/overlight.jar -h
java -jar target/overlight.jar
```

**分发时只需复制 `target/overlight.jar`。** 所有运行依赖和管理页面都已内置。首次构建需要下载 Maven 依赖。测试使用隔离数据目录、本机后端与模拟的 ACME、DNS 和 systemd 接口，不操作真实云账户或系统服务。

如要复现 1 GiB 回环传输测试，可运行 `mvn -Dtest=LoadTest -Doverlight.rounds=2048 test`。测试在同一 JVM 中使用 32 路并发，每次传输 16 KiB，统计接收成功的请求数、吞吐、P95 延迟和测试进程堆占用。结果受设备、网络栈及 JVM 预热程度影响。

构建通过后，可在项目根目录运行 `docker build -t overlight:local .`，再把上面 `docker run` 示例中的镜像名换成 `overlight:local`。Java 源码的根包为 `com.suhoan.overlight`。设计和测试说明见[系统架构与技术选型](docs/architecture.md)。

## 自动发布

[GitHub Actions](.github/workflows/release.yml) 在 `main` 收到提交时运行完整 Maven 测试、构建镜像并检查容器内的管理页。要发布正式版本，先更新 `pom.xml` 的项目版本，等 `main` 上的检查通过，再推送与该提交对应的 `v主版本.次版本.修订号` 标签。例如 `v1.0.1` 对应项目版本和镜像标签 `1.0.1`。

标签触发的构建使用同一份 `target/overlight.jar` 生成 GitHub Release 附件与 Docker 镜像。正式发布成功后，工作流会从已发布的稳定版中选取版本号最高的一个，将 GHCR 和 SWR 的 `:latest` 指向该版本。若两个仓库中该版本的镜像清单摘要不同，工作流会在更新 `:latest` 前停止并报错。

如需手动同步，在 GitHub Actions 中打开 **Verify and release**，点击 **Run workflow**，选择 `main` 分支运行。此操作只同步两个仓库的 `:latest`，不重新构建镜像，也不更改版本号。

发布使用以下仓库配置。

| 用途 | GitHub Actions 配置 |
| --- | --- |
| GitHub Release 和 GHCR | 使用 GitHub 提供的 `GITHUB_TOKEN`，发布时需要 `contents: write` 和 `packages: write`。 |
| 华为云 SWR 镜像路径 | 仓库变量 `DOCKER_IMAGE` 设为 `swr.cn-east-3.myhuaweicloud.com/suhoan/overlight`。 |
| 华为云 SWR 登录 | 仓库密钥 `DOCKER_USERNAME` 和 `DOCKER_PASSWORD` 分别保存该区域的镜像仓库登录用户名和登录密码或访问令牌。 |
