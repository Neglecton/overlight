# Overlight 开发、测试与发布规范

本规范适用于整个仓库。使用说明见 [README.md](README.md)，设计依据见[架构文档](docs/architecture.md)。核对构建和发布行为时查阅 [pom.xml](pom.xml)、[Dockerfile](Dockerfile) 和 [GitHub Actions 工作流](.github/workflows/release.yml)。

## 开发

### 开始工作

- 先运行 `git status --short --branch`，查看相关源码和测试。保留用户已有改动，只修改本次任务涉及的文件。
- 使用 JDK 27 和 Maven，在仓库根目录运行 `java -version` 和 `mvn -v`，确认两者使用的 JDK。使用环境变量选择工具链，不改系统级配置。
- 源码、注释、文档、脚本和分发物不得包含开发机路径、用户名或本地环境配置。构建和启动使用通用命令，不另加启动或构建脚本。
- 注释、文档、日志使用简体中文书写。
- 文本使用 UTF-8 和 LF。Java 根包为 `com.suhoan.overlight`，生产代码和测试按相同包结构组织。沿用相邻代码的命名、缩进和错误处理方式，注释说明约束与原因。

### 保持现有行为

- **启动与配置**。保持零配置启动。非启动必需的设置优先放在中文 WebUI 中。命令行指定的管理地址和端口只覆盖本次运行。修改命令行时同步更新 `Launcher` 的 `-h`、README 和命令行测试。
- **代理**。`ProxyManager` 负责规则切换和失败回滚。保持 HTTP 流式转发、WebSocket 双向通信、TCP 半关闭和 UDP 客户端隔离。网站规则可直接返回 301/302 重定向，重定向不连接上游，HTTP-01 验证仍优先，拒绝跳回本规则自身入口的配置。避免在 Vert.x 事件循环中执行阻塞 I/O。为连接、队列和等待设置上限，关闭时释放监听并按协议处理存量连接。
- **管理页**。静态资源放在 `src/main/resources/web/`。界面用简体中文说明错误原因和修复操作，区分实际监听地址、浏览器访问网址与已保存配置。服务端独立校验输入，保留 Host、Origin、跨站请求、会话和 CSRF 检查。管理页使用明文 HTTP，示例默认限制在可信网络或回环地址。
- **持久化**。配置只保存到嵌入式 H2。变更表结构时，在 `src/main/resources/db/` 追加下一个三位数字编号的 SQL 文件，并递增 `Store.SCHEMA`，保留已发布的迁移。新增记录字段要兼容旧数据，验证旧客户端保存时不会误删新字段。
- **密钥与证书**。已有数据库缺少 `master.key` 时禁止生成替代密钥。证书切换前校验材料，失败时保留可用证书。保留 HTTPS 上游的证书链与主机名校验。管理会话 Cookie 不得转发给上游。
- **分发与监护**。直接运行 JAR 时由 `Launcher` 监护工作 JVM。Docker 和 systemd 使用 `--no-watch`，由外部服务管理器重启。保持单个可执行胖 JAR，保留依赖签名和服务发现资源。
- **文档**。用户操作变化时更新 README。架构、技术选型或部署机制变化时同步核对 `docs/architecture.md` 与 `docs/` 下的同版 PDF。历史性能数据标明测试版本，不把旧结果当作新实测。AGENTS.md 也应及时更新。

## 测试

- 修复缺陷时先复现，再补充或加强回归测试。新功能覆盖正常路径、非法输入和失败后的状态。
- 开发中先跑相关测试。交付代码、资源或构建变更前，以及正式发布前，运行 `clean verify`。`mvn test` 不会执行打包后的集成测试。
- 纯文档改动检查链接、命令、格式及其与实际实现的一致性。

| 目的 | 在仓库根目录执行 |
| --- | --- |
| 运行指定测试，可替换类名 | `mvn -Dtest=ProxyManagerTest,PortForwarderTest test` |
| 完整构建，包含打包后的 `DistributionIT` | `mvn -B -ntp clean verify` |
| 检查可执行 JAR 与服务配置预览 | `java -jar target/overlight.jar -h` 和 `java -jar target/overlight.jar service install --dry-run` |
| 转发性能对比，传输 1 GiB 回环流量 | `mvn -Dtest=LoadTest -Doverlight.rounds=2048 test` |
| 验证容器构建，先完成 JAR 打包 | `docker build --platform linux/amd64 --provenance=false --sbom=false -t overlight:local .` |

### 按改动范围补充验证

- 改代理或网络代码时，验证真实回环收发、超时、端口冲突、同端口快速启停、协议切换和失败回滚。并发问题要重复运行相关场景，涉及平台差异时在对应系统复现。改重定向时验证路径与查询参数的保留、带正文请求的连接关闭和循环重定向被拒绝。
- 改管理 API 或 WebUI 时，运行 `AdminServerTest`。界面变化还要在浏览器检查桌面和窄屏下的登录、表单校验、保存与刷新，确认错误提示和访问限制生效。
- 改存储或证书时，验证空库初始化、旧版数据升级、重启恢复和失败清理。使用 `FakeAcme`、本地 DNS 提供商模拟接口和测试证书，不操作真实云账户或发起公网签发。
- 改启动、监护或服务安装时，覆盖 `RecoveryTest`、`SystemdServiceTest` 和 `DistributionIT`。用模拟接口或 `--dry-run` 验证 systemd，确认工作进程异常退出后原规则能恢复。
- 改 Docker 时，在独立卷上验证 root 创建的空挂载、旧数据重建、预设非 root 权限和只读挂载。检查 Java 为 PID 1、UID/GID 为 `10001:10001`、目录权限为 `0700`、密钥和数据库为 `0600`，并通过宿主机映射端口访问管理页。
- 改发布工作流时，运行 `actionlint` 和内嵌 Shell 语法检查，核对触发条件、作业依赖和最小权限。GitHub Actions 固定到完整提交 SHA，基础镜像固定到摘要。

### 隔离与结果

- 使用临时数据目录、回环地址、动态端口和独立容器网络。只清理本次创建且已确认归属的资源，不停止已有服务，不使用真实数据目录，不执行全局 Docker 清理。
- 不将密码、初始化码、Cookie、私钥、令牌或数据库写入版本库、测试报告和公开日志。排查问题时先脱敏。
- 失败时查看 `target/surefire-reports/`、`target/failsafe-reports/` 或对应 CI 作业日志。记录失败用例、环境和复现条件，禁止跳过测试、削弱断言或仅凭重跑通过宣称问题已修复。
- 交付时说明实际执行的检查、通过与失败情况、未执行项及原因。测试数量以本次报告为准。性能对比使用相同负载，并记录并发数、吞吐、P95 延迟和堆占用。

## 提交与发布

仅在用户授权范围内提交、推送或发布。发布授权不包含在用户服务器上部署、修改真实数据或更改仓库可见性。

1. **准备变更**。当前在 `main` 时，先创建工作分支。只暂存相关文件，用 `git diff --cached` 和 `git diff --cached --check` 审查实际提交内容。提交信息用简洁中文说明改动和原因。不要提交 `target/`、`data/`、工具缓存、临时补丁或测试产物。
2. **确定版本**。正式版采用 `X.Y.Z`，不兼容变更提升主版本，向后兼容的新功能提升次版本，兼容性修复提升修订号。以 `pom.xml` 的项目版本为准，Git 标签用 `vX.Y.Z`，镜像标签用 `X.Y.Z`。更新相关示例和升级说明，检查远端标签、Release 和两个镜像仓库是否已有同名版本。
3. **验证提交**。本地完整验证通过后，将发布提交推送或合并到 `main`。推送 `main` 不触发构建，核对远端 `main` 与本地验证的提交 SHA 一致。
4. **触发发布**。在该提交上创建带注释的版本标签，标签为 `v` 加 `pom.xml` 的项目版本，只推送该标签。工作流由新标签触发，`verify` 先校验标签与 `pom.xml` 版本一致，不一致时失败且不发布；一致时依次执行完整验证、并行的 `ghcr` 和 `swr`、`release`、`latest`。不得移动已推送的版本标签或覆盖内容不同的同版本镜像。

### 发布验收

- 确认五个作业成功。下载 [GitHub Release](https://github.com/Neglecton/overlight/releases) 的唯一附件 `overlight.jar`，核对文件 SHA-256 与发布页一致，检查 Manifest 版本并执行 `-h`。不附带 `lib/`、ZIP、`.jar.original` 或镜像归档。
- 用 `docker buildx imagetools inspect` 比对 `ghcr.io/neglecton/overlight` 和 `swr.cn-east-3.myhuaweicloud.com/suhoan/overlight` 的同版本镜像清单摘要。两个 `latest` 都应指向版本号最高的正式版，排除草稿和预发布版。不要用镜像配置摘要代替清单摘要。
- 从两个仓库分别拉取精确版本，确认平台为 `linux/amd64`，实际启动并检查管理页。镜像内 `/opt/overlight/overlight.jar` 的 SHA-256 必须与下载的正式附件一致。
- 交付 Release、附件和 Actions 链接，列出已验证的镜像标签、摘要与已知限制。升级说明要提醒用户先停机并备份整个数据目录，保留配对的 `master.key` 和 `overlight.mv.db`。容器需用原挂载重建，更新 `latest` 不会自动升级运行中的容器。

### 发布失败时

- 先核对失败步骤和远端已有产物。写入请求超时后先查真实状态，避免重复推送。确认属于临时故障时，重跑原运行中必要的作业，保留首次失败记录。已发布版本需要改代码时使用新版本号。
- 仅需补推 `latest` 时，先确认最高稳定版的 Release 已发布，且两端该版本的镜像清单摘要一致，再从 `main` 手动运行 `Verify and release`。手动触发只同步 `latest`，不会构建或补发正式版本。
- GHCR 使用 GitHub 提供的令牌。SWR 使用仓库变量 `DOCKER_IMAGE` 和密钥 `DOCKER_USERNAME`、`DOCKER_PASSWORD`。排查时检查配置名称、目标仓库和权限，禁止输出密钥值。
