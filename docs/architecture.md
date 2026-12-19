# Overlight 反向代理系统架构与技术选型

本文说明 Overlight 1.0.1 的实现，面向希望理解转发原理、维护代码或评估部署条件的读者。性能样本沿用 1.0.0 的本地测试。安装和首次配置见[使用说明](../README.md)。

用户正在从 `https://app.example.org/files/a.zip` 下载文件。管理员把上游从 `127.0.0.1:3000` 切换到 `127.0.0.1:4000`。下载会中断吗？如果规则写入失败，或者工作 JVM 突然退出，下一次请求会去哪里？

**只改上游时，原下载继续走 3000，新请求在切换后走 4000。** 如果新配置未能提交，网站继续用原路由。工作 JVM 退出会中断下载，新进程按磁盘上最后成功提交的配置重建监听。下文沿这条时间线解释请求、内存路由和持久化记录各自在什么时候发生变化。

## 01 系统边界与运行架构

反向代理为客户端提供固定的访问入口，再由服务器决定请求应该交给哪个后端应用。下文把这个后端称为**上游**。管理员可以更换上游，访问者仍使用原来的网址。

```mermaid
flowchart LR
    UI[管理员浏览器] --> A[管理接口]
    A --> P[规则与证书管理]
    P --> D[(嵌入式 H2)]
    P -.配置监听与路由.-> F[网站与端口监听器]
    C[业务客户端] --> F
    F --> U[上游应用]
    P --> CA[证书机构与 DNS 服务商]
```

*图 1　工作 JVM 内的配置和转发路径。实线表示请求或存储访问，虚线表示配置生效。图中省略了响应方向。*

### 同一进程里的两条路径

默认部署包含两个进程。`Launcher` 在父 JVM 中监护工作 JVM，`Main` 在工作 JVM 里装配图中的服务。网站请求、规则保存和证书申请使用不同的执行路径。第 10 章说明两个进程如何协作。

**管理路径**负责决定“应该怎样转发”。浏览器把表单交给 `AdminServer`，`Management` 将请求分发给规则管理器和证书服务。它们校验输入、准备监听器、写入 H2，并更新内存状态。数据库的写入延迟主要影响保存操作。

**转发路径**负责处理每个请求、连接或数据报。`WebListener` 读取内存中的网站路由表，`PortForwarder` 持有端口规则和活动会话。正常转发无需查询 H2，也无需等待管理员完成一次密码校验。两条路径共享工作 JVM 的堆、CPU 和进程寿命，资源耗尽仍可能同时影响两者。

### 为什么要区分三种状态

| 状态 | 保存在哪里 | 它回答的问题 |
| --- | --- | --- |
| 已保存的配置 | H2 中的规则、证书及设置 | 重启后应该尝试恢复什么？ |
| 已激活的配置 | `ProxyManager` 的活动规则、监听器和路由表 | 哪些入口此刻能够接收流量？ |
| 正在处理的流量 | 请求持有的路由、TCP 隧道、UDP 映射 | 这次传输已经选中了谁？ |

*表 1　存储、运行和请求的状态各有自己的生命周期。*

例如，某条规则在 H2 中仍为 `enabled=true`，启动时端口却被占用。管理页会看到 `running=false` 和错误原因，其他规则可以继续恢复。反过来，`running=true` 表示入口已启用，上游应用仍可能发生故障。

源码入口为 [Main.run](../src/main/java/com/suhoan/overlight/Main.java)、[Management](../src/main/java/com/suhoan/overlight/admin/Management.java) 和 [ProxyManager.restore](../src/main/java/com/suhoan/overlight/proxy/ProxyManager.java)。

## 02 技术选型与并发模型

同一台主机要处理三种不同的等待。网站请求要等待连接和流量，TCP 隧道可能长时间等待某一侧发送字节，证书申请还要等待外部验证。Overlight 按照每类工作需要保留的状态来选择执行方式。

### 运行库分别解决什么问题

| 组件与版本 | 在系统中的职责 | 选择依据与代价 |
| --- | --- | --- |
| Vert.x Core 5.2.5 | 网站监听、异步 HTTP 客户端、TLS 更新与定时器 | 事件循环可交替处理多个就绪连接。阻塞式任务要移出事件循环。 |
| vertx-http-proxy 5.2.5 | 代理 HTTP 请求与响应，处理流式正文及升级握手 | 复用协议解析和流控制。域名匹配、可信请求头和选证策略仍由应用定义。 |
| Netty 4.2.22.Final | Vert.x 间接引入的网络传输与协议编解码 | 提供底层通道和缓冲区。发布包带有多种编解码器，实际启用的 HTTP 版本由应用配置。 |
| H2 2.5.252 | 保存规则、管理设置、证书和订单 | 与工作 JVM 一起启动，省去外部数据库部署。数据目录由一个实例独占。 |
| acme4j-client 5.1.0 | 与证书机构交换账户、订单、挑战和证书 | 库封装 ACME 报文和签名流程。应用负责保存进度、安排重试及操作本机与 DNS 资源。 |
| Bouncy Castle 1.87 | 读取密钥和证书材料，支持加密 PEM 等格式 | 将不同输入归一化，后续安装使用统一材料。仍需单独校验证书用途、域名与私钥。 |
| SLF4J Simple 2.0.17 | 为使用 SLF4J 的依赖提供日志输出 | 部署时不需要额外日志服务。管理页另有独立的内存事件列表。 |

*表 2　版本来自 Maven 声明及实际发布包。Netty 为传递依赖。*

从依赖关系看，Vert.x 负责把网络就绪事件交给 Java 代码，代理库负责在两条 HTTP 连接间传递消息。Overlight 自己决定请求能否进入、选择哪条规则、哪些来源信息值得信任。这个分工也决定了排障顺序。若请求已被入口拒绝，调大上游连接池无法解决问题。

### Java 的并发与状态管理机制

- **虚拟线程**承载管理请求、TCP 双向复制和证书调度。等待套接字读写时，JDK 可以让出承载线程，代码仍可按读取、写入、关闭的顺序表达。虚拟线程不会减少每条连接的缓冲区、操作系统句柄或密码散列所需的 CPU。
- **NIO Selector** 让一条 UDP 监听规则的线程可以同时等待入口和多个上游通道。每个客户端只需要一份映射及其通道，无需为等待下一份数据报长期占用一个线程。
- **record 与不可变集合**表达规则、监听地址和路由表。`record` 固定了字段引用，内部映射和列表还需要复制或冻结。准备好整张表后，写入 `volatile` 字段，随后读到该引用的线程就能看到构建完成的内容。
- **synchronized 与 Future** 分别解决写操作相互冲突、异步网络操作尚未完成的问题。规则管理器串行处理变更，必要时等待监听成功或关闭完成。网站处理请求时不获取这把管理锁。
- **AutoCloseable 与 try-with-resources** 让常规退出和异常路径共用清理逻辑。数据库连接和临时挑战记录都实现了关闭操作。进程被强制结束时，清理代码可能没有执行机会。

### 为什么还要限制并发

事件循环适合把一次处理拆成短步骤。例如，向上游提出连接请求后，先去处理其他已经就绪的套接字，等连接结果返回再执行后续步骤。若在回调里等待 DNS 传播，同一事件循环上的其他连接都可能受影响。因此，可能等待数分钟的签发任务使用独立调度器。

同理，定时器每次触发 TCP 空闲扫描前都要用 `AtomicBoolean` 确认上一轮已经结束。检查数千条隧道需要时间，触发间隔并不保证一轮工作已经完成。限制重叠扫描既节省 CPU，也让一个故障较少引起重复清理。

### 构建与交付

使用 JDK 27 和 Maven，在项目根目录执行 `mvn clean verify`。Spring Boot Maven 插件将 32 个运行依赖原样嵌入 `overlight.jar`，保留 Bouncy Castle 签名和各库的服务发现文件。WebUI 也在包内。分发时只需复制 `target/overlight.jar`。

执行 `java -jar overlight.jar` 时，加载器调用 `com.suhoan.overlight.Launcher`。监护进程用同一份 JAR 加 `--no-watch` 启动工作进程。加 `-h` 可查看帮助，无需打开数据库。

Docker 挂载会遮住镜像内预设的目录权限。容器入口默认以 root 检查 `/var/lib/overlight`，只对空目录或能识别的专用数据目录按需调整属主与权限。处理范围限于目录本身、`master.key` 和 `overlight.mv.db`，不递归遍历子目录，拒绝用符号链接或多重硬链接作为数据文件。目录权限为 `0700`，文件为 `0600`。入口通过 `setpriv` 清除附加组、切换到 `10001:10001` 并禁止重新提权，确认可写后用 `exec` 启动 Java。Java 是 PID 1，直接接收停机信号。若已预设好权限，也可直接指定 `--user 10001:10001`。容器通过 `--no-watch` 将重启交给 Docker。

工作流只在推送 `vX.Y.Z` 格式的标签时触发，向 `main` 推送提交不运行构建。发布时，GitHub Actions 先核对标签与 `pom.xml` 的项目版本，不一致即失败；一致时运行完整测试，用通过测试的 JAR 构建镜像，并以 root 所属的空挂载验证权限初始化、Java 实际身份和管理页访问。该 JAR 作为 GitHub Release 附件，同一镜像推送到 GHCR 和华为云 SWR。两个仓库的正式版本清单摘要一致后，`latest` 同步到最高稳定版本。

构建与部署见 [pom.xml](../pom.xml)、[Dockerfile](../Dockerfile)、[.github/workflows/release.yml](../.github/workflows/release.yml) 和 [README.md](../README.md)。

## 03 一次 HTTPS 请求如何转发

以 `app.example.org` 为例。假设同一 HTTPS 端口上存在四条规则，精确域名下的 `/files/` 指向 3000，`/files/private/` 指向 3100，通配域名 `*.example.org` 的 `/` 指向 3200，留空域名的 `/` 指向 3300。假设客户端已信任入口证书，且证书覆盖本次请求的域名。

### 先选证书，再选路径

浏览器建立 TLS 连接时会通过 SNI 告诉服务端要访问的主机名。`Keys` 先寻找精确名称，再尝试一级通配符，最后使用默认站点的证书或首张证书。此时 HTTP 路径还在加密连接之内，服务端尚未收到请求，因此同一入口、同一域名下的不同路径必须使用同一张证书。

握手后，`handle` 检查请求形式和 Host。客户端提供了 SNI 却使用另一个 Host 时，入口返回 421。入口还会拒绝 CONNECT、绝对形式的请求目标和不支持的协议升级，避免客户端自行指定一个任意的转发目的地。

### 路由匹配可以逐步推演

| 请求主机与路径 | 选中的端口 | 选择理由 |
| --- | --- | --- |
| `app.example.org/files/a.zip` | 3000 | 精确域名存在，路径以 `/files/` 开头。 |
| `app.example.org/files/private/a.zip` | 3100 | 同一主机下两个前缀都匹配，较长的优先。 |
| `app.example.org/home` | 3200 | 精确域名下没有匹配路径，继续尝试通配域名。 |
| `a.b.example.org/home` | 3300 | 一级通配符只覆盖一层子域，路由回退至默认站点。 |

*表 3　表内只演示 HTTP 路由。TLS 客户端还会独立验证实际收到的证书。*

`Table.lookup` 依次查询精确域名、一级通配符和空域名。每组路径在配置变更时按长度降序排列，请求只需顺序找到首个命中项。同一域名下路径数量增多时，最坏情况仍需逐条比较。前缀按字符串 `startsWith` 匹配，`/api` 也会命中 `/apix`。要匹配 `/api/` 子树，应保留末尾斜杠。

转发规则的目标地址只填写协议、主机和可选端口。收到 `/files/a.zip?part=2` 时，上游仍会收到这个路径和查询串。入口的路径前缀只参与选路，不会被自动裁掉。

### 匹配之后也可以直接跳转

网站规则的“目标类型”可以是转发，也可以是 301 或 302 重定向。重定向规则在路由表里持有的是一个直接写回响应的处理器，而不是 `HttpProxy`，因此不创建上游连接，也不占用连接池。`Table.lookup` 返回统一的请求处理器：转发规则返回反向代理，重定向规则返回 `WebListener.redirect`。两种规则共用同一套域名、路径和证书选择。

重定向地址在保存时由 `Rule.Redirect.parse` 规范化成纯 ASCII：协议小写，域名转为 ASCII，省略默认端口，路径和查询里的非 ASCII 字符按 UTF-8 百分号编码。原因是响应头只能承载 ASCII，Netty 写出非 ASCII 字符时会把它替换成 `?`。事件循环只做两件事：保留请求路径时在地址后拼接 `request.uri()`，然后写入状态码和 `Location`。拼接前检查请求目标只含可打印的 ASCII，浏览器发出的请求都已百分号编码；个别客户端直接发送未经编码的非 ASCII 字节时返回 400，不把它写进响应头。

重定向不读取请求正文。Vert.x 只依据请求的 `Connection` 头决定是否关闭连接，响应里的 `Connection: close` 需要程序自行关闭。直接关闭又有风险：对端还在发送正文时，接收缓冲区里的未读数据会触发 TCP 重置，访问者可能丢失这条响应。因此带正文的请求先写回响应，再丢弃正文，等响应已经发出且正文到达结束后关闭连接。丢弃量上限为 1 MiB，超过后立即断开。没有正文的请求保持长连接。

HTTP-01 验证仍先于路由匹配，所以 80 端口上的“跳转到 HTTPS”规则不影响证书签发。

### 两段连接有各自的信任关系

客户端验证的是 Overlight 出示的证书。若目标也使用 HTTPS，Overlight 会再作为 TLS 客户端，按上游主机名和 Java 信任库校验证书。入口证书有效，只能说明第一段连接可以完成握手。上游证书不受信时，代理仍可能返回 502。

```mermaid
flowchart LR
    A[浏览器] -->|网站域名| B[Overlight]
    B -.入口证书.-> A
    B -->|目标主机名| C[HTTPS 上游]
    C -.上游证书.-> B
```

*图 2　两次握手分别验证目标主机名和证书链。上游使用明文 HTTP 时只有左侧的 TLS 握手。*

例如，入口证书覆盖 `app.example.org`，而上游证书只覆盖 `backend.example.org`。即使这两个名称都解析到同一台机器，使用 `https://127.0.0.1:4000` 连接上游时，证书也必须覆盖这个 IP。应让目标地址与上游证书的名称相符，并确保其签发者受信任。

代理清理逐跳头和客户端自报的转发来源，按直接连接重建 `X-Forwarded-For`、`X-Forwarded-Host`、`X-Forwarded-Proto`、`X-Forwarded-Port` 和 `X-Real-IP`。如果前面还有一层网关，直接对端就是那台网关。应用不能据此认定已经拿到最终用户的公网 IP。

### 慢上游和长连接如何处理

网站入口和上游都使用 HTTP/1.1。共享的 Vert.x 客户端复用上游连接，HTTP/1 连接池大小配置为 64，等待队列上限为 256。这两个值约束上游池的资源使用，不能据此推算整个进程能接收的客户端总数。连接池已满时，排队也会计入用户观察到的延迟。

网站入口的空闲超时为 120 秒。上游建连最多等待规则超时与 10 秒中的较小值，上游请求的空闲超时采用规则值，默认 60 秒。上游池里闲置的可复用 HTTP/1 连接使用 30 秒保活超时。持续有数据通过的下载可以超过 60 秒，等待后端很久没有任何数据的请求则可能超时。

转发正文时，代理库允许边读边写，大文件不必完整驻留在 Java 堆里。WebSocket 升级成功后，上游返回 101，代理将两个套接字用双向 `pipeTo` 连接起来。当一侧写队列已满，管道暂停读取另一侧。这种让慢接收方限制发送速度的机制叫作**背压**。

实现见 [WebListener](../src/main/java/com/suhoan/overlight/proxy/WebListener.java) 的 `Keys`、`Table.lookup`、`prepare`、`redirect`、`handle` 和 `RESPONSE`。行为测试见 [ProxyManagerTest](../src/test/java/com/suhoan/overlight/proxy/ProxyManagerTest.java)。

## 04 配置如何生效与回滚

继续看开头的下载。假设域名、证书和监听地址保持不变，只把 `/files/` 的上游从 `127.0.0.1:3000` 改到 `127.0.0.1:4000`。这次变更可以沿用现有监听器。

```mermaid
sequenceDiagram
    participant A as 管理员
    participant P as ProxyManager
    participant S as H2
    participant W as WebListener
    A->>P: 保存新目标 4000
    P->>P: 校验规则并构建新路由表
    P->>S: 提交规则记录
    S-->>P: 写入成功
    P->>W: 发布新路由表
    P-->>A: 返回保存结果
```

*图 3　仅修改网站目标时的成功路径。图中未发生端口重绑或 TLS 材料变更。*

### 为什么原来的下载还能完成

`WebListener.handle` 在一次请求开始时读取一次 `table`，用它选出处理这条请求的路由。新表发布时，原下载已经连接到 3000，继续从该连接接收数据。后续请求会重新读取路由表，因而可以走 4000。即使浏览器复用了同一条 HTTP 长连接，两次请求也可以命中不同上游。

这次切换的分界点是发布新表的那次 `volatile` 写入。构建新表时，管理线程为转发规则创建新的 `HttpProxy` 对象并让它持有新目标，为重定向规则创建直接写回响应的处理器。旧表中的代理对象仍引用原目标。读线程只拿一次快照，避免在一条请求内混用两个版本的域名索引和路径列表。

管理员仍需让 3000 上的应用工作到下载结束。关闭旧应用或终止工作 JVM 都会使原连接中断，代理无法接着从新上游读取同一份文件的剩余字节。

如果 4000 对应的更新在写入 H2 前失败，新表不会发布，之后的请求仍走 3000。若提交已经成功，工作进程却在返回管理响应前退出，浏览器可能只看到请求失败。此时应先重新读取状态，核对实际保存的目标，再决定是否重试。

### 一次保存需要协调哪些资源

1. `Rule.parse` 规范化域名、监听 IP、端口和目标。`validate` 检查监听冲突、重复路径、证书覆盖，以及已知本机规则之间的转发环路。重定向规则不参与转发环路，但会推演跳转后的协议、主机、端口和路径：仍由本规则自身响应的配置会造成无限跳转，保存时直接拒绝。请求未携带目标类型字段时沿用已保存的值，旧版页面保存不会改动它。
2. `changeRule` 复制活动规则，找出本次变更涉及的旧、新监听地址。`apply` 为这些地址准备路由和转发资源，其他监听器继续服务。
3. 如果新旧地址可以共存，先准备新监听。同端口切换 HTTP 与 TCP 或变更重叠的通配地址时，必须先释放旧监听。每完成一项可撤销操作，就把对应的恢复动作压入栈中。
4. 持久化回调成功后，管理器发布网站路由表，替换活动状态，并关闭不再需要的监听器。若准备或提交抛出异常，管理器按照相反顺序撤销已执行的变更。

**回滚的边界取决于资源类型。** H2 能原子地替换一条记录，操作系统端口、TLS 上下文和网络连接各自有独立的生命周期。TLS 选项或端口转发目标可能在写库前就已改变。即使配置回退成功，也无法追回已发送的数据、恢复被清空的 UDP 映射，或让已经断开的连接复活。重新绑定旧端口也可能失败，此时管理页会记录异常。

### 立即停用再启用为什么要特殊处理

当网站从一个端口迁到另一个不冲突的端口，旧网站监听器会留出最多 15 秒让在途请求结束，这段等待称为排空。TCP 转发器关闭时的排空窗口为 2 秒。若必须先释放同一地址上的冲突监听，则不能依赖这些等待时间来保证传输完成。

快速停用再启用网站，或让同一端口在网站与 TCP 转发之间切换时，曾出现端口仍被占用的间歇性错误，Windows 和 Linux 上都能复现。原因有两个。一是监听关闭是异步的，`HttpServer.shutdown()` 报告完成后，端口还可能有不到一毫秒的时间不可绑定。二是 TCP 转发器的监听套接字有线程阻塞在 `accept()` 上，`ServerSocket.close()` 返回后，端口要等该线程退出才释放。前者由 `ProxyManager` 处理：它记录尚未完成的关闭和最近关闭过的监听，新监听先按实际监听的地址复用语义试绑，试绑失败时先等相应关闭操作完成，再每 5 毫秒重试一次，最多等一秒。后者由 `PortForwarder` 处理：关闭时先等 `accept()` 线程退出。被其他程序占用的端口不在等待范围内，仍然立即报错。

在 `streamsChunkedBodiesAndKeepsInflightRequestDuringUpdate` 中，测试故意让第一个请求等待，修改目标，再验证后来的请求先收到新响应，最后放行原请求。这比只检查界面出现“保存成功”更能验证切换语义。

实现见 [ProxyManager.apply](../src/main/java/com/suhoan/overlight/proxy/ProxyManager.java)、[Rule.checkListener](../src/main/java/com/suhoan/overlight/proxy/Rule.java) 与 [Endpoints.checkTarget](../src/main/java/com/suhoan/overlight/Endpoints.java)。

## 05 TCP 与 UDP 如何保持会话

网站代理能看到请求的起点和终点。普通 TCP 只提供有序字节流，UDP 则保留每个数据报的边界。代理要决定何时能换目标、如何把回复交还给正确的客户端，首先要看协议提供了哪些信息。

### TCP 为什么要保留两个复制方向

`ServerSocket` 接受连接后，代理记住当时的目标和超时，再用 `Socket` 连接上游。两个方向分别在虚拟线程中复制字节，每个方向使用 16 KiB 缓冲区。某一侧写入变慢时，该方向先等写入完成，再读取下一块。另一方向仍能传输。

例如客户端发送一份文件，发送结束后仍要等待服务器返回校验结果。代理读到输入结束时，只调用对端的 `shutdownOutput()`，将“文件已发完”传过去。反向通道保持打开，校验结果仍能送回客户端。此时若直接关闭两个套接字，就会丢掉最后的回复。

每条 TCP 规则允许最多 4096 条隧道，正在连接上游的隧道也占名额。仅按双向复制缓冲区估算，4096 条同时处于复制阶段的隧道约需 128 MiB，另有套接字、内核缓冲和线程状态。实际容量还受文件描述符、内存及上游能力限制。

### UDP 为什么为每个客户端创建独立通道

假设同一台机器上的两个程序分别从端口 51001 和 51002 发包。代理按来源 IP 和端口建立两条映射，各自使用一个上游 `DatagramChannel`。回包到达哪个通道，就可以反查该发给哪个程序，无需解析数据报内的应用协议。代理还会核对回包来源的 IP 和端口。

每条 UDP 规则使用一个平台守护线程和一个 `Selector`，轮流处理就绪通道，共用一个 65535 字节的直接缓冲区。每条规则最多保留 1024 个客户端映射。非阻塞发送遇到拥塞可能丢包，代理不为 UDP 增加确认、排序或重传。

### 把同一次目标变更放到不同协议里看

| 操作 | 已经开始的传输 | 随后的流量 |
| --- | --- | --- |
| 修改网站上游 | 已选路的请求沿用原目标，已升级的 WebSocket 沿用原管道 | 新 HTTP 请求读取新表，包括同一长连接上的后续请求。 |
| 修改 TCP 上游 | 原隧道保持目标和超时，避免在字节流中途换服务器 | 新建隧道采用更新后的规则。 |
| 修改 UDP 上游 | 旧通道和映射清空，迟到的回包可能丢失 | 新数据报按新规则建立映射。 |
| 替换 HTTPS 证书 | 已经完成的握手不会重做 | 后续完整握手按更新后的 SNI 映射选证。 |

*表 4　上表假设监听地址与端口不变，且本次修改成功。*

TCP 和 UDP 在打开或更新规则时解析目标主机名。只改 DNS 记录，已有转发器仍可能使用原地址。两类规则约每 500 毫秒检查空闲状态，TCP 由 Vert.x 定时器安排虚拟线程扫描，UDP 在选择器循环里回收映射。默认空闲超时分别为 60 秒和 120 秒。

实现与验证见 [PortForwarder](../src/main/java/com/suhoan/overlight/proxy/PortForwarder.java) 和 [PortForwarderTest](../src/test/java/com/suhoan/overlight/proxy/PortForwarderTest.java)。

## 06 证书机构怎样验证域名控制权

自动申请使用 ACME 协议。证书机构（CA）需要确认申请方控制着指定域名。Overlight 可以在指定网址返回一次性的验证内容，也可以在域名下发布一条临时 DNS 记录。两条路径都由后台任务执行，管理接口提交申请后即可返回。

```mermaid
flowchart TD
    A[读取账户和订单] --> B{待验证的授权}
    B -->|HTTP-01| C[发布临时 HTTP 路由]
    B -->|DNS-01| D[创建 TXT 并等待解析]
    C --> E[通知 CA 检查]
    D --> E
    E --> F[清理本次验证资源]
```

*图 4　处理一项待验证授权。已有有效授权时跳过挑战。验证出错时也会尝试清理。*

### HTTP-01 只接管一次验证请求

Let's Encrypt 访问域名的公网 TCP 80 端口，读取 `/.well-known/acme-challenge/<token>`。证书服务通过 `CertificateHooks.publish` 把域名、令牌和响应注册到代理管理器。能共用现有 HTTP 监听时直接复用，否则尝试临时监听。仅当 GET、主机名和令牌路径全部匹配时，验证响应才优先于网站路由。

这样正在发布的网站可以照常响应其他请求。域名解析、端口映射、防火墙以及外部网关仍须把验证请求交给本机。另一进程独占 80 端口时，Overlight 无法接管它的流量。

### DNS-01 为何支持通配符

申请 `*.example.org` 时，任务向 `_acme-challenge.example.org` 写入 TXT。CA 可以从 DNS 验证申请方的控制权，无需逐一访问所有可能的子域网站。当前自动申请接受 1 至 100 个去重后的 DNS 域名，不接受 IP。通配符须使用 DNS-01，域名须位于同一指定托管区。

| DNS 服务商 | 身份验证 | 本次记录的操作 |
| --- | --- | --- |
| Cloudflare | Bearer API Token | 查找活动区域，创建 TXT，按 ID 删除。 |
| 阿里云 DNS | ACS3-HMAC-SHA256 | `AddDomainRecord` 与 `DeleteDomainRecord` |
| 腾讯云 DNSPod | TC3-HMAC-SHA256 | `CreateRecord` 与 `DeleteRecord` |

*表 5　服务商接口不同，返回给签发流程的都是可关闭的清理句柄。*

JDK `HttpClient` 只向固定的 HTTPS 服务地址发请求，禁止跟随重定向。创建记录后，JNDI 通过系统解析器约每 5 秒检查一次完整 TXT 值，最多等待 12 分钟。本地查到记录时，CA 使用的解析器可能仍有旧缓存。系统也不会自动追踪 CNAME 委托去改写另一个区域。

清理时只删除本次创建并取得 ID 的记录，保留其他同名 TXT。若服务商已创建记录但响应丢失，或工作进程在清理前退出，可能遗留记录。应核对记录值与其他签发任务后再处理。

相关实现见 [AcmeIssuer.authorize](../src/main/java/com/suhoan/overlight/cert/AcmeIssuer.java)、[DnsRecords](../src/main/java/com/suhoan/overlight/cert/dns/DnsRecords.java)、[SignedRequests](../src/main/java/com/suhoan/overlight/cert/dns/SignedRequests.java) 和 [TxtPropagation](../src/main/java/com/suhoan/overlight/cert/dns/TxtPropagation.java)。

## 07 证书续签、校验与在线切换

假设一张证书还有 20 天到期，DNS 凭据却失效了。管理页可能同时显示 `status=error` 和 `usable=true`。前者描述最近一次申请的结果，后者表示系统已安装证书且当前处于整条证书链的有效期内。排障时还要用客户端检查实际握手得到的证书和信任链。

### 怎样避免每次失败都重新下单

`AcmeIssuer` 用服务目录地址和邮箱区分账户，因此 Let's Encrypt 测试环境与生产环境各有账户。程序先保存账户密钥，再注册并记录账户 URL。订单使用另一把 EC P-256 密钥，保存订单 URL、状态和可获得的过期时间。账户密钥证明请求身份，订单密钥对应将来的网站证书。

所有授权通过后，程序提交证书签名请求（CSR）。订单变为 `VALID` 时先把状态写入 H2，再下载证书。若下载中断，重启后可以查询原订单并继续下载。订单已失效或申请域名等关键参数已变更时，程序会放弃旧进度。远端创建成功到本地写入之间仍有中断窗口，无法保证每次操作都只发生一次。

### 后台如何选择续签时间

单个虚拟线程调度器启动后立即扫描，随后按一分钟固定延迟检查。一次只处理一个签发任务，减少账户注册和 DNS 变更间的冲突。等待一个域名传播时，其他申请也可能排队。删除或替换申请会使旧任务在后续检查点停止，避免旧结果覆盖新配置。

| 情况 | 处理方式 | 这样设计的原因 |
| --- | --- | --- |
| 正常续签 | 提前量取 30 天和有效期三分之一中的较小值，再随机提前至多 1 天且不超过提前量的 10%。 | 短期证书按比例计算，同批签发的证书错开续签。 |
| 临时失败 | 从 5 分钟开始指数退避，基础间隔上限 12 小时，另加不足 25% 的随机延迟。 | 给网络和外部服务留出恢复时间。 |
| CA 要求等待 | 本地重试时间与 `Retry-After` 取较晚值，写入 H2。 | 重启和立即手动重试仍遵守已记录的限流期限。 |

*表 6　一张有效期 90 天的证书通常在距到期约 30 至 31 天时进入续签窗口。*

### 新证书如何取得替换资格

手动上传支持 PEM 证书链和私钥、加密 PEM 或仅含一个私钥条目的 PKCS#12。Bouncy Castle 处理密钥格式，系统保存归一化的 PEM 链和 PKCS#8 私钥，不保存导入口令。手动证书到期前需要重新上传。

上传、自动下载和启动恢复共用校验逻辑。程序检查链签名、CA 约束、服务器用途及有效期，取各证书有效期的交集。它用私钥签名，再用叶证书公钥验签。域名来自 SAN，不回退到 CN。自动签发的 SAN 集合还必须与申请一致。

多证书链校验以提交的最后一张证书为信任锚，不检查吊销状态。自签证书也可能通过本机校验。要让浏览器接受，仍需客户端信任相应的签发者。

安装前检查新证书是否覆盖使用它的活动网站。切换失败时尝试恢复，旧证书能否继续服务取决于它是否仍有效且安装成功。删除证书前还需解除停用规则的引用。

相关实现见 [CertificateService](../src/main/java/com/suhoan/overlight/cert/CertificateService.java)、[CertificateBundle.verify](../src/main/java/com/suhoan/overlight/cert/CertificateBundle.java)、[TlsMaterial](../src/main/java/com/suhoan/overlight/TlsMaterial.java) 与 [CertificateHooks](../src/main/java/com/suhoan/overlight/CertificateHooks.java)。

## 08 H2 持久化与密钥保护

Overlight 只使用嵌入式文件数据库 H2。程序首次启动就能建库、记录迁移版本并提交单条配置。规则和证书变更量较小，`Store` 用一条 JDBC 连接和同步方法串行处理读写。普通代理请求不访问这条连接，所以存储层可以优先保证实现简单和提交及时。

### 一条规则如何落盘

`schema_history` 记录已经执行的迁移。`entries` 用 `kind` 和 `entry_id` 组成主键，`payload` 保存加密内容。保存时程序把 JSON 编为 UTF-8 字节，加密后通过参数化的 `MERGE` 更新对应记录。`WRITE_DELAY=0` 关闭 H2 的延迟写入，配置提交会承担相应的磁盘写入成本。

| 数据 | 生命周期 | 重启后如何处理 |
| --- | --- | --- |
| 管理设置与密码校验数据 | `admin` 记录 | 读取上次设置，允许用原密码重新登录。 |
| 代理规则 | `rules` 记录 | 按启用状态重建监听，重新计算运行状态。 |
| 证书、DNS 凭据、订单与账户 | `certificate` 和 `acme-account` 记录 | 重新校验证书，尝试接续有效订单。 |
| 登录会话、代理连接和近期事件 | 仅在内存中 | 用户重新登录，客户端重连，事件从本次运行开始记录。 |

*表 7　重启时从数据库恢复配置，再根据当前机器的资源重建运行状态。*

规则以整条 JSON 保存，新增字段不需要变更表结构。缺少目标类型字段的旧记录按转发加载，`ProxyManager.save` 只在请求显式提交该字段时才修改它。

### 为什么记录要绑定自己的主键

首次启动生成 32 字节随机主密钥。每次写记录都生成新的 12 字节随机初始向量（IV），用 AES-256-GCM 加密并生成 128 位认证标签。记录类型、零字节分隔符和 ID 一起作为附加认证数据（AAD）。这些字段参与校验，但在表中仍可用于查询。

假设有人把甲证书的密文搬到乙证书所在的行。程序解密时传入乙的 ID，认证标签便无法通过。这能发现跨记录替换，不能阻止同一 ID 下整条旧记录被重放。数据库结构、记录类型和 ID 也仍可见，加密范围限于配置载荷。

### 为什么备份必须包括主密钥

`master.key` 先写入受限权限的临时文件，强制刷盘后再移到正式位置。Windows 创建时按当前账户设置 ACL，POSIX 系统使用 `rw-------`。数据库口令也由主密钥的 SHA-256 摘要派生。发现已有库却缺失密钥时，程序拒绝启动，避免生成一把无法解开旧数据的新密钥。

备份时先正常停机，将 `overlight.mv.db` 与对应的 `master.key` 一起保存，并控制整份备份的访问权限。只剩数据库文件无法还原证书私钥。同时拿到两者的人则能解密配置。一个实例应独占一个数据目录，当前没有跨节点复制或主机级自动切换。

存储定义见 [Store](../src/main/java/com/suhoan/overlight/store/Store.java)、[001.sql](../src/main/resources/db/001.sql) 与 [StoreTest](../src/test/java/com/suhoan/overlight/StoreTest.java)。

## 09 WebUI 与管理权限

管理服务使用 JDK 自带的 `HttpServer` 和每任务一个虚拟线程的执行器。浏览器加载随 JAR 发布的 HTML、CSS、SVG 和 JavaScript 模块。直接运行 JAR 时管理页默认监听回环地址，Docker 镜像默认监听容器内全部网卡。管理页使用明文 HTTP，业务网站启用 HTTPS 不会改变管理连接的加密状态。远程管理宜通过 SSH 隧道访问回环端口。

### 从向导提交到界面刷新

规则向导将输入拆成访问入口、目标服务和确认配置三步。浏览器先检查格式，再把 JSON 发给服务端。服务端掌握真实网卡、端口和其他规则，因此监听冲突、已知本机环路及证书覆盖必须再由服务端判断。HTTP、HTTPS 与 TCP 目标还会检查是否误指向本机管理端口。重定向不由本机发起连接，不做这项检查。这些配置检查无法替代网络访问控制。

| 浏览器动作 | 管理接口 | 用户看到的结果 |
| --- | --- | --- |
| 打开页面 | `GET /api/session` | 根据初始化和会话状态显示首次设置、登录或控制台。 |
| 测试或保存规则 | `POST /api/rules/test`、`POST /api/rules/save` | 测试只探测目标，保存才尝试配置监听器。重定向规则只探测完整地址的主机，本站路径只校验格式。 |
| 提交证书 | `POST /api/certs/save` | 本地上传进入校验流程，自动申请交给后台任务。 |
| 同步状态 | `GET /api/state` | 获得规则、证书公开字段、管理设置和近期事件。 |

*表 8　管理页以服务端的最新状态为准。证书列表隐藏私钥、DNS 密钥和内部订单信息。*

一次保存后，界面重新读取状态。若保存前的轮询请求更晚返回，`api.js` 用 `reading` 识别旧响应并丢弃。退出再登录时，`generation` 使上一会话的迟到响应失效。正常轮询间隔为 15 秒，有证书等待处理时缩短为 4 秒，页面隐藏时暂停。

### 为什么拿到 Cookie 还要提交另一个值

Cookie 的作用范围不按端口隔离。假设管理页和业务网站使用同一主机，浏览器访问业务网站的 `/api/` 时，可能附带管理 Cookie。代理会过滤名称以 `overlight_session_` 开头的 Cookie，保留普通应用 Cookie。该前缀应留给管理服务使用。

登录后浏览器还会得到一个独立随机值，保存在按来源和标签页隔离的 `sessionStorage` 中。读取受保护状态和执行写操作时，必须同时发送会话 Cookie 和 `X-CSRF-Token`。只带 Cookie 查询会话接口也取不到校验值。服务端还检查 Host、Origin 和跨站请求标记。

监听地址决定谁能建立连接，`Host` 指明浏览器访问的目标。Docker 端口映射会使浏览器使用的宿主机 IP 和端口与容器内的监听值不同。管理服务从实际绑定的套接字判断是否监听全部网卡，仅在该模式下额外接受 IP 字面量和明确允许的域名。域名按 IDN 转换后的 ASCII 名精确匹配，不对请求中的名称发起 DNS 查询，也不依赖转发头。收到 `Origin` 时仍须与请求的 HTTP 来源一致。域名列表保存在 H2 原有的管理设置记录中，旧记录按空列表加载，更新时即刻生效。

首次设置需要控制台显示的一次性初始化码。管理员密码使用 PBKDF2-HMAC-SHA256，配合 16 字节随机盐、60 万次迭代和 256 位输出。盐让相同密码的校验值各异，迭代提高每次猜测的计算成本。每分钟单个来源最多累计 6 次失败，全局上限为 40 次。

会话默认 120 分钟过期。认证通过的 POST 会更新活动时间，后台 GET 轮询不会。改密码会撤销全部会话。管理端最多并发处理 48 个请求，其中保存证书最多 2 个。普通请求体上限 32 KiB，证书提交上限 4 MiB，包含 Base64 和 JSON 开销。

前后端入口见 [app.js](../src/main/resources/web/app.js)、[api.js](../src/main/resources/web/api.js)、[AdminServer](../src/main/java/com/suhoan/overlight/admin/AdminServer.java) 与 [Auth](../src/main/java/com/suhoan/overlight/admin/Auth.java)。

## 10 启动顺序与工作进程恢复

如果 JVM 本身已经退出，里面的线程、定时器和异常处理器也一同消失。默认启动方式让 `Launcher` 在独立父 JVM 中运行，用 `ProcessBuilder` 创建执行 `Main` 的工作 JVM。父进程负责观察退出状态，不占用代理端口或数据库。

```mermaid
flowchart LR
    A[Launcher 监护 JVM] -->|启动| B[Main 工作 JVM]
    B --> C[打开 H2 并绑定管理端口]
    C --> D[恢复证书与规则]
    D --> E[启动调度与管理服务]
    B -.退出状态.-> A
```

*图 5　监护进程可在工作进程消失后重新执行启动流程。已有连接随工作进程结束。*

### 为什么先绑定管理端口，再恢复证书和规则

1. 默认目录为工作目录下的 `data`，可由 `--data` 指定。程序打开 H2，加载设置。管理地址与端口依次采用命令行覆盖值、已保存设置和默认值 `127.0.0.1:8088`。
2. 先绑定管理端口。端口被占用时系统尝试分配空闲端口，实际地址以控制台输出为准。规则恢复时据此检查目标，降低误把管理入口发布出去的可能。
3. 先校验证书，再逐条恢复依赖证书的规则。个别端口绑定失败可以留给管理员修复。数据库打不开或主密钥缺失会阻止整个工作进程启动。
4. 启动证书调度，再开放管理接口。WebUI 中修改管理地址和端口要等下次启动才生效，会话时长则用于后续会话检查。

### 哪些退出会触发重启

父进程调用 `waitFor()` 等待进程退出。状态码 0 表示正常结束，64 表示参数错误，78 表示启动错误。这三种情况直接结束，避免因同一配置错误无限重试。其余异常退出从等待 1 秒开始，每次翻倍，最长 60 秒。工作进程稳定运行超过两分钟后重置失败计数。

工作 JVM 带有 `-XX:+ExitOnOutOfMemoryError`，让触发该选项的内存耗尽错误导致进程退出。JVM 原生崩溃只要使工作进程异常退出、父进程仍可运行，也可以进入同一重启路径。进程卡死但尚未退出时，`waitFor()` 不会自行识别故障。

正常停机时，父进程关闭输入管道，等待工作进程依次关闭管理服务、证书任务、代理、Vert.x 和 H2，最多等待 15 秒。Linux 上，`service install` 将 JAR 复制到系统目录并启用开机自启。systemd 以非 root 身份加 `--no-watch` 运行工作进程，接管故障重启。卸载会保留 `/var/lib/overlight` 中的数据。

回到文件下载场景，若工作进程在新规则提交后退出，重启会尝试恢复 4000 端口的目标。若只在内存里准备了候选表，磁盘仍记录 3000，重启就按 3000 恢复。两种情况都需要客户端重新发起传输。

实现与部署见 [Launcher](../src/main/java/com/suhoan/overlight/Launcher.java)、[Options](../src/main/java/com/suhoan/overlight/Options.java)、[Main](../src/main/java/com/suhoan/overlight/Main.java) 和 [SystemdService](../src/main/java/com/suhoan/overlight/SystemdService.java)。

## 11 测试结果能说明什么

在 1.0.1 上执行 `mvn clean verify -Doverlight.rounds=2048`，64 项测试全部通过，无失败、错误或跳过。Surefire 运行了表中的 58 项测试，另有 [SystemdServiceTest](../src/test/java/com/suhoan/overlight/SystemdServiceTest.java) 的 4 项测试在临时目录模拟服务安装、卸载与失败处理。Failsafe 在打包后用 2 项测试验证命令行和单包运行。

| 测试套件 | 项数 | 代表性验证 |
| --- | --- | --- |
| [ProxyManagerTest](../src/test/java/com/suhoan/overlight/proxy/ProxyManagerTest.java) | 13 | 路由、流式传输、WebSocket、SNI、持久化失败回滚、快速重启监听。 |
| [PortForwarderTest](../src/test/java/com/suhoan/overlight/proxy/PortForwarderTest.java) | 8 | TCP 半关闭、双向数据、UDP 客户端隔离与旧映射清理。 |
| [CertificateServiceTest](../src/test/java/com/suhoan/overlight/cert/CertificateServiceTest.java) | 11 | 证书导入、订单恢复、退避、任务取消和旧证书保护。 |
| [DnsProviderTest](../src/test/java/com/suhoan/overlight/cert/dns/DnsProviderTest.java) 与 [SignedRequestsTest](../src/test/java/com/suhoan/overlight/cert/dns/SignedRequestsTest.java) | 17 | 三家服务商的模拟请求、固定签名样本、记录隔离与清理。 |
| [AdminServerTest](../src/test/java/com/suhoan/overlight/admin/AdminServerTest.java) 与 [StoreTest](../src/test/java/com/suhoan/overlight/StoreTest.java) | 7 | 初始化、会话、映射端口、域名变更、旧配置兼容、加密存储与主密钥遗失保护。 |
| [LoadTest](../src/test/java/com/suhoan/overlight/LoadTest.java) 与 [RecoveryTest](../src/test/java/com/suhoan/overlight/RecoveryTest.java) | 2 | 回环并发传输、工作进程异常退出后恢复。 |

*表 9　两个 DNS 套件分别为 15 项和 2 项，管理与存储分别为 5 项和 2 项，负载与恢复各 1 项。*

以下吞吐量、延迟和恢复时间取自 1.0.0 的本地实测，供复现实验时参考。

### 1 GiB 回环传输怎样测得

客户端、代理和 Vert.x 源站在同一 JVM 中运行，使用本机回环网络。32 次预热后，32 个并发任务各串行请求 2048 次。每次检查 HTTP 状态为 200、响应体恰为 16 KiB。共 65536 次响应，正文总量为 1 GiB。默认不传轮数参数时，每个任务只请求 32 次。

**该轮耗时 9.78 秒，约 6701 次请求/秒，正文吞吐量 104.7 MiB/s，P95 为 8.87 毫秒。** P95 表示约 95% 的请求在这个时间内完成。吞吐量按响应正文计算，不计协议头。测试 JVM 的堆使用量由 49.3 MiB 变为 86.8 MiB，其中也包含客户端和源站的开销。仅凭这两次采样无法判断长期内存趋势。

### 工作进程恢复怎样测得

`RecoveryTest` 直接运行编译后的类，[DistributionIT](../src/test/java/com/suhoan/overlight/DistributionIT.java) 将胖 JAR 复制到空目录运行。两次都在确认转发生效后强制结束工作进程，再检查新进程、原密码登录和规则恢复。从发出终止操作到原代理端口重新响应，前者耗时 **2178 毫秒**，后者耗时 **2217 毫秒**，均包含监护等待和新 JVM 启动。

### 哪些结论还需要现场验证

回环测试不覆盖公网、TLS、慢客户端、长时间运行和 TCP、UDP 容量上限。恢复测试未制造 JVM 原生崩溃或内存耗尽。ACME 和 DNS 使用[本地模拟 CA](../src/test/java/com/suhoan/overlight/cert/FakeAcme.java)、模拟接口与固定签名样本。真实签发、云账户权限、跨地区 DNS 传播、生产容量及 systemd 开机自启还需在目标环境验证。

## 12 从现象追到源码

遇到故障时，先区分失败发生在入口、路由、上游连接还是后台任务。管理页的“测试目标”从代理所在的主机发起。HTTP 和 TCP 会测试 TCP 连接，HTTPS 增加 TLS 握手与主机名校验，UDP 只做地址解析。重定向规则只探测完整地址的主机，本站路径只校验格式。任何一种成功都不能单独证明公网客户能访问业务。

### 常见现象与检查顺序

| 现象 | 优先检查 | 源码位置 |
| --- | --- | --- |
| 域名能握手，页面返回 421 | 对照 TLS 使用的 SNI 与实际 Host，查看前置网关是否改写了主机名。 | `WebListener.handle` |
| 测试目标成功，访问却返回 404 | 检查域名及路径回退顺序，再直接请求上游相同路径，区分代理未命中和应用自己的 404。 | `Table.lookup` |
| 访问意外跳转到别的地址 | 查看命中规则的目标类型是否为重定向。301 会被浏览器长期缓存，取消跳转后需要清除缓存或换用 302。 | `WebListener.redirect` |
| 规则已启用，重启后却未运行 | 检查实际端口占用、网卡地址、证书有效期与域名覆盖，查看该条规则的错误。 | `ProxyManager.restore` |
| 保存时提示端口冲突 | 对照协议、端口与监听范围。通配地址可能与指定网卡重叠，TCP 和 UDP 可以使用相同数字端口。 | `Binding.overlaps` |
| 续签失败，浏览器仍显示有效 | 分别看最近任务、当前证书到期时间与客户端实际收到的证书，再检查重试期限。 | `CertificateService.list` |
| UDP 测试成功，客户端收不到回复 | 用真实协议发包，核对防火墙、映射超时和上游回复的源地址、端口。 | `PortForwarder` |

*表 10　管理页仅保留本次运行最近 200 条事件。跨重启排查需另行保留进程输出和系统服务日志。*

### 按一次操作的执行顺序阅读

1. **跟踪一次请求。** 从 [WebListener.handle](../src/main/java/com/suhoan/overlight/proxy/WebListener.java) 找到读取快照的位置，再看 `Table.lookup` 和 `prepare`。对照 `routesByHostThenLongestPrefixAndReplacesUntrustedHeaders` 检查请求头和规则命中的断言。
2. **跟踪一次保存。** 从 [Management.execute](../src/main/java/com/suhoan/overlight/admin/Management.java) 进入 [ProxyManager.save](../src/main/java/com/suhoan/overlight/proxy/ProxyManager.java)，依次读 `changeRule`、`apply` 和 `stop`。对照 `rollsBackListenerWhenPersistenceFailsAndSupportsDefaultHttpClient`，查看写库失败后哪些端口还能使用。
3. **跟踪一次续签。** 从 [CertificateService.start](../src/main/java/com/suhoan/overlight/cert/CertificateService.java) 进入 [AcmeIssuer.issue](../src/main/java/com/suhoan/overlight/cert/AcmeIssuer.java)，看账户、订单与挑战进度何时保存，再沿 `CertificateHooks.install` 找到 TLS 切换和失败处理。
4. **跟踪一次恢复。** 从 [Launcher.supervise](../src/main/java/com/suhoan/overlight/Launcher.java) 观察退出码和退避，再读 [Main.run](../src/main/java/com/suhoan/overlight/Main.java) 的装配顺序。对照 `restartsAfterLosingWorkerAndRestoresRules`，区分重新启动 JVM、恢复监听和业务请求成功三个时点。
