# 同频 Clean 1.3.1 · ChatGPT 私有只读接入

阶段四交付，基线 a4a714730258773ea466fb2fffb09ca63b7af180。代码已在本地实现，默认关闭。没有推送、部署或更改 Render。本文中的私有 URL 只有在代码上线并正确启用后才可用。原有教程中将房间凭证发到聊天的做法不适用于本连接。

## 1　授权方式与限制

同一 Node.js 进程挂载独立的 /mcp/private。采用官方 MCP SDK 的授权、PKCE 校验、令牌及撤销处理器，配合本地单房主授权页。ChatGPT 使用预注册的 OAuth 客户端，服务端通过独立高熵口令验证房主。无需外部身份服务，不支持多租户或按 ChatGPT 账号识别用户。谁掌握房主口令，谁就能批准读取。只能由房主在自己的 ChatGPT 连接上使用，禁止共享口令、发布到共享工作区给多人使用或批准别人发来的授权链接。

- 固定一个房间、一个 OAuth 客户端和一个有效授权。凭证绑定由服务器配置决定。授权时只允许 playback:read。无控制、建房、写笔记或搜索播放权限。
- Authorization Code + PKCE S256。确认页有效 5 分钟，单次授权码有效 60 秒。访问令牌 10 分钟，刷新轮换最久 7 天，刷新时旧访问令牌立即失效。重复使用旧刷新令牌会撤销整组授权。新授权换取令牌后替代旧授权。
- 只在内存保留授权记录与令牌摘要。服务重启、重新部署或实例休眠后进程重建需要重新授权。只支持单实例、单进程，禁止横向扩容或集群轮转。发布切换期间应等旧实例退出再授权。
- 旧 /mcp 及 REST 仍按原设计工作。持有旧房间密钥仍能控制播放器。新路由不会把 OAuth 令牌当作旧密钥。不要在 ChatGPT 同时安装旧连接。
- 私有工具 get_room 仅接受 {} 或省略 arguments。返回 status、ageMs、playback。ready 表示最近快照，stale 表示至少 15 秒未收到上报，no_data 表示无快照，waiting_player 表示无可用播放器，unknown 表示时间不可用。只有 ready 返回曲目、播放状态、播放器、进度和当前及下一句歌词。不确定时不能据此判定手机关机。

## 2　构建与本地验收

使用 Node 22，在仓库根目录执行以下命令。依赖与锁文件沿用原版本。

~~~sh
cd services/server
npm ci --no-audit --no-fund
npm test
~~~

npm test 先编译，再运行 13 组隔离测试和 4 个原有测试。测试在本机回环地址、临时目录和合成凭证下执行，无需修改配置。T11 故意提供无效配置，会看到一行 Private MCP disabled 提示。单独启动使用 npm run build 和 npm start。服务不主动读取 .env 文件，需由宿主注入环境变量。生产必须使用 HTTPS，浏览器授权依赖 Secure Cookie，不能用普通 HTTP 地址代替公网回调。

## 3　环境变量清单

| 变量 | 建议设置 | 说明 |
|---|---|---|
| PRIVATE_MCP_ENABLED | true | 只有精确的 true 才启用，缺省关闭 |
| PUBLIC_BASE_URL | https://tongpin-clean-public-beta-l7db.onrender.com | HTTPS 来源，无尾斜杠或路径。用自定义域名时所有地址必须一起替换 |
| OAUTH_CLIENT_ID | tongpin-chatgpt | 预注册 ID。仅英数字、下划线、连字符，6–100 位 |
| OAUTH_REDIRECT_URI | https://chatgpt.com/connector_platform_oauth_redirect | RFC 9207 稳定回调。必须与管理页逐字一致 |
| OAUTH_CLIENT_SECRET_FILE | /etc/secrets/client-secret | OAuth 客户端私密配置，与 ChatGPT 管理页的 Client Secret 相同 |
| OWNER_KEY_SHA256_FILE | /etc/secrets/owner-sha256 | 仅存独立房主口令的 SHA-256 小写十六进制摘要，64 位 |
| BOUND_ROOM_CODE_FILE | /etc/secrets/room-code | 手机已创建房间的 6 位大写房间码 |
| BOUND_ROOM_SECRET_FILE | /etc/secrets/room-secret | 对应 1.3.1 的 32 位房间密钥，只放服务端 |
| DATA_FILE | 保持原服务已核实的持久化文件路径 | 不要直接覆盖为一个空文件或 /tmp 路径 |
| PORT | 使用 Render 注入值 | 本地默认 3000 |

四个 _FILE 选项可改用同名去掉 _FILE 的私密环境变量。二选一，不能同时设置。每个文件仅一行裸值，不带变量名或引号。客户端 Secret 和房主口令分别独立生成，均为 43–128 个 Base64URL 字符。禁止把房间密钥、OAuth Client Secret 或日常登录密码用作房主授权口令。示例配置不含实际凭证。

### 准备独立口令

在受信电脑的 services/server 内运行下面的命令，替换为仓库外尚不存在、仅自己可访问的绝对目录。不要在 CI、Render 构建或共享电脑上运行。脚本拒绝覆盖现有目录，不往终端输出秘密值。

~~~sh
node scripts/create-private-keys.mjs "<仓库外新建私密目录的绝对路径>"
~~~

- owner-key.local 是房主口令原文。仅保存到私人密码管理器，授权时在同频域名页面输入，**不上传到 Render 或 ChatGPT**。
- owner-sha256 是服务端使用的摘要。client-secret 是 OAuth 客户端密钥，只在 Render 和 ChatGPT 的专用安全配置栏使用。不要贴到聊天、截图、工单或构建参数中。
- Windows 需自行确认目录 ACL，仅本机受信用户可读。妥善保管新文件，避免云同步。房间码和密钥用原房间已有值，不由脚本生成。

## 4　Render 部署步骤（待单独批准）

1. **先保护旧房间。** 在控制台核对服务 tongpin-clean-public-beta 的 DATA_FILE 路径和磁盘挂载，勿打印文件内容。原系统默认 ./data/rooms.json，Docker 工作目录为 /app，仓库根 render.yaml 另有 /tmp 示例，不能据此断言线上路径。Render 文件系统默认临时，只有持久盘挂载点内的文件能跨部署保留。如果数据还在临时目录，先由授权管理员以受控方式备份、验证可恢复，再安排迁移。挂盘本身也可能触发重启，备份必须在任何配置变更之前完成。无法确认可恢复时停止发布。不要把生产房间文件放到 Git、聊天或测试环境。
2. 旧 RoomStore 将房间密钥写入原数据文件，本次没有迁移文件格式或增加应用层静态加密。为磁盘、备份和 Render Secret Files 设置最小访问权限。Render Secret Files 在运行时为明文文件。禁用记录请求体、Authorization、Cookie、响应头 Location、原始查询串及环境变量的代理、追踪和调试配置。
3. 在有写权限的代码库从基线新建评审分支。应用补丁或使用源码包，二者择一。私有分支如需使用 fork，应确认仓库许可和访问权限。先运行 npm test。检查 Render 自动部署及 CI，获得上线批准前不要推送到触发发布的分支。原服务所用公共仓库不一定有写权限。
4. 发布时复用现有 Docker Web Service，根目录 services/server，Dockerfile 位于该目录，健康检查 GET /health，单实例。保持原数据文件路径。不要按仓库根 render.yaml 另建一个空实例。若原仓库不可写，需先规划可维护的 Git 来源并确认原服务的数据迁移与域名。
5. 在 Environment → Secret Files 按表添加四个文件，Environment Variables 中设置其他变量和文件路径。有仅保存选项时先保存不部署。不要在未上线新版本前改动生产变量。配置不完整时新路由关闭，旧 /health 仍可正常返回，不能仅依靠健康检查验收。
6. 批准后选择包含改动的指定提交进行部署。核对 /health、旧五工具、新发现文档和未授权 401。首先使用隔离测试房间或专用测试环境完成 ChatGPT 验收；不要在真实房间发播放指令。测试授权与生产授权分开。
7. 回退先在 /oauth/manage 撤销，设置 PRIVATE_MCP_ENABLED=false 并重启，确认新入口不再可用。必要时回滚原提交，保留原 DATA_FILE。重新部署前仍要核对备份。原 Android 不需要更新。

## 5　网页端 ChatGPT 配置

以下以已知 Render 域名为例，尚未在线验证。

| 配置项 | 地址或值 |
|---|---|
| MCP Server URL | https://tongpin-clean-public-beta-l7db.onrender.com/mcp/private |
| OAuth 发行方及 PUBLIC_BASE_URL | https://tongpin-clean-public-beta-l7db.onrender.com |
| 受保护资源发现 | https://tongpin-clean-public-beta-l7db.onrender.com/.well-known/oauth-protected-resource/mcp/private |
| OAuth 发现 | https://tongpin-clean-public-beta-l7db.onrender.com/.well-known/oauth-authorization-server |
| 授权端点 | https://tongpin-clean-public-beta-l7db.onrender.com/authorize |
| 令牌端点 | https://tongpin-clean-public-beta-l7db.onrender.com/token |
| 令牌撤销 | https://tongpin-clean-public-beta-l7db.onrender.com/revoke |
| 房主撤销页 | https://tongpin-clean-public-beta-l7db.onrender.com/oauth/manage |
| ChatGPT 回调 | https://chatgpt.com/connector_platform_oauth_redirect |

1. 用有创建自定义 MCP 权限的账户进入 ChatGPT 网页端 Plugins，点击加号 → Add custom MCP server。账户或工作区没有入口时先确认管理员权限与套餐。不要发布给工作区成员。
2. 名称建议“同频 Clean · 私人只读”。选择 Server URL，填写表中带 /mcp/private 的完整 URL，禁止追加房间码、密钥或访问令牌。
3. 选择 OAuth，使用预定义客户端凭据。Client ID 与 OAUTH_CLIENT_ID 一致，Client Secret 使用 client-secret 文件内容。不要选匿名、混合、动态注册或 CIMD。服务通过元数据自动发现端点，客户端认证支持 client_secret_post 和 client_secret_basic。权限只选 playback:read。客户端应发送 resource 为完整 MCP 地址，并使用 PKCE S256。
4. 核对回调。当前实现声明 RFC 9207 并在成功和错误重定向中带 iss，预期为稳定回调。以 ChatGPT 管理页为准。若显示 https://chatgpt.com/connector/oauth/{callback_id}，使用页面提供的完整实际地址更新 OAUTH_REDIRECT_URI 后再授权。禁止通配符或填字面占位符。若界面与预期不同，停止排查配置，不退回旧 /mcp。
5. 阅读权限提示后创建并安装到自己的连接。仅在本人刚发起的连接流程中，确认浏览器地址为自己的 HTTPS 同频域名，使用 owner-key.local 原文批准。此处不要填写房间密钥、客户端 Secret 或其摘要。
6. 返回后核对工具只有 get_room，无参数且声明只读。若看到五个工具，通常是地址或旧连接选错，停止调用。会话里输入 @ 选择该连接，询问“读取我当前的播放状态，若数据过期只提示同步中断”。比对测试手机的曲目、进度和歌词。不能以一次正常握手替代整链路验收。
7. 任何时候可访问房主撤销页，用独立口令撤销所有授权与未完成的确认，再在 ChatGPT 断开连接。OAuth 客户端也可用已认证的 POST /revoke 撤销当前访问或刷新令牌。复验旧访问令牌应获 401，刷新也应失败。丢失口令时关闭新入口、轮换口令摘要、重启并重新授权。

### 排查

- GET /mcp/private 返回 405 属于预期。若 POST 404，检查开关、配置和部署提交。401 通常需要重新登录，403 检查来源与读授权。
- ROOM_UNAVAILABLE 表示房间绑定不可用，或数据未通过安全校验。仅在服务器侧检查凭证来源和文件持久化，不把密钥贴给 ChatGPT。
- stale 是上报超时推断。恢复手机同步后再次读取，服务端不会主动催报或控制播放器。

依据：[OpenAI OAuth 与回调规则](https://developers.openai.com/plugins/build/auth)、[ChatGPT 自定义 MCP 连接](https://developers.openai.com/api/docs/guides/custom-mcp-server)、[工作区权限](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)、[Render 持久化磁盘](https://render.com/docs/disks)、[Docker 运行时 Secret Files](https://render.com/docs/docker-secrets)、[指定提交部署](https://render.com/docs/deploys)。
