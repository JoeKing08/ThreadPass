# ThreadPass 记忆库

**细致的持久化长期记忆**——为任意能力的模型提供 detail×long-term 乘积同时成立的持久化记忆。建立在多态一致性架构（Poly-Consistency Architecture, PCA）通用分布式内核之上，纯 Node.js（`>= 22.18.0`）零第三方运行时依赖，跨平台（Windows / macOS / Linux）。

## 产品形态：黑板协作模型

多 agent 协作的唯一协调介质是**共享记忆库**——agent 之间不传消息、不搬信封，协作语义全部通过读写记忆完成（charter §12）。

- **细致**：存储层永不有损，压缩是可逆投影非破坏
- **长期**：存储只增不减，双时态（记录时间/有效时间）一等公民
- **被动注入**：记忆在模型看到输入前已在场——不依赖模型"想到要查"，弱模型同等受益
- **信任分层**：scan-time 密码学推导——owner_self / owner_delegated / device_verified / unverified，关键地板（850+）只信 YES/NO 逐字确认或硬件物理触摸
- **低侵入**：MCP server + 宿主 hook 两行配置，零抓包零进程侵入

## 快速开始

```bash
npm install
npm run build
npm test
```

1. **MCP server 接入**（写入+召回）：客户端配置指向 `dist/src/memory/mcp-server.js`
2. **被动注入**（宿主 hook）：UserPromptSubmit 钩子指向 `dist/src/memory/inject-shim.js`
3. **会话末提炼**（可选）：Stop 钩子指向 `dist/src/memory/distill-shim.js`
4. **设备委托**（每台机器一次）：`node dist/src/memory/delegate-init.js --home ~/.thp-memory --days 90`
5. **多机同步**：`node dist/src/memory/memory-sync.js device|pin|export|import`

完整使用文档：`docs/memory-bank-usage.md`。架构纲领：`docs/threadpass-architecture-baseline.md`（§11 记忆库、§12 黑板协作转型与 Core 永冻教义）。

## 三层结构

- `src/core/` — **PCA Pure Core（永冻层）**：通用分布式一致性内核——不可变账本、证书即提交、CALM 投影、fencing、信任证据。永不为应用层修改（charter §12.3）
- `src/profile/` — **可插拔 Profile 层（应用适配层）**：local-offline / online-consensus / shared-log-cloud-object / low-latency-directory 四套引擎实现
- `src/memory/` — **记忆库应用层**：MCP server、注入/提炼 shim、信任推导、检索、硬件仪式、同步 CLI
- `test/fixtures/harness/` — 测试驱动 harness（原应用壳工作流逻辑，仅作 core/profile 测试负载形状，非产品面）

## 环境要求

- Node.js `>= 22.18.0`（CI 覆盖 22.x/24.x/26.x × 三平台）
- 运行时依赖：`0`
