# 检索层边界（v1.1 现行）

## 已验证成立（回归测试锁定）
- 词面重叠联想：「我能吃**花生**酱吗」→ 命中「**花生**过敏史」（CJK bigram 重叠）
- 弱域联想（路线2）：「宫保鸡丁能吃吗」零 bigram 重叠 → 经单字域桥+关键重要性地板命中过敏记忆（importance≥850 才享地板，琐碎记忆永不搭乘）
- 语义联想（路线1）：pluggable semantic scorer 以 max(lexical, semantic) 融合，abstain 回退纯词面；生产形态为 env 配置的 OpenAI 兼容 embedding endpoint（THP_MEMORY_EMBED_URL/KEY/MODEL）
- 检索路径诚实（§5 裁决）：注入块头部 `[memory recall path: ...]` provenance——semantic/lexical_fallback/lexical_only+degraded 原因，弱模型永远知道回忆质量状态
- 时间/重要性排序：久远高重要度不被近期琐碎淹没
- 重启+跨设备形状：记忆全在持久层，fresh bank 实例召回无损；X25519 key-wrap 跨设备闭环
- 遗忘后完美 token 匹配零召回（含 projection 级联）

## 剩余诚实边界
- embedding 条目向量 v1 逐次拉取（每注入调用一次 HTTP 批量嵌入），缓存为 v1.2 项
- 类别级宽放的误报预算无自适应调节——critical 记忆密度高时注入噪声线性增长，预算控制（全局 top-K 占比上限）待立项
- 单字桥依赖写入时 trigger tags 质量（MCP 工具描述已引导）；无 embedding 时「宫保鸡丁」级命中仍需要领域标签在场
