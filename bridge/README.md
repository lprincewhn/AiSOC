# 站点侧桥接服务源码

`vm/` 保存了 AiSOC 测试 VM 上的 Python 脚本和 systemd 单元。归档时只有
`aisoc-logic-demo.timer` 处于启用状态。其他脚本用于已经结束的 Sentinel 合成演示，
写入截止时间均已过期。不要将它们作为 Kubernetes Job 启用，也不要重跑
`replay-loader.py`：其 `prepare` 模式会删除在线告警。私有的 `source_ids.json`、
事件导出、SQLite 状态、密码和 Logic App 回调 URL **均未纳入本仓库**。

`k8s/logic-demo.yaml` 只运行结果到 Logic App 的桥接服务。它是 VM 定时器的可选
**非生产就绪**替代方案；不要针对同一租户同时运行两者。VM 的默认配置仍使用
`docker exec` 和 `/etc/aisoc/logic-demo`，Kubernetes 则使用 `psql` 和持久化
SQLite 状态目录；两种方式执行相同的查询及投递代码。该 Job 只读取配置基线之后
默认合成测试租户中带有 `SVHWB1380-` 标记的结果。

应用清单之前：

1. 从仓库根目录执行 `docker build -f bridge/Dockerfile -t <your-image> .`
   构建并发布镜像；将 `REPLACE_WITH_BRIDGE_IMAGE` 替换为已发布的不可变镜像引用。
2. 在目标命名空间创建名为 `aisoc-logic-bridge-config` 的 Secret，包含文件键
   `baseline`（ISO 8601 时间戳）和 `callback-url`（HTTPS 回调地址）。另建
   `aisoc-logic-bridge-postgres` Secret，包含 `PGHOST`、`PGDATABASE`、`PGUSER`、
   `PGPASSWORD`，以及可选的 `PGPORT` 和 `PGSSLMODE`。数据库账号应只读，
   在支持的环境中要求 TLS。不要提交 Secret，也不要在命令参数或日志中暴露其值。
3. 提供支持 1 GiB ReadWriteOnce PVC 的 StorageClass。在关闭 VM 定时器并启动
   CronJob 前，将 VM 的 `delivered.sqlite` 迁移到该卷并核对文件权限；缺失此状态
   可能导致历史事件重复投递。确认集群可访问数据库和 Logic App 回调，但不要把
   PostgreSQL 暴露到公网。
4. 关闭 VM 定时器，再应用清单，并检查首个 Job 的日志和回执。本仓库不执行自动
   切换或部署。

Kubernetes 每分钟调度一次该 Job（VM 定时器每 30 秒运行一次）。SQLite 台账记录
已确认的投递，但在收到确认与写入台账之间崩溃仍可能造成重复。演示 Logic App
接收侧没有持久去重机制：这是至少一次投递，不是生产级严格恰好一次处理。

## 可选的 Sentinel 调查桥接服务

`sentinel.py`、`Sentinel.Dockerfile` 和 `k8s/sentinel.yaml` 定义了**独立、需显式启用**
的桥接服务，并非已过期的 SVHWB-1442 回放脚本的替代品。镜像内只运行一个轮询
进程：启动后立即检查一次，之后每分钟检查一次，不依赖 Kubernetes CronJob。
它筛选配置租户内、最近五分钟创建的 Sentinel Incident 所对应的已完成首次研判。
SQLite 中已有的未完成任务在时间窗口过后仍可继续处理，以便完成调查或重试部分
投递；没有任务记录的历史告警不会回填。代码中不固定清单、事件数量、工作区或
VM 身份。配置的租户是授权边界，不能当成可移除的样本筛选条件。

每轮最多处理一条告警：确认 Incident ID 和标题存在于目标工作区后，通过认证的
Agents API 启动深入调查；后续轮询查询运行状态，并向 Sentinel Incident 写入且
核验评论。评论包括模拟响应计划中的处置建议及遏制、根除、恢复步骤。写入评论后
才添加首次研判标签 `AiSOC-Triage-Verdict-<verdict>` 和有长度限制的类别、风险标签。
这些独立的 Sentinel 请求并非原子操作：标签更新失败时评论仍会保留，下次运行会
核验并复用评论的稳定 ID，再重试标签。评论注明 AiSOC 告警及调查运行、明确要求
人工复核；每个部分最多 10 步、每步最多 400 字符，完整计划仍保留在 AiSOC。
告警正文不会复制到评论或标签。桥接服务不修改 Sentinel 官方分类或状态，也不
执行响应操作。没有处置建议的运行（包括模型失败后的回退计划）会留待人工复核，
不会标记为已投递。调查建议可能包含敏感内容，仅可写入获准接收这些内容的工作区。

从仓库根目录执行 `docker build -f bridge/Sentinel.Dockerfile -t <your-image> .`，
发布不可变镜像摘要并替换 `k8s/sentinel.yaml` 中的占位符。Deployment 初始为
**零副本**。其 PVC 使用现有的 `svhwb1768-disk` StorageClass；目标集群使用其他
存储类时须修改该字段。扩容至一个副本前，在目标命名空间准备：

- Secret `aisoc-sentinel-bridge-credentials`，包含文件键 `sentinel.json`
  （`tenant`、`appId`、`password`、`subscriptionId`、`resourceGroup`、
  `workspaceName`）和 `agents-token`（Agents 服务令牌）。指定的 Sentinel
  服务主体需要目标工作区范围的写入权限；仅授予 Reader 不足够。不要提交凭据
  文件，也不要在参数或日志中暴露其内容。
- Secret `aisoc-sentinel-bridge-postgres`，包含 `PGHOST`、`PGDATABASE`、
  `PGUSER`、`PGPASSWORD`，以及可选的 `PGPORT`、`PGSSLMODE`；数据库用户
  只需对告警和调查台账表拥有只读权限。限制集群外对数据库及 Agents 的网络
  访问。在清单中设置 AiSOC 租户 UUID 和内部 Agents URL；跨信任边界时使用 TLS。
- 用于 `sentinel.sqlite` 的持久化 ReadWriteOnce 卷。须备份此卷，重新部署时
  不要删除：为避免网络请求结果不明确时重复启动调查，发送请求前就会记录启动
  状态。每个租户/工作区应独占一个卷，脚本会拒绝范围不匹配的状态库。桥接服务
  会原地升级旧版 `runs` 表，并将已投递的 Incident 补录到台账，不会启动第二次
  调查。启动时及此后每 24 小时，仅清理投递已超过七天且完全完成的运行记录；
  不删除 SQLite 文件、`absent` 表或未完成、启动结果不明确的记录。轮询失败
  会记录错误并在下次轮询重试；一次轮询超过一分钟也不会与下一次重叠。旧版
  已完成记录若缺少投递时间，则从首次升级时开始计算七天保留期。Incident 评论
  使用稳定 ID，在重试时核验；冲突评论会使投递停止并报错。

本服务**不会自动部署**。命名空间内可能仍有已暂停的旧版
`aisoc-sentinel-bridge` CronJob；应用同名 Deployment 不会移除它。从零扩容至
**恰好一个**副本前，确认旧 CronJob 仍暂停、备份并检查其 SQLite PVC，切换完成
后再退役 CronJob，避免并发写入。不要让两个实例共用状态卷。启用前核对工作区、
权限、租户、模型数据政策、费用，并用合成 Incident 验证。

Agents 的调查状态及结果端点依赖进程本地状态；桥接服务必须能访问保存该运行的
同一个稳定 Agents 进程，否则进程重启可能导致运行不可读取。此时以及启动结果
不明确时，服务会停止自动推进：应人工核对 AiSOC 台账与状态卷，不要重置 SQLite
记录或再次启动调查。调查失败同样会阻塞该记录，等待人工复核，不会静默重试。
在配置工作区内返回 404 的 Incident 会记入 `absent` 表，后续轮询不再重试；
若之后在该工作区创建了该 Incident，应先人工核对并处理 `absent` 表记录。
