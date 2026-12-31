# 可选的 Sentinel 判定通知工作流

`sentinel-triage.bicep` 会在现有 Sentinel 工作区所在资源组中创建一个**禁用**的
Consumption Logic App，并可选择创建一条**禁用**的 Sentinel 自动化规则。
`workflow.json` 是工作流定义。部署模板不会修改 `bridge/k8s/sentinel.yaml`
中的调查桥接服务；重复部署会更新同名 Logic App 及可选规则。

首次部署且保持**禁用**时，连接 ID 可保留默认资源引用，webhook URL
可留空；未创建的连接和空 URL 不能用于实际运行。启用前必须创建并授权
指定连接、设置 webhook 参数。
`deployAutomationRule` 默认为 `false`；核实 Sentinel 服务主体已获得此工作流
所在资源组的 Automation Contributor 权限后，才可通过
`deployAutomationRule=true` 创建**禁用**的规则。切勿启用尚未配置完成的工作流。

显式启用后，Sentinel 的 Incident 更新规则调用 Incident 触发器。工作流拒绝
目标工作区以外的 Incident，并通过 Azure Resource Manager 读取当前 Incident，
而非信任可能过期的触发器快照。仅当 Incident 恰好具有
`AiSOC-Triage-Verdict-needs_review` 或 `AiSOC-Triage-Verdict-true_positive`
中的一个标签时，才向配置的 webhook 转发；`Idempotency-Key` 根据 Incident ID
和标签生成稳定值。`webhookType` 是 Logic App 工作流参数（Consumption 模式中
相当于环境设置），目前仅支持 `feishu`。消息采用飞书自定义机器人
`msg_type=text` / `content.text` 格式。告警标题和检测说明来自当前 Sentinel
Incident，判定来自 Sentinel 标签。

模拟响应计划取自唯一一条 Bridge 写入的 Sentinel Incident 评论，其正文以
`AiSOC deep investigation proposed response` 开头。评论缺失、存在多条匹配
评论或评论列表分页时，工作流会失败，不发送不完整或错误关联的建议。工作流
**不会访问 AiSOC API**。若 Incident 不包含经核实的主机/IP、置信度和 AI 摘要，
消息会注明未提供，不会推测这些值。建议正文最多截取 2,500 字符，完整计划应
查看 Sentinel 评论。不会将示例中的 HIDS 专属说明、文件哈希或处置动作写死。
通知可能含敏感告警信息，启用规则前须确认接收方有权查看。

该工作流替代了旧版组合工作流：**Sentinel 已关闭 Incident 的分类不再同步至
AiSOC**。如仍需状态同步，应在另一个获明确授权的集成中实现。自动化规则只匹配
标签新增；如果一个 Incident 已有转发标签，后续新增无关标签也可能再次投递。
接收侧**必须**按稳定的 `Idempotency-Key` 去重并按至少一次投递处理。存在多个
合格判定标签时，工作流会停止投递；重试前应清除过时的判定标签。工作流不修改
Sentinel、不更改 AiSOC 状态，也不执行响应动作。

Webhook 动作会遮蔽 URL 和请求正文，但会在 Logic App 运行历史中显示 HTTP
响应，便于同时核对 HTTP 状态和接收方业务码。仅可配置响应中不含密钥或敏感
数据的接收方：有权限查看运行历史的人能看到**完整响应**。需要再次遮蔽时，
在 `Post_webhook.runtimeConfiguration.secureData.properties` 中加入 `outputs`
并重新部署。HTTP 请求成功不代表聊天消息已送达。飞书响应 `code != 0` 或没有
`code` 时运行失败；群消息是否实际送达还应查接收侧记录。飞书不保证按
`Idempotency-Key` 请求头去重，重复的 Sentinel 更新可能再次发送消息。

部署前准备现有 Sentinel 连接器的连接资源 ID、Microsoft Entra 租户 ID、
工作区名称，以及作为**安全参数**提供的获准使用的 HTTPS webhook URL。
不要把 webhook URL 提交到仓库、写入命令行参数或日志。连接器身份和工作流
的系统分配身份分别需要目标工作区的 Sentinel Reader 权限；Sentinel 服务
身份需要工作流资源组的 Automation Contributor 权限，才能执行规则。限制
webhook 接收方的访问范围，确认其有权接收这些有限的 Incident 信息，并在启用
资源前评估 Logic App 执行及 HTTP 投递费用。在目标工作区验证一个合成
Incident 正例和一个负例。先启用工作流，再启用规则；停止时先停规则。
仓库中的模板变更本身不会执行部署或 webhook 投递。

已发布的 2016 版工作流 JSON Schema 尚未列出 HTTP 认证所用的
`ManagedServiceIdentity`，但当前 Azure Logic Apps 文档支持此选项。
Bicep 编译不能代替 Azure 中禁用状态的部署验证，也不能代替启用规则前的合成
Incident 验证。

配置缺失参数时，在**仓库外**准备只有所有者可读的 ARM 参数文件
（`chmod 600`），格式如下。应填入实际工作区、租户与获准使用的 HTTPS
飞书自定义机器人地址：

```json
{
  "workspaceName": { "value": "YOUR_SENTINEL_WORKSPACE" },
  "sentinelTenantId": { "value": "YOUR_ENTRA_TENANT_UUID" },
  "webhookUrl": { "value": "YOUR_HTTPS_FEISHU_CUSTOM_BOT_URL" },
  "webhookType": { "value": "feishu" }
}
```

在目标资源组有权限且 Azure CLI 已认证的环境下，从文件提供参数，避免在命令
行暴露密钥：

```bash
az deployment group create --subscription YOUR_SUBSCRIPTION_UUID \
  --resource-group YOUR_RESOURCE_GROUP \
  --name aisoc-sentinel-triage-config \
  --template-file bridge/logic-app/sentinel-triage.bicep \
  --parameters @/private/path/triage.parameters.json
```

只有在该 Entra 租户中核实 Azure Security Insights 服务主体对象 ID，并授予其
工作流资源组的 `Microsoft Sentinel Automation Contributor` 角色后，才能
在参数文件中增加 `"deployAutomationRule": {"value": true}` 并再次部署。
重复部署同一模板可保持资源定义一致，但会把工作流重新设为 `Disabled`；
完成获准的合成端到端验证后，才可启用工作流和规则。本地参数文件中的 URL
仍以明文保存在该机器上；配置更持久且获批准的密钥存储后，应移除本地文件。
