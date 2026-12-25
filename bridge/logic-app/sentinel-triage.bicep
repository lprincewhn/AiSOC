@description('本资源组中现有的 Sentinel Log Analytics 工作区。')
param workspaceName string

@description('Microsoft Sentinel API 连接的资源 ID。启用工作流前须创建此连接。')
param sentinelConnectionId string = resourceId('Microsoft.Web/connections', 'aisoc-sentinel-triage-connection')

@description('Sentinel 工作区所属的 Microsoft Entra 租户。')
param sentinelTenantId string

@secure()
@description('HTTPS webhook URL。接收方须按 Idempotency-Key 请求头去重。')
param webhookUrl string = ''

@allowed(['feishu'])
@description('Webhook 消息格式。目前仅支持飞书自定义机器人 webhook。')
param webhookType string = 'feishu'

@description('要创建的禁用状态工作流名称。')
param playbookName string = 'aisoc-sentinel-triage'

@description('Sentinel 服务主体获得执行此工作流的权限后，选择创建禁用状态的自动化规则。')
param deployAutomationRule bool = false

resource workspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspaceName
}

resource playbook 'Microsoft.Logic/workflows@2019-05-01' = {
  name: playbookName
  location: resourceGroup().location
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    state: 'Disabled'
    definition: loadJsonContent('./workflow.json')
    parameters: {
      '$connections': {
        value: {
          azuresentinel: {
            connectionId: sentinelConnectionId
            connectionName: last(split(sentinelConnectionId, '/'))
            id: subscriptionResourceId('Microsoft.Web/locations/managedApis', resourceGroup().location, 'azuresentinel')
          }
        }
      }
      workspaceArmId: {
        value: workspace.id
      }
      webhookUrl: {
        value: webhookUrl
      }
      webhookType: {
        value: webhookType
      }
    }
  }
}

// 通知规则仅在 Incident 新增标签时触发。
resource automationRule 'Microsoft.SecurityInsights/automationRules@2024-09-01' = if (deployAutomationRule) {
  name: guid(workspace.id, playbookName)
  scope: workspace
  properties: {
    displayName: 'AiSOC Sentinel verdict forwarding'
    order: 100
    triggeringLogic: {
      isEnabled: false
      triggersOn: 'Incidents'
      triggersWhen: 'Updated'
      conditions: [
        {
          conditionType: 'PropertyArrayChanged'
          conditionProperties: {
            arrayType: 'Labels'
            changeType: 'Added'
          }
        }
      ]
    }
    actions: [
      {
        order: 1
        actionType: 'RunPlaybook'
        actionConfiguration: {
          logicAppResourceId: playbook.id
          tenantId: sentinelTenantId
        }
      }
    ]
  }
}
