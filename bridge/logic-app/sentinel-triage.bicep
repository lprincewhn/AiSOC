@description('Existing Sentinel Log Analytics workspace in this resource group.')
param workspaceName string

@description('Microsoft Sentinel API connection resource ID. Provision this connection before enabling the playbook.')
param sentinelConnectionId string = resourceId('Microsoft.Web/connections', 'aisoc-sentinel-triage-connection')

@description('Microsoft Entra tenant containing the Sentinel workspace.')
param sentinelTenantId string

@secure()
@description('HTTPS webhook URL. Its receiver must deduplicate the Idempotency-Key header.')
param webhookUrl string = ''

@allowed(['feishu'])
@description('Webhook message format. Only Feishu custom-bot webhooks are supported.')
param webhookType string = 'feishu'

@description('Name of the disabled playbook to provision.')
param playbookName string = 'aisoc-sentinel-triage'

@description('Opt in to creating the disabled automation rule after the Sentinel service principal has permission to run this playbook.')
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

// The notification reads only incidents with a newly added verdict label.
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
