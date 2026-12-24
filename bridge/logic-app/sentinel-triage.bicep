@description('Existing Sentinel Log Analytics workspace in this resource group.')
param workspaceName string

@description('Microsoft Sentinel API connection resource ID, authorized to read this workspace.')
param sentinelConnectionId string

@description('Microsoft Entra tenant containing the Sentinel workspace.')
param sentinelTenantId string

@description('HTTPS base URL of the AiSOC API, without a trailing slash.')
param aisocApiBaseUrl string

@secure()
@description('AiSOC API key with alerts:read and alerts:write on the intended tenant.')
param aisocApiKey string

@secure()
@description('HTTPS webhook URL. Its receiver must deduplicate the Idempotency-Key header.')
param webhookUrl string

@description('Name of the disabled playbook to provision.')
param playbookName string = 'aisoc-sentinel-triage'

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
      aisocApiBaseUrl: {
        value: aisocApiBaseUrl
      }
      aisocApiKey: {
        value: aisocApiKey
      }
      webhookUrl: {
        value: webhookUrl
      }
    }
  }
}

// Sentinel's automation-rule schema cannot filter classification changes or
// distinguish a particular newly added label. Inspect all updates in the playbook.
resource automationRule 'Microsoft.SecurityInsights/automationRules@2024-09-01' = {
  name: guid(workspace.id, playbookName)
  scope: workspace
  properties: {
    displayName: 'AiSOC Sentinel verdict forwarding and classification sync'
    order: 100
    triggeringLogic: {
      isEnabled: false
      triggersOn: 'Incidents'
      triggersWhen: 'Updated'
      conditions: []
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
