// Sentinel AML activity-audit rules and workbook for the AI Model Security lab.
// Defender AI model scan results are recommendations/findings, not a documented
// SecurityAlert family. These rules intentionally make no scan-verdict claim.

targetScope = 'resourceGroup'

@description('Name of the Log Analytics workspace onboarded to Sentinel.')
param workspaceName string

@description('Azure region of the Sentinel workspace.')
param location string = resourceGroup().location

@description('Immutable provenance marker recorded on every shared resource.')
param ownerMarker string

@description('Deterministic resource name for the AML model-write audit rule.')
param modelWriteRuleName string

@description('Deterministic resource name for the repeated AML writes rule.')
param repeatedWritesRuleName string

@description('Deterministic resource name for the deployment-review rule.')
param deploymentReviewRuleName string

@description('Deterministic resource name for the workbook.')
param workbookName string

@description('Deploy or update the lab-owned AML model-write audit rule.')
param deployModelWriteRule bool = true

@description('Deploy or update the lab-owned repeated-writes rule.')
param deployRepeatedWritesRule bool = true

@description('Deploy or update the lab-owned deployment-review rule.')
param deployDeploymentReviewRule bool = true

@description('Deploy or update the lab-owned workbook.')
param deployWorkbook bool = true

@description('Enable the audit rules. Off by default to avoid creating incidents for expected lab activity.')
param enableAuditRules bool = false

resource workspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspaceName
}

resource modelWriteRule 'Microsoft.SecurityInsights/alertRules@2024-03-01' = if (deployModelWriteRule) {
  scope: workspace
  name: modelWriteRuleName
  kind: 'Scheduled'
  properties: {
    displayName: 'AI Model Security - AML model registration or update observed'
    description: 'Audits successful Azure Machine Learning model write operations from AzureActivity. It does not contain or infer a Defender model-scan verdict. Disabled by default. Owner: ${ownerMarker}.'
    severity: 'Low'
    enabled: enableAuditRules
    query: '''
union isfuzzy=true
  (datatable(TimeGenerated:datetime, OperationNameValue:string, ResourceProviderValue:string, ResourceId:string, Caller:string, ActivityStatusValue:string, CorrelationId:string)[]),
  (AzureActivity
    | where ResourceProviderValue =~ "Microsoft.MachineLearningServices"
    | where OperationNameValue endswith "/MODELS/WRITE"
    | where ActivityStatusValue =~ "Success"
  )
| project TimeGenerated, Caller, ResourceId, OperationNameValue, ActivityStatusValue, CorrelationId
'''
    queryFrequency: 'PT5M'
    queryPeriod: 'PT1H'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionEnabled: false
    suppressionDuration: 'PT5H'
    incidentConfiguration: {
      createIncident: true
      groupingConfiguration: {
        enabled: false
        reopenClosedIncident: false
        lookbackDuration: 'PT5H'
        matchingMethod: 'AllEntities'
        groupByEntities: []
        groupByAlertDetails: []
        groupByCustomDetails: []
      }
    }
  }
}

resource repeatedWritesRule 'Microsoft.SecurityInsights/alertRules@2024-03-01' = if (deployRepeatedWritesRule) {
  scope: workspace
  name: repeatedWritesRuleName
  kind: 'Scheduled'
  properties: {
    displayName: 'AI Model Security - Repeated AML model or deployment writes by same caller'
    description: 'Audits a provider-supplied Caller value associated with two or more successful AML model or endpoint-deployment writes in seven days. It does not identify malicious behavior or a scan result. Disabled by default. Owner: ${ownerMarker}.'
    severity: 'Medium'
    enabled: enableAuditRules
    query: '''
let lookback = 7d;
union isfuzzy=true
  (datatable(TimeGenerated:datetime, OperationNameValue:string, ResourceProviderValue:string, ResourceId:string, Caller:string, ActivityStatusValue:string)[]),
  (AzureActivity
    | where TimeGenerated > ago(lookback)
    | where ResourceProviderValue =~ "Microsoft.MachineLearningServices"
    | where OperationNameValue endswith "/MODELS/WRITE"
        or OperationNameValue endswith "/ONLINEENDPOINTS/DEPLOYMENTS/WRITE"
        or OperationNameValue endswith "/BATCHENDPOINTS/DEPLOYMENTS/WRITE"
    | where ActivityStatusValue =~ "Success"
  )
| extend CallerIdentity = tostring(Caller)
| where isnotempty(CallerIdentity)
| summarize WriteEvents = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Operations = make_set(OperationNameValue, 10), Resources = make_set(ResourceId, 20) by CallerIdentity
| where WriteEvents >= 2
| project TimeGenerated = LastSeen, CallerIdentity, WriteEvents, FirstSeen, LastSeen, Operations, Resources
'''
    queryFrequency: 'PT1H'
    queryPeriod: 'P7D'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionEnabled: false
    suppressionDuration: 'PT5H'
    incidentConfiguration: {
      createIncident: true
      groupingConfiguration: {
        enabled: false
        reopenClosedIncident: false
        lookbackDuration: 'PT5H'
        matchingMethod: 'AllEntities'
        groupByEntities: []
        groupByAlertDetails: []
        groupByCustomDetails: []
      }
    }
  }
}

resource deploymentReviewRule 'Microsoft.SecurityInsights/alertRules@2024-03-01' = if (deployDeploymentReviewRule) {
  scope: workspace
  name: deploymentReviewRuleName
  kind: 'Scheduled'
  properties: {
    displayName: 'AI Model Security - AML endpoint deployment write requires scan verification'
    description: 'Audits successful AML online or batch endpoint-deployment writes for manual scan-status verification. AzureActivity does not contain model-scan verdicts, so this rule does not claim a scan was absent or incomplete. Disabled by default. Owner: ${ownerMarker}.'
    severity: 'Medium'
    enabled: enableAuditRules
    query: '''
let lookback = 24h;
union isfuzzy=true
  (datatable(TimeGenerated:datetime, OperationNameValue:string, ResourceProviderValue:string, ResourceId:string, Caller:string, ActivityStatusValue:string)[]),
  (AzureActivity
    | where TimeGenerated > ago(lookback)
    | where ResourceProviderValue =~ "Microsoft.MachineLearningServices"
    | where OperationNameValue endswith "/ONLINEENDPOINTS/DEPLOYMENTS/WRITE"
        or OperationNameValue endswith "/BATCHENDPOINTS/DEPLOYMENTS/WRITE"
    | where ActivityStatusValue =~ "Success"
  )
| summarize Operations = make_set(OperationNameValue, 10), Caller = any(Caller), LastActivity = max(TimeGenerated) by ResourceId
| project TimeGenerated = LastActivity, ResourceId, Caller, Operations
'''
    queryFrequency: 'PT1H'
    queryPeriod: 'P1D'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionEnabled: false
    suppressionDuration: 'PT5H'
    incidentConfiguration: {
      createIncident: true
      groupingConfiguration: {
        enabled: false
        reopenClosedIncident: false
        lookbackDuration: 'PT5H'
        matchingMethod: 'AllEntities'
        groupByEntities: []
        groupByAlertDetails: []
        groupByCustomDetails: []
      }
    }
  }
}

var workbookContent = loadTextContent('./workbook.json')

resource workbook 'Microsoft.Insights/workbooks@2022-04-01' = if (deployWorkbook) {
  name: workbookName
  location: location
  kind: 'shared'
  tags: {
    lab: 'defender-ai-model-security'
    provenance: ownerMarker
  }
  properties: {
    displayName: 'AI Model Security - AML Activity Audit Dashboard'
    description: 'AzureActivity audit context for AML model and endpoint-deployment writes; contains no Defender model-scan verdicts.'
    serializedData: workbookContent
    sourceId: workspace.id
    category: 'sentinel'
    version: '1.0'
  }
}

output ruleIds array = [
  extensionResourceId(workspace.id, 'Microsoft.SecurityInsights/alertRules', modelWriteRuleName)
  extensionResourceId(workspace.id, 'Microsoft.SecurityInsights/alertRules', repeatedWritesRuleName)
  extensionResourceId(workspace.id, 'Microsoft.SecurityInsights/alertRules', deploymentReviewRuleName)
]
output workbookId string = resourceId('Microsoft.Insights/workbooks', workbookName)
