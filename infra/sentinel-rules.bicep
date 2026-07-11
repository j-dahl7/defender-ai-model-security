// Sentinel analytics rules + workbook for AI Model Security lab.
// Deploy against the Sentinel-enabled workspace (not the AML workspace).
//
// Fuzzy-union pattern: each rule tolerates a zero-row SecurityAlert table so
// rule validation passes before the first real Defender alert arrives.

targetScope = 'resourceGroup'

@description('Name of the Log Analytics / Sentinel workspace.')
param workspaceName string

@description('Azure region for the workspace (used only for resource IDs).')
param location string = resourceGroup().location

// ---------- Analytics rules ----------

resource workspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspaceName
}

resource rule_malicious_model 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  scope: workspace
  name: guid(workspace.id, 'rule-malicious-model-upload')
  kind: 'Scheduled'
  properties: {
    displayName: 'AI Model Security - Malicious AI model uploaded'
    description: 'Fires when Defender for AI Services flags an AI model in Azure Machine Learning as containing embedded malware, unsafe operators, or exposed secrets. Pickle (.pkl), TorchScript (.pt), and ONNX models are all in scope.'
    severity: 'High'
    enabled: true
    query: '''
union isfuzzy=true
  (datatable(TimeGenerated:datetime, AlertName:string, AlertSeverity:string, ProductName:string, Entities:string, AlertLink:string, CompromisedEntity:string)[]),
  (SecurityAlert
    | where ProductName =~ "Microsoft Defender for Cloud"
    | where AlertName startswith "Ai.AIModelScan"
  )
| project TimeGenerated, AlertName, AlertSeverity, CompromisedEntity, Entities, AlertLink
'''
    queryFrequency: 'PT5M'
    queryPeriod: 'PT1H'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionEnabled: false
    suppressionDuration: 'PT5H'
    tactics: [
      'InitialAccess'
      'Execution'
      'Persistence'
    ]
    techniques: [
      'T1195'  // Supply Chain Compromise
      'T1059'  // Command and Scripting Interpreter
    ]
    incidentConfiguration: {
      createIncident: true
      groupingConfiguration: {
        enabled: true
        reopenClosedIncident: false
        lookbackDuration: 'PT5H'
        matchingMethod: 'Selected'
        groupByEntities: []
        groupByAlertDetails: [
          'DisplayName'
        ]
        groupByCustomDetails: []
      }
    }
  }
}

resource rule_repeat_uploader 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  scope: workspace
  name: guid(workspace.id, 'rule-repeat-risky-uploader')
  kind: 'Scheduled'
  properties: {
    displayName: 'AI Model Security - Repeat model-scan alerts for one entity'
    description: 'Identifies CompromisedEntity values associated with two or more Defender AI model-scan alerts in seven days. CompromisedEntity is alert metadata and must be validated before treating it as the model uploader identity.'
    severity: 'High'
    enabled: true
    query: '''
let lookback = 7d;
union isfuzzy=true
  (datatable(TimeGenerated:datetime, AlertName:string, AlertSeverity:string, ProductName:string, Entities:string, CompromisedEntity:string)[]),
  (SecurityAlert
    | where TimeGenerated > ago(lookback)
    | where ProductName =~ "Microsoft Defender for Cloud"
    | where AlertName startswith "Ai.AIModelScan"
  )
| extend actor = tostring(CompromisedEntity)
| where isnotempty(actor)
| summarize AlertCount = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Alerts = make_set(AlertName, 20) by actor
| where AlertCount >= 2
| project TimeGenerated = LastSeen, actor, AlertCount, FirstSeen, LastSeen, Alerts
'''
    queryFrequency: 'PT1H'
    queryPeriod: 'P7D'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionEnabled: false
    suppressionDuration: 'PT5H'
    tactics: [
      'Persistence'
    ]
    techniques: [
      'T1078'  // Valid Accounts
    ]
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

resource rule_unscanned_deployment 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  scope: workspace
  name: guid(workspace.id, 'rule-unscanned-deployment')
  kind: 'Scheduled'
  properties: {
    displayName: 'AI Model Security - AML model or endpoint deployment needs verdict review'
    description: 'Surfaces successful AML model and endpoint deployment writes for manual correlation with Defender model-scan findings. This activity-only query does not prove that a deployment occurred before or without a scan verdict.'
    severity: 'Low'
    enabled: true
    query: '''
let lookback = 24h;
union isfuzzy=true
  (datatable(TimeGenerated:datetime, OperationName:string, ResourceId:string, Caller:string, ResultType:string)[]),
  (AzureActivity
    | where TimeGenerated > ago(lookback)
    | where ResourceProvider =~ "Microsoft.MachineLearningServices"
    | where OperationNameValue has_any ("MODELS/WRITE", "ONLINEENDPOINTS/DEPLOYMENTS/WRITE", "BATCHENDPOINTS/DEPLOYMENTS/WRITE")
    | where ActivityStatusValue =~ "Success"
  )
| summarize Deployments = make_set(OperationName, 10), Caller = any(Caller), LastActivity = max(TimeGenerated) by ResourceId
| extend TimeGenerated = LastActivity
| project TimeGenerated, ResourceId, Caller, Deployments
'''
    queryFrequency: 'PT1H'
    queryPeriod: 'P1D'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionEnabled: false
    suppressionDuration: 'PT5H'
    tactics: [
      'InitialAccess'
      'DefenseEvasion'
    ]
    techniques: [
      'T1195'
    ]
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

// ---------- Workbook ----------

var workbookContent = loadTextContent('./workbook.json')

resource workbook 'Microsoft.Insights/workbooks@2022-04-01' = {
  name: guid(workspace.id, 'wb-ai-model-security')
  location: location
  kind: 'shared'
  properties: {
    displayName: 'AI Model Security Dashboard'
    serializedData: workbookContent
    sourceId: workspace.id
    category: 'sentinel'
    version: '1.0'
  }
}

output ruleIds array = [
  rule_malicious_model.id
  rule_repeat_uploader.id
  rule_unscanned_deployment.id
]
output workbookId string = workbook.id
