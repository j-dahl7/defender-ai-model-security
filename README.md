# AI Model Security Lab — Defender for Cloud + Azure ML

Stand-alone companion lab for demonstrating Defender for Cloud AI model security. The original draft article is not currently published on the website, so this README is the source of truth for the lab.

This lab deploys an Azure Machine Learning workspace, uploads three deliberately crafted model artifacts by default (one clean, two risky), can optionally build a fourth PyTorch payload, and provides Sentinel analytics/workbook content plus a reusable GitHub Actions gate template.

## Verification status

**Last reviewed: 2026-07-10 — statically and locally verified; Azure scan not re-run.** Bicep and JSON structure, Bash syntax, Python compilation, fixture generation, workflow syntax, dependency resolution, and documentation/code references were checked. No subscription plan was enabled, no Azure resources were deployed, and no Defender cloud/model scan was executed during this review. AI model security is a preview feature, so live alert names, portal UX, plan pricing, and API extension names must be confirmed in the target tenant.

## What you'll demonstrate

| # | Attack | Payload | Expected Defender alert |
|---|---|---|---|
| 1 | Baseline — clean model | `clean_iris_rf.pkl` (sklearn RandomForest) | *no alert* |
| 2 | Pickle `__reduce__` RCE | `malicious_reduce.pkl` | `Ai.AIModelScan_MalwareDetected` (High) |
| 3 | Exposed synthetic secrets in pickled config | `secret_exposed_model.pkl` | Static scan finding; cloud alert behavior is tenant/preview dependent |
| 4 | Unsafe opcode in a PyTorch checkpoint (optional) | `unsafe_torchscript.pt` | Static scan finding; may surface under the unified malware alert |

## Repository layout

```
defender-ai-model-security/
├── infra/
│   ├── main.bicep              # AML workspace + KV + storage + App Insights
│   ├── sentinel-rules.bicep    # 3 analytics rules + workbook
│   └── workbook.json           # AI Model Security Dashboard
├── payloads/
│   ├── build_clean_model.py
│   ├── build_malicious_reduce.py
│   ├── build_secret_exposed.py
│   ├── build_unsafe_torchscript.py  (requires torch)
│   └── requirements.txt
├── ci/
│   └── github-actions-model-scan.yml  # PR gate — fails build on malicious models
├── scripts/
│   ├── deploy-lab.sh           # One-shot deploy (providers, RG, Defender plans, Bicep, payloads)
│   ├── defender-pricing-update.jq # Preserve/upsert Defender plan extensions
│   └── cleanup.sh              # Tear down RG + purge soft-deleted KV
└── README.md
```

## Prerequisites

- Disposable Azure subscription/resource group with **Contributor** on the lab resources. Enabling or changing Defender plans requires subscription-level **Owner** or equivalent `Microsoft.Security/pricings/write` permission.
- Azure CLI 2.60+ with the `ml` extension (`az extension add -n ml`).
- Python 3.11+.
- A Microsoft Sentinel–onboarded Log Analytics workspace (the analytics rules expect `SecurityAlert` to flow via the **Microsoft Defender for Cloud** data connector).
- For the CI gate template: connect the GitHub repository to Defender for Cloud, then configure the repository variable `DEFENDER_CLI_SHA256` with the reviewed SHA-256 of the official Linux x64 Defender CLI binary. The template does not request Azure OIDC or Azure credentials.

## Cost and safety checkpoint

The deployment creates billable AML, Storage, Key Vault, Application Insights, and Log Analytics usage. Defender CSPM and Defender for AI Services are subscription-level paid plans. AI model scanning itself has no additional charge during the current preview, but the Defender plan can incur charges and licensing can change.

The script now leaves subscription-level Defender plans unchanged unless you explicitly set `ENABLE_DEFENDER_PLANS=true`. When enabled, it reads the current plan resources and preserves their existing subplans, extensions, and extension properties while enabling CSPM, Defender for AI Services, and `AIModelScanner`. Review the [current Defender pricing](https://azure.microsoft.com/pricing/details/defender-for-cloud/) and use a disposable subscription before opting in. The AML workspace uses public network access because private-link workspaces/registries are not supported by the preview scanner.

Suspicious prompt evidence is separate and privacy-sensitive: relevant prompt/response snippets can appear with alerts. The script never turns it on unless you also set `ENABLE_PROMPT_EVIDENCE=true`; otherwise it preserves the subscription's existing prompt-evidence setting. The script does not alter the Purview prompt-sharing extension.

## Deploy

```bash
# 1. Sign in
az login
az account set --subscription <your-subscription-id>

# 2. Point the script at your Sentinel workspace
export SENTINEL_WS_ID="/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<law>"

# 3. Optional: explicitly approve subscription-level Defender plan changes
export ENABLE_DEFENDER_PLANS=true

# Optional and separate: consent to suspicious prompt/response alert evidence
export ENABLE_PROMPT_EVIDENCE=false

# 4. Deploy
./scripts/deploy-lab.sh

# 5. Deploy Sentinel rules against your Sentinel workspace
az deployment group create \
  --resource-group <sentinel-rg> \
  --template-file infra/sentinel-rules.bicep \
  --parameters workspaceName=<sentinel-law-name>
```

## What the deploy does, step by step

1. Registers `Microsoft.MachineLearningServices`, `Microsoft.Security`, `Microsoft.OperationalInsights`, and `Microsoft.Insights` providers.
2. Creates `ai-model-sec-lab-rg` in eastus2.
3. Leaves Defender subscription plans unchanged unless `ENABLE_DEFENDER_PLANS=true`; with explicit opt-in, enables Defender CSPM and Defender for AI Services and upserts `AIModelScanner` without deleting existing plan extensions. Prompt evidence changes only with the separate `ENABLE_PROMPT_EVIDENCE=true` consent flag.
4. Deploys an AML workspace, storage account, Key Vault, and workspace-based Application Insights via Bicep.
5. Builds the clean + malicious model artifacts in a local venv.
6. Registers each generated artifact as a custom model in the AML workspace. Set `BUILD_TORCH_PAYLOAD=true` to install the large CPU-only PyTorch dependency and include the optional `.pt` fixture.

## Trigger an immediate scan

Defender for AI Services scans registered models **once a week** by default. To get alerts faster:

**Defender for Cloud CLI** (suitable for CI/CD):
```bash
# Install
curl -sL https://aka.ms/defender-cli/install.sh | bash

# Scan a local model
defender scan model ./payloads/artifacts/malicious_reduce.pkl \
  --modelscanner-Output malicious_reduce.sarif
```

The SARIF file is consumable by GitHub code scanning, Azure DevOps, or any SARIF-aware quality gate.

## Expected alerts

The currently documented cloud alert for an uploaded model is shown in Defender for Cloud security alerts and, when exported through the appropriate connector, in Sentinel's `SecurityAlert` table:

- `Ai.AIModelScan_MalwareDetected` — **Malicious content detected in uploaded AI model** (High)

The CLI can report malware, unsafe-operator, and exposed-secret findings in SARIF. Do not assume that every SARIF category maps to a separate cloud security-alert identifier; the preview alert catalog currently documents the unified malware alert above.

## Sentinel analytics rules

Three scheduled rules deploy alongside the workbook:

| Rule | Frequency | Signal |
|------|-----------|--------|
| Malicious AI model uploaded | 5 min | Any `Ai.AIModelScan*` alert |
| Repeat model-scan alerts for one entity | 1 hour over 7 days | Same `CompromisedEntity` has 2+ model-scan alerts |
| AML model/deployment activity needs verdict review | 1 hour over 24h | AML model or endpoint write; manual correlation with scan findings required |

Each uses the `union isfuzzy=true` fallback pattern so the rules validate even before the first real alert arrives.

## GitHub Actions CI gate

`ci/github-actions-model-scan.yml` is a template and is deliberately not active in this repository: this lab generates intentionally malicious fixtures, so scanning its own payload directory as a merge gate would fail by design. Copy the file to `.github/workflows/model-scan.yml` in the repository that stores real candidate models. It:

1. Uses the repository's Defender for Cloud GitHub connector; it does not expose Azure credentials or request an OIDC token.
2. Downloads the official Defender for Cloud CLI and refuses to execute it unless its SHA-256 matches the reviewed `DEFENDER_CLI_SHA256` repository variable.
3. Runs `defender scan model` against every artifact, emitting SARIF.
4. Uploads SARIF to GitHub's Security tab.
5. Uses `--defender-break` and also inspects SARIF, failing the build if any artifact has a reported finding or the scanner fails to produce a result.

Before activating the template, download the official Linux x64 binary from `https://aka.ms/defender-cli_linux-x64`, review its publisher/version, calculate `sha256sum defender`, and store that 64-character digest as the repository variable. Updating the CLI is then an explicit review rather than an unreviewed moving download.

Fork pull requests are outside the configured repository connector trust boundary. The template fails them with instructions to have a maintainer reproduce the commit on a trusted repository branch before scanning; it never uses `pull_request_target` or passes Azure secrets to pull-request code.

## Cleanup

```bash
./scripts/cleanup.sh
```

This deletes the resource group asynchronously and purges matching soft-deleted lab Key Vaults so subsequent redeploys with the same name succeed. Subscription-level Defender plans stay unchanged during cleanup; if this lab enabled them, review and disable them manually only after confirming they are not protecting real workloads.

## Safety notes

- The malicious payloads drop a harmless sentinel file to `/tmp` on unpickle. They do **not** reach out to the network or execute anything destructive. Never deserialize them on a workstation; build and inspect them only in a disposable sandbox.
- The "exposed secret" payload uses format-valid but entirely **fake** credentials (the canonical `AKIAIOSFODNN7EXAMPLE` / `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY` used in AWS docs). Do not substitute real values.

## Related posts

- [AKS Runtime Security with Defender for Containers](https://nineliveszerotrust.com/blog/aks-runtime-security-defender/) — the same code-to-runtime story, applied to containers.
- [Secure Your Container Supply Chain](https://nineliveszerotrust.com/blog/container-sbom-signing-attestation/) — SBOM + signing + attestation.

## References

- [AI model security (Defender for Cloud docs)](https://learn.microsoft.com/azure/defender-for-cloud/ai-model-security)
- [Enable threat protection for AI services](https://learn.microsoft.com/azure/defender-for-cloud/ai-onboarding)
- [Defender for Cloud CLI — AI Model Scan](https://learn.microsoft.com/azure/defender-for-cloud/defender-cli-syntax#ai-model-scan)
- [Alerts for AI services](https://learn.microsoft.com/azure/defender-for-cloud/alerts-ai-workloads)
