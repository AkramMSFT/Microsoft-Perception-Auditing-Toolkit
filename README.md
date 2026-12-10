# Microsoft Perception Auditing Toolkit

Collects the audit and logging evidence for Microsoft Perception agents and sessions into one evidence pack: who started each session, what the agents did, which tools and MCP servers they called, what they read through Microsoft Graph, which policies they changed, how they signed in, what was set up, and the work behind Perception consumption.

The tool is read-only. It changes nothing in the tenant.

## Contents

- [Features](#features)
- [Console](#console)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Permissions](#permissions)
- [The evidence pack](#the-evidence-pack)
- [Consumption and cost](#consumption-and-cost)
- [How it works](#how-it-works)
- [Parameter reference](#parameter-reference)
- [Limitations](#limitations)
- [Troubleshooting](#troubleshooting)
- [Disclaimer](#disclaimer)

## Features

| Mode | What it collects |
|---|---|
| `-Collect` | For the last 1 to 30 days: the Perception agents with their identities, risk indicators, owners, and sponsors; every session with who started it, its agents, tool, MCP, skill, and model calls; each tool call with its input; Graph requests and sign-ins by the agents; Conditional Access, directory, PIM, and Intune changes made by agents; agent setup and role changes from the audit log (up to 180 days); who set up Perception billing or changed Azure budgets; Perception API and MCP clients; and consumption per day and agent |
| `-Session <id>` | One session: its record, inputs, agent runs, and output files; its timeline across observability records, tool runs, Graph requests, and sign-ins; the tools it used; the policy changes agents made while it ran; and with `-Transcript`, every agent message, tool request with its arguments, and tool output, with the session summary |
| `-SignIn` | Signs in once with every permission the tool uses, for later runs to reuse |
| `-Gui` | Opens the desktop console; `Start-Console.cmd` does this from the extracted folder |

Every source that cannot be read (a missing permission, a workspace table that is not connected, a session older than Advanced Hunting keeps) is recorded in the pack with the reason, and the other sources still run.

## Console

Double-click `Start-Console.cmd` in the extracted folder. It unblocks the downloaded files, checks for PowerShell 7, and opens the console; arguments such as `-TenantId <tenant>` or `-DeviceCode` are passed on. The console signs in asking only for `ThreatHunting.Read.All`; whatever else has been consented for the sign-in is used where a page needs it, and the Coverage page shows what is available.

| Page | What it shows | What you can do |
|---|---|---|
| Home | Sessions and how many a person started, the people who ran agents, model and tool calls with failures, agents with active risk indicators, MCP and API clients, playbooks with the sessions that ran them (select the card to load them), and changes made by agents, then the work per agent | Select a card to open the page behind it; choose the period at the top |
| Sessions | Every session in the period: start, minutes, who started it, and after Load playbooks the playbook it ran, how it was started, its status and its named inputs (such as the threat intelligence article), agents, tool, MCP, skill and model calls, failures, output messages | Search every column, filter by how it was started, export, open a session, or open it in Defender |
| Session window | Summary (the session's numbers, and its record and agent runs when `Perception.Read.All` is consented), Timeline (every observability record, tool run with its input, Graph request and sign-in, filterable by source), Tools, Transcript (every agent message, tool request with its arguments, and tool output, with the selected message in full below; choose Approvals for each approval request with the reply, the decision, and the user id of the person who gave it) | Open in Defender, export the timeline or transcript, filter the transcript by message type and hide usage markers, save the session's evidence pack (with the transcript once it has been loaded) |
| Agents | Each Perception agent from the Agent 365 registry: coverage, active risk indicators, platform, lifecycle, agent user, events and tool calls in 30 days, and every field of the selected agent | Search, export, jump to the agent's activity or sessions |
| Playbooks | Every Perception playbook with its agents and inputs, and how many sessions in the period ran it, started by a person or automatically; read from the Perception MCP server after a browser sign-in | Load playbooks, search, its sessions, open in Defender, export |
| Activity | One view at a time: risk indicators per agent with their evidence, all tool calls per agent from the Agent 365 observability records, what each agent worked on (incidents, alerts, articles, devices, files, IP addresses, users, emails) with their names, failed tool calls with the Graph object each was about, objects each agent touched through Microsoft Graph with their name and real type and whether each request worked, Defender data tool calls with their inputs (last 2 days at most), Defender data tools per agent, actions beyond tools, Microsoft Graph requests, sign-ins, Perception API calls, MCP and API clients | Choose the view and an agent, search, export; on All tool calls per agent, double-click a row (or Calls...) for each call with its session, and open the session from there |
| Changes | Whether each agent only read or also changed something, the actions agents submitted or decided and the Web App Pen Test plans they recorded as approved, with who decided them and whether they changed Azure, changes made by agents in Entra, Conditional Access, PIM and Intune, Conditional Access policies agents created, changed or deleted, agent setup and role changes, and who set up the Perception pay-as-you-go entitlement or changed Azure budgets | Choose the view and an agent, search, export |
| Coverage | Each permission and whether it is consented, whether Agent 365 records, tool runs, Graph requests and sign-ins arrive, whether the workspace tables are connected, whether the sessions and Entra APIs answer, and what no API exposes | Refresh |

Session inputs that hold sign-in details or request headers (the Web App Pen Test Agent's `authentication` and `customHeader`), and any input value that reads like a credential, are shown and saved as `[masked]`. On the objects view, names the Defender exposure graph does not have are read from Microsoft Graph when you can read the directory; the NameSource column says which. Select a column header to sort by it, and select it again to reverse the order. Numbers sort by value and blanks stay last; the sort holds while you search, change the agent or refresh, and an export keeps the order shown.

Every action and piece of work is written to `%LOCALAPPDATA%\Perception-Audit-Console\logs\console-<date>.log` (labels, counts and errors, no tenant data beyond them); an action that fails says why in a message box. Queries run in the background, so the window keeps working and each card or grid fills in when its query returns. **Save evidence pack...** at the top builds the same pack as `-Collect` for the chosen period, and the session window's button the same as `-Session`; both ask where to save it. Times are UTC.

## Requirements

- PowerShell 7 (`winget install Microsoft.PowerShell`). The console needs Windows; `-Collect` and `-Session` run anywhere PowerShell 7 does.
- The `Microsoft.Graph.Authentication` module. The tool installs version 2.39.0 for the current user when it is missing.
- A user with Defender Advanced Hunting access, and for the other sources the roles under [Permissions](#permissions).
- No app registration. The tool signs in as you through Microsoft Graph Command Line Tools, as Agent 365 Bulk Actions does.

## Quick start

Download the ZIP of `main`, extract it, and in that folder:

```powershell
# Sign in once (a window, or a device code where no window can be shown)
pwsh -File .\Perception-Audit-Console.ps1 -SignIn -TenantId <tenant id or domain>

# The last 7 days, with each session's output files, as a ZIP
pwsh -File .\Perception-Audit-Console.ps1 -Collect -Days 7 -DownloadOutputs -Zip -TenantId <tenant id or domain>

# One session: the id in the portal address /perception/session/<id>
pwsh -File .\Perception-Audit-Console.ps1 -Session <session id> -TenantId <tenant id or domain>
```

Packs are written under `%LOCALAPPDATA%\Perception-Audit-Console\packs` unless `-OutDir` is given. A pack holds tenant data: keep it where your evidence handling rules allow.

Once a day the tool asks GitHub whether a newer copy exists and prints a notice when one does. It sends nothing about the tenant. `PERCEPTION_AUDIT_NO_UPDATE_CHECK=1` turns the check off.

## Permissions

Delegated Microsoft Graph permissions, requested only for the sources a run needs:

| Permission | Used for |
|---|---|
| `ThreatHunting.Read.All` | Every Advanced Hunting query |
| `Perception.Read.All` | Sessions, inputs, agent runs, outputs, agent outcomes |
| `Application.Read.All`, `User.Read.All` | Agent identities, agent users, owners, sponsors |
| `AuditLog.Read.All` | Entra sign-ins and directory audits |
| `AuditLogsQuery.Read.All` | The Purview audit search |

The session transcript comes from the Perception MCP server, which takes a token for a different resource: `Perception.Operate.All` on the Security Copilot API (`https://api.securitycopilot.microsoft.com`). The tool gets it with a second sign-in in the browser, through Microsoft Graph Command Line Tools or your own app registration (`-ClientId`). Whether this permission needs administrator approval depends on the tenant's consent policy; where it does and none has been given, the transcript is reported as not available and everything else still runs. The tool calls only the MCP server's read tools; starting or stopping a session is refused in the code.

Each Graph permission needs administrator consent once for Microsoft Graph Command Line Tools (or for your own app registration with `-ClientId`). When sign-in is refused because `Perception.Read.All` or `AuditLogsQuery.Read.All` is not consented, the tool signs in again without it and records the sources that need it as skipped. `-Skip Sessions` and `-Skip Audit` leave them out from the start.

The signed-in user also needs: Defender hunting access; Perception access to the agents (Security Reader); an audit role such as Audit Reader for the audit search; and Reports Reader or Security Reader for Entra logs. Queries marked as needing workspace tables (`AuditLogs`, `IntuneAuditLogs`, `MicrosoftGraphActivityLogs`) need those logs sent to the Microsoft Sentinel workspace connected to Defender.

## The evidence pack

| File | Content |
|---|---|
| `manifest.json` | Tool version, mode, account and tenant, parameters, every source with what was asked, row count, status (`ok`, `failed`, `skipped`, `partial`, `estimate`), duration and error, the SHA-256 of every file, and what no API exposes |
| `_summary.csv` | The sources table from the manifest |
| `hunting-<query>.csv` | One file per Advanced Hunting query, named after the query in `queries/` |
| `perception-sessions.csv`, `perception-agent-runs.csv`, `perception-session-outputs.csv` | Sessions from the Graph sessions API (`perception-session.csv` in session mode) |
| `session-outputs/<session id>/` | Output files, with `-DownloadOutputs` or in session mode |
| `entra-identities.csv`, `entra-signins.csv`, `entra-directory-audits.csv` | Entra records for each agent |
| `audit-setup-records.csv`, `audit-tool-runs.csv` | Purview audit records |
| `consumption-agent-outcomes.csv` | Agent outcomes per day, priced with `-RateCard` |
| `perception-transcript.csv`, `session-summary.md` | With `-Transcript`: every message of every agent run (time, agent, role, type, tool, content), and the session summary |
| `perception-approvals.csv` | With `-Transcript`: each approval request an agent made (time, agent, request, full text), the decision in the reply, when it was given, and the user id of the person who gave it |

Times are ISO 8601 UTC. Cells that start with `=`, `+`, `-`, or `@` are written with a leading apostrophe so they cannot run as formulas in Excel. To show a pack has not changed, compare each file's SHA-256 with the manifest.

## Consumption and cost

Perception is billed by agent outcome: an alert triaged, an investigation, a detection report, a threat intelligence report, a posture assessment, or a reconnaissance run. No public API returns the spend; the **Cost & usage** page in the Defender portal is the record of actual cost and needs Security Administrator.

The pack measures what drives it:

- `hunting-perception-consumption.csv`: per day and agent, sessions, invocations, model calls, tool and MCP tool calls, output messages, failures, and active minutes.
- `consumption-agent-outcomes.csv`: succeeded runs of the outcome agents per day, one outcome each. Microsoft's own outcome count is on the Cost & usage page.
- `-RateCard <file>`: your price per outcome, from the Perception cost estimator or your agreement, adds an estimated cost per row. Start from `rate-card.example.json`. The tool holds no prices of its own.

## How it works

| API | Used for |
|---|---|
| Graph `POST /v1.0/security/runHuntingQuery` | The queries in `queries/`, always with a 30-day timespan so lookups see the whole retention; each query's `window` sets the period of its results |
| Graph beta `/security/agenticSecurity/sessions` | Sessions, inputs, agent runs, outputs and their content. Without a date filter the API returns only sessions updated in the last 7 days, so the period is read in windows of at most 7 days by creation date |
| Graph beta `/servicePrincipals`, `/users` | Agent identities, agent users, owners, sponsors |
| Graph beta `/auditLogs/signIns`, v1.0 `/auditLogs/directoryAudits` | Sign-ins and changes for each agent |
| Graph `POST /v1.0/security/auditLog/queries` | Agent setup, trigger and role records, and optionally tool runs, up to 180 days |
| Perception MCP server `https://perception.microsoft.com/mcp` | The session transcript (`list_agent_runs`, `get_agent_run_messages`) and summary (`get_session_summary`); read tools only |
| GitHub `api.github.com` | Whether this copy is the latest, at most once a day |

The queries in `queries/` are a copy of `queries/10-perception` in the AI-Agent-Security-Hunting library, which the Perception auditing and logging guide documents. `tools/Sync-Queries.ps1 -Library <path> -Check` reports any difference.

## Parameter reference

| Parameter | Mode | Meaning |
|---|---|---|
| `-Collect` | | Collect a period (default mode) |
| `-Session <id>` | | Collect one session |
| `-SignIn` | | Sign in once with every permission |
| `-Days <1-30>` | Collect | Period for hunting, sessions, and Entra logs (default 7) |
| `-AuditDays <1-180>` | Collect | Period for the audit search (default `-Days`) |
| `-AgentName <name>` | Collect | One agent, by its registry name |
| `-Skip <sources>` | Collect | Any of `Hunting`, `Sessions`, `Identities`, `SignIns`, `DirectoryAudits`, `Audit`, comma-separated |
| `-IncludeToolRunsFromAudit` | Collect | Add the agents' tool runs from the audit log, for periods older than 30 days |
| `-DownloadOutputs` | Collect | Save every session's output files |
| `-MaxSessions`, `-MaxSignInsPerAgent` | Collect | Caps (500 and 2000) |
| `-RateCard <file>` | Collect | Price per agent outcome for an estimated cost |
| `-NoOutputs` | Session | Do not save the session's output files |
| `-Transcript` | Session | Add the transcript and summary from the Perception MCP server (a browser sign-in) |
| `-OutDir <folder>`, `-Zip` | Collect, Session | Where the pack goes, and whether to zip it |
| `-Gui` | | Open the desktop console (Windows, single-threaded apartment; `Start-Console.cmd` starts it that way) |
| `-TenantId`, `-ClientId`, `-DeviceCode` | All | Tenant, your own app registration, and device code sign-in. `PERCEPTION_AUDIT_TENANT_ID` and `PERCEPTION_AUDIT_CLIENT_ID` set the first two for every run |

## Limitations

- Not collected, because no API exposes them: the Insights dashboards; changes to playbook automation rules; budgets set on the Cost & usage page (the Perception billing entitlement and Azure Cost Management budgets are collected); and an audit record of calls to the Perception MCP server tools. Agent messages, tool arguments and outputs come only from the MCP transcript, not from any audit log.
- The transcript reflects what the MCP server returns at collection time; it is not an immutable audit record. Collect it with the rest of the pack when a session matters.
- The sessions API is in beta and delegated only.
- Advanced Hunting keeps 30 days. Use `-AuditDays` with `-IncludeToolRunsFromAudit` for older tool runs, or extend table retention in Microsoft Sentinel.
- Sessions older than 30 days get their session record and outputs, but no timeline.
- In a tenant where Perception was just set up, IdentityInfo can take up to a day to list the agent users. Until then the tool finds them from their sign-ins, so an agent that has not run yet shows no agent user, and the audit search for tool runs is skipped when no agent user is known.
- Setting up the agents may leave only Entra records (agent identity, agent user, sponsor) and Defender role assignments; agent management records (`CopilotAgentManagement`) can be missing or arrive later.
- The audit search runs in Purview and usually takes several minutes; the tool waits up to 30 minutes for each search, so a pack with `-IncludeToolRunsFromAudit` can take most of an hour.
- Some records name an agent by its internal name (`Global.Microsoft.Defender.TriageAgent`); the tool shows the agent's usual name instead. A tenant can list two agents with the same name, such as the Security Copilot Triage Agent and the Perception Triage Agent; the Platform column tells them apart.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Sign-in window closes as cancelled | The sign-in asked for administrator approval, or the window was closed. Run with `-DeviceCode`, or `-Skip Sessions` when `Perception.Read.All` is not consented |
| `The code expired before it was used` | Enter the device code within about two minutes; the reason Entra gave is shown in brackets |
| Every source returns 0 rows | The run signed in to another tenant (the tenant of the saved sign-in). Pass `-TenantId` |
| Moving to another tenant asks for a new sign-in | The saved sign-in belongs to one tenant. With `-TenantId` for another tenant, the tool keeps the saved sign-in beside it under its tenant id (`~/.mg/mg.authrecord.<tenant id>.json`) and puts it back when you return to that tenant, so each tenant asks for a sign-in only the first time |
| `Perception: sessions` refused with "does not have access to the selected workspace" | The account has no Perception access in that tenant |
| A hunting source says a table is not available | Send that log to the Microsoft Sentinel workspace connected to Defender |
| Agents show "Registry entry with no agent user matched by name" | The agent has not run yet, or Perception was set up within the last day and IdentityInfo does not list its agent user. Run the agent once, or check again the next day |

## Disclaimer

Provided as is, without warranty. Perception and several of the APIs it reads are in preview or beta and can change. See [LICENSE](LICENSE).
