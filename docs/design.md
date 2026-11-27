# Perception Audit Console: design

Status: draft for review, 2026-11-26.

## Purpose

One place to answer, for any Microsoft Perception session or agent: who started it, what the agents did, what they read and changed, what they said, and what evidence exists. Today that answer is spread over the Perception portal, the Graph sessions API, Agent 365 observability records, tool run audit records, Graph request logs, Entra sign-in and audit logs, Intune audit logs, DSPM, and the Perception MCP server. The console collects them, joins them by session, agent, and time, and exports one evidence pack.

Audience: SOC leads, security auditors, and compliance teams who review Perception use. Not the team that runs Agent 365 Bulk Actions; the two tools stay separate.

## Principles

| Principle | Meaning |
|---|---|
| Read-only | The console reads and exports. It does not start, steer, approve, or stop sessions, and changes nothing in the tenant. |
| Session first | Every view can be narrowed to one session, and every record shows the session it belongs to, or how it was tied to it (session id, or agent and time window). |
| Say where it came from | Every row carries its source, and every view says which sources were unavailable and why. A missing source never fails the whole view. |
| Honest coverage | Data that exists only in the portal (Insights dashboards, approval history in the session chat) is listed as a known gap, not implied. |
| Local by default | Transcripts and exports stay on the machine under `%LOCALAPPDATA%\Perception-Audit-Console`. Nothing about the tenant leaves it except calls to Microsoft services. |

## Shape, following Agent 365 Bulk Actions

| Element | Choice |
|---|---|
| Runtime | PowerShell 7, one script `Perception-Audit-Console.ps1` |
| Modes | Command line for scheduled and scripted use (`-Collect`, `-Session <id>`, `-Export`), and `-Gui` for the desktop console |
| Console | WPF from XAML in the script, same layout and theme as Bulk Actions: left navigation, one page at a time, top bar with the signed-in account and scope |
| Launcher | `Start-Console.cmd`: unblocks the extracted files, checks for PowerShell 7, starts `-Gui` |
| Distribution | Download the ZIP of `main`; a once-a-day check against GitHub says when a newer copy exists and sends nothing about the tenant |
| Sign-in | Microsoft sign-in window first, device code as the fallback, saved sign-in reused; `-TenantId`, `-ClientId`, and environment variables for an app registration of your own |
| Exports | CSV and JSON, cells starting with `=`, `+`, `-`, or `@` written safe for Excel; evidence pack as a folder or ZIP with a manifest |
| Logs | Each collection writes a run log with sources, row counts, errors, and timings |
| Quality | Pester tests and PSScriptAnalyzer in CI on every pull request; no tenant data in the repository |

Theme tokens, as in Bulk Actions: canvas `#F3F4F6`, surface white, ink `#1F2937`, muted `#6B7280`, lines `#E5E7EB`, accent `#0F6CBD`, good `#107C41`, danger `#C42B1C`, Segoe UI 13, 6 px corners, segmented tabs, a funnel filter on every grid column.

## Pages

| Page | What it shows | Main sources |
|---|---|---|
| Home | Sessions per day, share started by a person, agents active, failed tool calls, sessions waiting for input, MCP client sign-ins, agents with risk indicators, policy changes by agents, and which sources are available | All, summarised |
| Sessions | Every session in the window: started, last activity, starter or "agent-to-agent", agents, playbook, status, tool, MCP, skill, model and output counts, failures | Sessions API, `perception-sessions` |
| Session (detail) | Tabs: **Summary** (initiator, inputs, agent runs, status, outputs), **Timeline** (one ordered trail), **Transcript** (agent messages, tool requests and outputs, approvals), **Tools** (per tool and MCP server), **Changes** (Entra, Conditional Access, PIM, Intune in the window), **Outputs** (files, saved on request) | Sessions API, `perception-session-trail`, `perception-session-tools`, MCP server, `perception-agent-policy-changes` |
| Agents | Each Perception agent: registry record, risk indicators, agent identity, agent user, blueprint, owners, sponsors, last activity, sign-in summary, setup and role changes | `perception-agent-inventory`, `perception-agent-signins`, `perception-agent-setup-and-role-changes`, Graph identities |
| Activity | All tool calls per agent, what each agent worked on, failed tool calls, objects each agent touched, Defender data tool calls with inputs, actions beyond tools, Graph requests by agents, Perception API calls, MCP client sign-ins | the matching queries |
| Changes | Conditional Access, directory, PIM, and Intune changes by agents, and agent setup changes | `perception-agent-conditional-access-changes`, `perception-agent-policy-changes`, `perception-agent-setup-and-role-changes` |
| Hunting | The Perception query library: pick, edit, run, export, or copy and open Advanced hunting | `queries/` |
| Coverage | A live check of every source: permission held, table present (`AuditLogs`, `IntuneAuditLogs`, `MicrosoftGraphActivityLogs`), MCP reachable, retention in hunting; plus the known gaps | Each source probed |

Evidence pack, from Sessions or Session: the session summary and outputs, the timeline, the transcript when available, the tool and change tables, and `manifest.json` listing every source, its query or endpoint, the time window, row count, and any error.

## Data sources and permissions

| Source | Access | Permission | Status |
|---|---|---|---|
| Advanced Hunting (all `perception-*` queries) | Graph `POST /security/runHuntingQuery` | `ThreatHunting.Read.All` | Working, queries validated live |
| Sessions, inputs, agent runs, outputs (beta) | Graph `/beta/security/agenticSecurity/sessions...` | `Perception.Read.All`, delegated | Working delegated in the collector; app-only listed on method pages, not confirmed |
| Session transcript and summary | Perception MCP server `https://perception.microsoft.com/mcp` (`list_agent_runs`, `get_agent_run_messages`, `get_session_summary`) | `Perception.Operate.All` on the Security Copilot API, delegated | Endpoint and scope confirmed; content not yet tested |
| Audit beyond 30 days | Graph `/security/auditLog/queries` | `AuditLogsQuery.Read.All` and an audit role | Working in the pack scripts |
| Agent identities, owners, sponsors | Graph Entra endpoints | `Application.Read.All`, `User.Read.All` | Working |
| Sign-ins and directory audits | Graph `/auditLogs/signIns`, `/auditLogs/directoryAudits` | `AuditLog.Read.All` | Working |

Like Agent 365 Bulk Actions, the console needs no app registration: the user signs in through Microsoft Graph Command Line Tools and every call runs with that user's own rights. An app registration of the customer's own stays optional (`-ClientId`). The one open point is the transcript: the MCP server takes a token for the Security Copilot API, not Microsoft Graph, and the Graph sign-in produces Graph tokens only. Phase 3 first tests whether that token can be had without an app registration; only if it cannot does the transcript need one with delegated `Perception.Operate.All`. Either way the console works without the transcript and shows the Transcript tab as unavailable with the reason.

## Relationship to Agent365-Hunting

The guide and the query library stay in Agent365-Hunting. The console bundles a copy of `queries/10-perception` and a CI check fails when the copy differs from the library's `main`, so the guide, the queries, and the console cannot drift apart. Once the console covers everything `pack/Export-PerceptionAudit.ps1` does, the guide points to the console and the pack script is retired.

## Phases

| Phase | Scope | Done when |
|---|---|---|
| 0. Prerequisites | Confirm the signed-in user's consent covers the Graph scopes; test a Security Copilot API token and MCP `get_agent_run_messages` on a live session; test app-only Graph sessions | Each test recorded with its result |
| 1. Collector | Command-line `-Collect` and `-Session` with the evidence pack and manifest, replacing the pack collector | Pester tests pass; a run against the lab tenant produces a complete pack |
| 2. Console core | Launcher, sign-in, update check, Home, Sessions, Session Summary, Timeline and Tools, Coverage, evidence packs from the window; queries run on background threads with the signed-in user's token | Opens from the ZIP on a clean machine |
| 3. Transcript | MCP client (JSON-RPC over HTTP and event streams, paging, read tools only), browser sign-in for the Security Copilot API through Microsoft Graph Command Line Tools, Transcript tab, `-Transcript` in the pack | Transcript of a live session read: 3,072 messages, every tool request named, summary saved |
| 4. Remaining pages | Agents (registry, risk, details, links to activity and sessions), Activity and Changes (one view per query, agent filter, cached until refresh), Hunting (every bundled query, editable, run, export, copy to Defender) | Every query in the library reachable from the console |
| 5. Watch | Scheduled `-Collect` and a waiting-for-input check that writes a file or event a SIEM can pick up | Runs unattended with the chosen sign-in |

## Out of scope

Starting, approving, or stopping sessions; changing agents, playbooks, automation rules, or budgets; Agent 365 bulk actions; non-Perception agents.

## Decisions needed

| Decision | Options |
|---|---|
| Name and repository | `Perception-Audit-Console`, public like Agent365-Bulk-Actions, or private |
| Transcript storage | Kept only in exports the user chooses (proposed), or cached locally for faster reopening |
| Unattended runs | Delegated only for now (proposed), or app-only once tested |
