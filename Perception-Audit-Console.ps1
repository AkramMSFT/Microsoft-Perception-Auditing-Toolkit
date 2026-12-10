<#
.SYNOPSIS
  Collects the audit and logging evidence for Microsoft Perception agents and sessions into one evidence pack.

.DESCRIPTION
  Read-only. Reads, through Microsoft Graph:
    POST /v1.0/security/runHuntingQuery                    the Perception queries in ./queries (Agent 365 observability, tool runs,
                                                           Graph requests, sign-ins, setup, policy and Intune changes)
    GET  /beta/security/agenticSecurity/sessions...        sessions, their inputs, agent runs and outputs (beta, delegated)
    GET  /beta/servicePrincipals, /beta/users              each agent's Entra identity, owners and sponsors, and its agent user
    GET  /beta/auditLogs/signIns                           sign-ins of each agent user and agent identity
    GET  /v1.0/auditLogs/directoryAudits                   changes to each agent identity and agent user
    POST /v1.0/security/auditLog/queries                   agent setup, trigger and role records from the Purview audit log
  Every pack holds a CSV per source, manifest.json (each source, what was asked, rows, status, errors, and a SHA-256 of
  every file) and _summary.csv. A source that is not available is recorded with the reason, and the others still run.

  Nothing in the tenant is changed. Sign-in is delegated: a Microsoft sign-in window, or a device code where no window can be
  shown. The saved sign-in is reused by later runs.

.PARAMETER Collect
  Collect every source for the last -Days days (the default mode).

.PARAMETER Session
  Collect one session by its id (the id in the portal address /perception/session/<id>): the session record, its agent runs
  and output files, its timeline, tools, and the agent policy changes made while it ran.

.PARAMETER RateCard
  Optional. A JSON file with your price per agent outcome, for example {"currency":"USD","Investigations":4.5}. The agent
  outcomes source then adds an estimated cost per row. Take the prices from the Perception cost estimator or your agreement;
  the tool has none of its own, and the Cost & usage page in the Defender portal stays the record of actual spend.

.PARAMETER Transcript
  With -Session: add the session's transcript (every agent message, tool request with its arguments, tool output, and
  permission request) and its summary, from the Perception MCP server. It opens a browser sign-in for the Security Copilot API
  (Perception.Operate.All).

.PARAMETER SignIn
  Sign in once with every permission the tool uses. Later runs reuse the saved sign-in.

.PARAMETER Gui
  Open the desktop console (Windows): Home, Sessions with each session's timeline, tools and evidence pack, and Coverage.
  Start-Console.cmd opens it from the extracted folder.

.PARAMETER TenantId
  Optional. The tenant to sign in to (GUID or domain). PERCEPTION_AUDIT_TENANT_ID sets it for every run.

.PARAMETER ClientId
  Optional. The application (client) id of an app registration of your own to sign in with, instead of Microsoft Graph Command
  Line Tools. Needs -TenantId. PERCEPTION_AUDIT_CLIENT_ID sets it for every run.

.EXAMPLE
  .\Perception-Audit-Console.ps1 -SignIn
  Sign in once with every permission the tool uses.

.EXAMPLE
  .\Perception-Audit-Console.ps1 -Collect -Days 7 -DownloadOutputs -Zip
  Collect the last 7 days into an evidence pack, with every session's output files, and zip it.

.EXAMPLE
  .\Perception-Audit-Console.ps1 -Session 00000000-0000-0000-0000-000000000000
  Collect everything about one session.

.EXAMPLE
  .\Perception-Audit-Console.ps1 -Collect -Days 30 -AuditDays 180 -AgentName 'Threat Intelligence Agent' -IncludeToolRunsFromAudit
  One agent, 30 days of hunting and Entra data, 180 days of audit records including its tool runs.

.NOTES
  Not collected, because no API exposes them: session chat, task steps and approvals, prompt and response text, the Insights
  dashboards, changes to playbook automation rules, and budgets set on the Cost & usage page. See the README.
#>
[CmdletBinding(DefaultParameterSetName = 'Collect')]
param(
    [Parameter(ParameterSetName = 'Collect')]
    [switch]$Collect,

    [Parameter(ParameterSetName = 'Session', Mandatory)]
    [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
    [string]$Session,

    [Parameter(ParameterSetName = 'SignIn', Mandatory)]
    [switch]$SignIn,

    [Parameter(ParameterSetName = 'Gui', Mandatory)]
    [switch]$Gui,

    [Parameter(ParameterSetName = 'Collect')]
    [ValidateRange(1, 30)][int]$Days = 7,

    [Parameter(ParameterSetName = 'Collect')]
    [ValidateRange(1, 180)][int]$AuditDays,

    [Parameter(ParameterSetName = 'Collect')]
    [string]$AgentName,

    [Parameter(ParameterSetName = 'Collect')]
    [Parameter(ParameterSetName = 'Session')]
    [string[]]$Skip,

    [Parameter(ParameterSetName = 'Collect')]
    [switch]$IncludeToolRunsFromAudit,

    [Parameter(ParameterSetName = 'Collect')]
    [switch]$DownloadOutputs,

    [Parameter(ParameterSetName = 'Collect')]
    [ValidateRange(1, 5000)][int]$MaxSessions = 500,

    [Parameter(ParameterSetName = 'Collect')]
    [ValidateRange(1, 50000)][int]$MaxSignInsPerAgent = 2000,

    [Parameter(ParameterSetName = 'Collect')]
    [string]$RateCard,

    [Parameter(ParameterSetName = 'Session')]
    [switch]$NoOutputs,

    [Parameter(ParameterSetName = 'Session')]
    [switch]$Transcript,

    [Parameter(ParameterSetName = 'Collect')]
    [Parameter(ParameterSetName = 'Session')]
    [string]$OutDir,

    [Parameter(ParameterSetName = 'Collect')]
    [Parameter(ParameterSetName = 'Session')]
    [switch]$Zip,

    [string]$TenantId,
    [string]$ClientId,
    [switch]$DeviceCode
)

$ErrorActionPreference = 'Stop'

# Dot-sourcing (. .\Perception-Audit-Console.ps1) loads the functions only: no sign-in, no collection. Used by the tests.
$script:LoadOnly = ($MyInvocation.InvocationName -eq '.')

$script:ToolName = 'Perception Audit Console'
$script:QueryDir = Join-Path $PSScriptRoot 'queries'
$script:GraphV1 = 'https://graph.microsoft.com/v1.0'
$script:GraphBeta = 'https://graph.microsoft.com/beta'
$script:DataRoot = Join-Path $(if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME '.local/share' }) 'Perception-Audit-Console'
$script:LatestPage = 'https://github.com/AkramMSFT/Microsoft-Perception-Auditing-Toolkit#quick-start'
$script:LatestTree = 'https://api.github.com/repos/AkramMSFT/Microsoft-Perception-Auditing-Toolkit/git/trees/main'
$script:UpdateCheckFile = Join-Path $script:DataRoot 'update-check.json'

# The Perception queries in the order they run. The inventory comes first: the identity, sign-in and directory sources need its agent ids.
$script:CollectQueries = @(
    'perception-agent-inventory', 'perception-agent-tool-spans', 'perception-agent-tool-failures', 'perception-agent-tool-activity', 'perception-agent-tool-calls',
    'perception-agent-actions-beyond-tools', 'perception-agent-signins', 'perception-agent-setup-and-role-changes',
    'perception-agent-graph-requests', 'perception-agent-objects-touched', 'perception-agent-work-items', 'perception-agent-reads-and-changes', 'perception-agent-action-decisions', 'perception-agent-risk-indicators', 'perception-agent-conditional-access-changes', 'perception-agent-policy-changes',
    'perception-api-activity', 'perception-mcp-clients', 'perception-sessions', 'perception-session-tools', 'perception-consumption', 'perception-billing-changes'
)
# Internal agent names (Global.Microsoft.Defender.<Name>) that do not read as the agent's name once split into words.
$script:InternalAgentNames = @{
    'InvestigationAgent'  = 'Attack Investigation Agent'
    'WebAppRedAgent'      = 'Web App Pen Test Agent'
    'DefenderActionAgent' = 'Web App Risk Reduction Agent'
}
# Perception is billed by agent outcome. Each outcome-producing agent and the outcome one completed run of it counts as.
$script:OutcomeTypes = [ordered]@{
    'Triage Agent'                 = 'Alerts triaged'
    'Attack Investigation Agent'   = 'Investigations'
    'Detection Authoring Agent'    = 'Detection reports'
    'Threat Intelligence Agent'    = 'Threat intelligence reports'
    'Posture Prioritization Agent' = 'Posture assessments'
    'Recon Agent'                  = 'Reconnaissance runs'
}
# Queries that read tables from the connected workspace rather than Advanced Hunting's own.
$script:WorkspaceQueries = @{
    'perception-agent-conditional-access-changes' = 'AuditLogs'
    'perception-agent-policy-changes'             = 'AuditLogs and IntuneAuditLogs'
    'perception-agent-graph-requests-workspace'   = 'MicrosoftGraphActivityLogs'
}
# Audit operations that set up or change Perception agents.
$script:SetupOperations = @(
    'CreateCopilotAgent', 'UpdateCopilotAgent', 'DeleteCopilotAgent',
    'CreateCopilotforSecurityAgentTrigger', 'UpdateCopilotforSecurityAgentTrigger', 'DeleteCopilotforSecurityAgentTrigger',
    'CreateAssignment', 'UpdateAssignment', 'DeleteAssignment'
)
# What no API exposes, written into every manifest so a pack never implies more than it holds.
$script:NotCollected = @(
    'Session chat, task steps, and approvals: only through the Perception MCP server transcript (-Session -Transcript, or the Transcript tab in the console); the Perception portal shows them too.',
    'Prompt and response text: in no audit record; the MCP transcript holds the agents'' messages, tool requests with arguments, and tool outputs.',
    'Insights dashboards (Agent activity, AI estate and risk, Cost and usage): portal only.',
    'Changes to playbook automation rules, budgets set on the Cost & usage page, and calls to the Perception MCP server tools: no audit record found.'
)

# ---------------------------------------------------------------------------------------------
# Sign-in. The Microsoft sign-in window comes first; where it cannot be shown and a person is at the terminal, a device code.
# A failed or cancelled attempt must not cost the saved sign-in that later runs depend on.
# ---------------------------------------------------------------------------------------------
$script:SavedSignInPath = Join-Path $HOME '.mg/mg.authrecord.json'

function Get-RequiredScope {
    param([string]$Mode, [string[]]$Skip, [switch]$IncludeAudit)
    if ($Mode -eq 'SignIn') { return @('ThreatHunting.Read.All', 'Perception.Read.All', 'Application.Read.All', 'User.Read.All', 'AuditLog.Read.All', 'AuditLogsQuery.Read.All') }
    $scopes = @('ThreatHunting.Read.All')
    # The console asks only for hunting, which every page needs; the token also carries whatever else has been consented, and the
    # Coverage page shows which sources that opens.
    if ($Mode -eq 'Gui') { return $scopes }
    if ($Mode -eq 'Session') { return $(if ($Skip -contains 'Sessions') { $scopes } else { $scopes + 'Perception.Read.All' }) }
    if ($Skip -notcontains 'Sessions') { $scopes += 'Perception.Read.All' }
    if ($Skip -notcontains 'Identities') { $scopes += 'Application.Read.All', 'User.Read.All' }
    if ($Skip -notcontains 'SignIns' -or $Skip -notcontains 'DirectoryAudits') { $scopes += 'AuditLog.Read.All' }
    if ($IncludeAudit -and $Skip -notcontains 'Audit') { $scopes += 'AuditLogsQuery.Read.All' }
    @($scopes | Select-Object -Unique)
}

# Permissions a run can do without. When an administrator has not consented to one, sign-in is retried without it and the
# sources that need it are skipped with the reason, instead of the whole run failing.
$script:OptionalScopes = @('Perception.Read.All', 'AuditLogsQuery.Read.All')
$script:MissingScopes = @()

function Test-ConsentRefusal {
    param([string]$Message)
    [bool]($Message -match 'AADSTS65001|AADSTS65004|AADSTS90094|AADSTS90008|AADSTS90099|(?i)admin approval|need admin|has not consented')
}

# The requested permissions the signed-in session does not hold.
function Get-MissingScope {
    param([string[]]$Requested, [string[]]$Granted)
    @($Requested | Where-Object { $Granted -notcontains $_ })
}

# Why a source cannot run, from the permissions missing, or an empty string when it can.
function Get-ScopeSkipReason {
    param([string]$Scope)
    if ($script:MissingScopes -contains $Scope) { return "$Scope has not been consented for this sign-in. An administrator grants consent once; see Permissions in the README." }
    ''
}

# The sources to skip. pwsh -File passes "Sessions,Audit" as one word, so names are split on commas and semicolons.
function Resolve-SkipList {
    param([string[]]$Value)
    $known = @('Hunting', 'Sessions', 'Identities', 'SignIns', 'DirectoryAudits', 'Audit')
    $names = @($Value | ForEach-Object { $_ -split '\s*[,;]\s*' } | Where-Object { $_ })
    foreach ($n in $names) { if ($known -notcontains $n) { throw "-Skip takes $($known -join ', '). Got: $n" } }
    @($names | ForEach-Object { $n = $_; $known | Where-Object { $_ -eq $n } } | Select-Object -Unique)
}

function Get-SignInHelp {
    param([string]$Message)
    $first = $Message.Split("`n")[0].Trim()
    if ($Message -match '(?i)cancel') { return "Sign-in was cancelled before it finished. Run the command again and complete the Microsoft sign-in window, or add -DeviceCode. If the sign-in asked for administrator approval, a permission is not consented yet: run with -Skip Sessions, or ask an administrator to grant it. (Original error: $first)" }
    if ($Message -match 'window handle|InteractiveBrowserCredential|interactive') {
        return "There is no saved sign-in that covers the permissions this run needs, and this session cannot show a sign-in window. In a terminal on this PC, as the account that runs the tool, run: .\Perception-Audit-Console.ps1 -SignIn. (Original error: $first)"
    }
    if ($Message -match 'timed out') { return ($Message.Trim() + ' A device code must be entered within two minutes. Run .\Perception-Audit-Console.ps1 -SignIn in a terminal instead.') }
    $hint = switch -Regex ($Message) {
        'AADSTS700016' { 'The app registration named by -ClientId was not found in that tenant. Check the application (client) id and -TenantId.' }
        'AADSTS50194' { 'The app registration is single-tenant, so sign-in needs -TenantId.' }
        'AADSTS50011' { 'The app registration has no matching redirect URI. Add http://localhost under Authentication > Mobile and desktop applications.' }
        'AADSTS7000218|AADSTS70002\b' { 'Device code sign-in needs "Allow public client flows" turned on in the app registration (Authentication).' }
        'AADSTS65001|AADSTS90094|AADSTS90008' { 'A permission this run needs has not been consented to. An administrator grants consent once; see Permissions in the README.' }
    }
    if ($hint) { return "$hint (Original error: $first)" }
    $Message
}

function Get-NoWindowReason {
    if ($env:ACC_CLOUD -or "$env:AZUREPS_HOST_ENVIRONMENT" -like 'cloud-shell*') { return 'Azure Cloud Shell' }
    if ($env:SSH_CONNECTION -or $env:SSH_CLIENT -or $env:SSH_TTY) { return 'an SSH session' }
    if ($IsLinux -and -not $env:DISPLAY -and -not $env:WAYLAND_DISPLAY) { return 'a session with no desktop' }
    ''
}

function Test-SignInPromptPossible {
    [bool]([Environment]::UserInteractive -and -not [Console]::IsInputRedirected -and -not ([Environment]::GetCommandLineArgs() | Where-Object { $_ -match '(?i)^-noni' }))
}

function Test-SavedSignIn { Test-Path -LiteralPath $script:SavedSignInPath }

function Resolve-TenantGuid {
    param([string]$Tenant)
    $guid = [guid]::Empty
    if ([guid]::TryParse($Tenant, [ref]$guid)) { return $guid.ToString() }
    if ($Tenant -notmatch '^[A-Za-z0-9.-]+$') { return '' }
    try {
        $issuer = (Invoke-RestMethod -Uri "https://login.microsoftonline.com/$Tenant/v2.0/.well-known/openid-configuration" -TimeoutSec 15).issuer
        if ($issuer -match '([0-9a-fA-F-]{36})') { return $Matches[1].ToLowerInvariant() }
    } catch { Write-Verbose $_.Exception.Message }
    ''
}

# The Graph module reuses the saved sign-in whatever tenant is asked for, and a saved sign-in for another tenant makes every
# request fail after the new sign-in. Before signing in to another tenant, the saved sign-in is kept beside it under its tenant
# id, and one kept earlier for the tenant asked for is put back, so moving between tenants needs no new sign-in each time.
function Select-SavedSignInForTenant {
    param([string]$Tenant)
    if (-not $Tenant -or -not (Test-SavedSignIn)) { return }
    try { $savedTenant = "$((Get-Content -LiteralPath $script:SavedSignInPath -Raw | ConvertFrom-Json).tenantId)".ToLowerInvariant() } catch { return }
    $wanted = Resolve-TenantGuid $Tenant
    if (-not $wanted -or -not $savedTenant -or $wanted -eq $savedTenant) { return }
    $folder = Split-Path -Parent $script:SavedSignInPath
    Move-Item -LiteralPath $script:SavedSignInPath -Destination (Join-Path $folder "mg.authrecord.$savedTenant.json") -Force
    $kept = Join-Path $folder "mg.authrecord.$wanted.json"
    if (Test-Path -LiteralPath $kept) { Move-Item -LiteralPath $kept -Destination $script:SavedSignInPath -Force }
}

# A failed, cancelled or interrupted (Ctrl+C) attempt makes the Graph module delete the saved sign-in, so it is put back in finally,
# which also runs when the attempt is stopped.
function Invoke-KeepingSavedSignIn {
    param([scriptblock]$Connect)
    $saved = if (Test-Path -LiteralPath $script:SavedSignInPath) { [IO.File]::ReadAllBytes($script:SavedSignInPath) }
    try { & $Connect }
    finally {
        if ($saved -and -not (Test-Path -LiteralPath $script:SavedSignInPath)) { [IO.File]::WriteAllBytes($script:SavedSignInPath, $saved) }
    }
}

# The Graph module can reuse a saved sign-in only with the same kind of connection, so the kind is noted beside it.
function Get-SignInMethodPath { Join-Path $HOME '.mg/perception-audit.signin-method' }
function Get-SignInMethod {
    $f = Get-SignInMethodPath
    if (Test-Path -LiteralPath $f) { ([string](Get-Content -LiteralPath $f -Raw)).Trim() } else { '' }
}
function Set-SignInMethod {
    param([string]$Method)
    $f = Get-SignInMethodPath
    try {
        if ($Method -eq 'devicecode') { Set-Content -LiteralPath $f -Value 'devicecode' -Encoding ascii }
        else { Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue }
    } catch { Write-Verbose $_.Exception.Message }
}

# Entra refuses directory permissions at its common address, so a sign-in with no tenant goes to the saved session's tenant or any work account.
function Get-SignInTenant {
    param([switch]$Fresh)
    $tenant = ''
    if (-not $Fresh -and (Test-Path -LiteralPath $script:SavedSignInPath)) {
        try { $tenant = [string](Get-Content -Raw -LiteralPath $script:SavedSignInPath | ConvertFrom-Json).tenantId } catch { Write-Verbose $_.Exception.Message }
    }
    if ($tenant) { $tenant } else { 'organizations' }
}

function New-ConnectSettings {
    param([string[]]$Scopes, [string]$Tenant, [string]$Client, [switch]$SignIn)
    if ($Client -and $Client -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { throw "-ClientId must be the application (client) id of an app registration, a GUID. Got: $Client" }
    if ($Client -and -not $Tenant) { throw '-ClientId needs -TenantId: an app registration signs in through its own tenant.' }
    $connect = @{ NoWelcome = $true }
    if (-not ($Client -and $SignIn)) { $connect['Scopes'] = @($Scopes | Select-Object -Unique) }
    if ($Tenant) { $connect['TenantId'] = $Tenant }
    if ($Client) { $connect['ClientId'] = $Client }
    $connect
}

function Connect-GraphSession {
    param([hashtable]$Connect, [switch]$DeviceCode, [switch]$Fresh)
    if (-not $Connect.ContainsKey('TenantId')) { $Connect = $Connect + @{ TenantId = (Get-SignInTenant -Fresh:$Fresh) } }
    Select-SavedSignInForTenant "$($Connect['TenantId'])"
    $person = Test-SignInPromptPossible
    $viaCode = {
        $c = $Connect.Clone(); $c['UseDeviceCode'] = $true
        if (-not (Test-SavedSignIn)) { Write-Host 'Signing in with a device code: open https://microsoft.com/devicelogin on any device and enter the code shown below. A code works for about two minutes.' -ForegroundColor Cyan }
        $tries = if ($person) { 3 } else { 1 }
        for ($try = 1; ; $try++) {
            try { Invoke-KeepingSavedSignIn { Connect-MgGraph @c }; Set-SignInMethod 'devicecode'; return }
            catch {
                $lapsed = $_.Exception.Message -match '(?i)timed out|expired|expire'
                if ($lapsed -and $try -ge $tries) { throw 'No code was entered in time. Run the command again and enter the code within two minutes, or run -SignIn where a sign-in window can open.' }
                if (-not $lapsed) { throw (Get-SignInHelp $_.Exception.Message) }
                Write-Host ('The code expired before it was used. Getting a new one... ({0})' -f $_.Exception.Message.Split("`n")[0].Trim()) -ForegroundColor Yellow
            }
        }
    }
    if ($DeviceCode) { & $viaCode; return }
    if (-not $Fresh -and (Get-SignInMethod) -eq 'devicecode' -and (-not $person -or (Get-NoWindowReason))) { & $viaCode; return }
    if ($person -and -not (Test-SavedSignIn)) { Write-Host 'Signing in: a Microsoft sign-in window should open. If nothing appears, press Ctrl+C and run again with -DeviceCode.' -ForegroundColor DarkGray }
    try { Invoke-KeepingSavedSignIn { Connect-MgGraph @Connect }; Set-SignInMethod 'window' }
    catch {
        $msg = $_.Exception.Message
        $windowProblem = $msg -match '(?i)window handle|InteractiveBrowserCredential|interactive|browser|DISPLAY|timed out|timeout'
        $declined = $msg -match '(?i)cancel|AADSTS|denied|declined'
        if ($person -and $windowProblem -and -not $declined) {
            Write-Host 'A sign-in window could not be shown here, so signing in with a device code instead.' -ForegroundColor Yellow
            & $viaCode; return
        }
        throw (Get-SignInHelp $msg)
    }
}

# ---------------------------------------------------------------------------------------------
# Is this copy the latest? GitHub is asked at most once a day for the id of this script on main. It only ever leads to a notice,
# and nothing about the tenant is sent. A git checkout, an unattended run, and PERCEPTION_AUDIT_NO_UPDATE_CHECK=1 skip it.
# ---------------------------------------------------------------------------------------------
function Get-GitBlobId {
    param([string]$Path)
    $latin1 = [Text.Encoding]::GetEncoding(28591)
    $body = $latin1.GetBytes($latin1.GetString([IO.File]::ReadAllBytes($Path)).Replace("`r`n", "`n"))
    $sha = [Security.Cryptography.SHA1]::Create()
    try { $hash = $sha.ComputeHash([byte[]]($latin1.GetBytes("blob $($body.Length)`0") + $body)) } finally { $sha.Dispose() }
    ([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
}

function Get-LatestBlobId {
    param([string]$CopyId, [string]$CacheFile = $script:UpdateCheckFile, [string]$FileName = 'Perception-Audit-Console.ps1')
    $idPattern = '^[0-9a-f]{40}$'
    $known = ''
    if (Test-Path -LiteralPath $CacheFile) {
        try {
            $cached = Get-Content -Raw -LiteralPath $CacheFile | ConvertFrom-Json
            if ([string]$cached.Copy -eq $CopyId) {
                if ([string]$cached.Latest -match $idPattern) { $known = [string]$cached.Latest }
                $hours = ((Get-Date).ToUniversalTime() - ([datetime]$cached.At).ToUniversalTime()).TotalHours
                if ($hours -ge 0 -and $hours -lt $(if ($known) { 24 } else { 1 })) { return $known }
            }
        } catch { Write-Verbose $_.Exception.Message }
    }
    $latest = $known
    try {
        $tree = Invoke-RestMethod -Uri $script:LatestTree -TimeoutSec 3 -Headers @{ Accept = 'application/vnd.github+json'; 'User-Agent' = 'Perception-Audit-Console' }
        $id = [string]@($tree.tree | Where-Object { $_.path -eq $FileName })[0].sha
        if ($id -match $idPattern) { $latest = $id }
    } catch { Write-Verbose $_.Exception.Message }
    try {
        $null = New-Item -ItemType Directory -Force -Path (Split-Path -Parent $CacheFile)
        @{ At = (Get-Date).ToUniversalTime().ToString('o'); Copy = $CopyId; Latest = $latest } | ConvertTo-Json | Set-Content -LiteralPath $CacheFile -Encoding utf8
    } catch { Write-Verbose $_.Exception.Message }
    $latest
}

function Test-UpdateAvailable {
    param([string]$ScriptPath = $PSCommandPath)
    try {
        if ($env:PERCEPTION_AUDIT_NO_UPDATE_CHECK -or -not $ScriptPath -or -not (Test-SignInPromptPossible)) { return $false }
        if (Test-Path -LiteralPath (Join-Path (Split-Path -Parent $ScriptPath) '.git')) { return $false }
        $mine = Get-GitBlobId -Path $ScriptPath
        $latest = Get-LatestBlobId -CopyId $mine
        [bool]($latest -and $latest -ne $mine)
    } catch { Write-Verbose $_.Exception.Message; $false }
}

# ---------------------------------------------------------------------------------------------
# Graph
# ---------------------------------------------------------------------------------------------
function Wait-Responsive {
    param([double]$Seconds)
    Start-Sleep -Milliseconds ([int]($Seconds * 1000))
}

# The part of a failed Graph call worth reading: the service's own code and message, and the request.
function Format-GraphError {
    param([string]$Summary, [string]$Detail)
    $request = if ($Detail -match '^\s*(GET|POST|PATCH|PUT|DELETE)\s+https://graph\.microsoft\.com(\S+)') { "$($Matches[1]) $($Matches[2])" } else { '' }
    $service = ''
    $brace = $Detail.IndexOf('{"error"')
    if ($brace -ge 0) {
        try {
            $e = ($Detail.Substring($brace) | ConvertFrom-Json).error
            if ($e) { $service = (@($e.code, $e.message | Where-Object { $_ }) -join ': ') }
        } catch { Write-Verbose $_.Exception.Message }
    }
    $text = if ($service) { "$Summary | $service" } else { $Summary }
    if ($request) { $text += " [$request]" }
    $text
}

# A Graph call, retried on throttling (429) and transient 5xx with the service's delay. The console's background work has no
# Graph module session, so it is given the signed-in user's token and calls Graph directly.
function Invoke-Graph {
    param([string]$Method = 'GET', [string]$Uri, [object]$Body)
    $call = @{ Method = $Method; Uri = $Uri; OutputType = 'PSObject' }
    if ($null -ne $Body) { $call['Body'] = ($Body | ConvertTo-Json -Depth 8); $call['ContentType'] = 'application/json' }
    for ($attempt = 1; ; $attempt++) {
        try {
            if ($script:AccessToken) {
                $rest = @{ Method = $Method; Uri = $Uri; Headers = @{ Authorization = "Bearer $($script:AccessToken)" }; TimeoutSec = 300 }
                if ($call.ContainsKey('Body')) { $rest['Body'] = $call['Body']; $rest['ContentType'] = 'application/json' }
                return Invoke-RestMethod @rest
            }
            return Invoke-MgGraphRequest @call
        }
        catch {
            $resp = $_.Exception.Response
            $code = if ($resp -and $resp.StatusCode) { [int]$resp.StatusCode } else { 0 }
            $detail = "$($_.ErrorDetails.Message)"
            if ($code -notin 429, 502, 503, 504 -or $attempt -ge 5) {
                if ($detail) { throw (Format-GraphError -Summary $_.Exception.Message -Detail ($detail -replace '\r?\n', ' ').Trim()) }
                throw
            }
            $wait = [Math]::Pow(2, $attempt) * 5
            try { if ($resp.Headers.RetryAfter.Delta) { $wait = [Math]::Max($wait, $resp.Headers.RetryAfter.Delta.TotalSeconds) } } catch { Write-Verbose $_.Exception.Message }
            Write-Warning ("HTTP {0}; retrying in {1:N0}s (attempt {2}/5)." -f $code, $wait, $attempt)
            Wait-Responsive $wait
        }
    }
}

function Get-GraphAll {
    param([string]$Uri, [int]$Max = 0)
    $n = 0
    do {
        $page = Invoke-Graph -Uri $Uri
        foreach ($v in @($page.value)) { if ($null -ne $v) { $v; $n++ } }
        $Uri = if ($Max -and $n -ge $Max) { '' } else { [string]$page.'@odata.nextLink' }
    } while ($Uri)
}

# ---------------------------------------------------------------------------------------------
# Queries
# ---------------------------------------------------------------------------------------------
function Get-QueryText {
    param([string]$Name, [string]$Directory = $script:QueryDir)
    $path = Join-Path $Directory "$Name.kql"
    if (-not (Test-Path -LiteralPath $path)) { throw "The query $Name.kql is not in $Directory." }
    Get-Content -Raw -LiteralPath $path
}

# Set a query parameter: the value of its "let <name> = ...;" line. A string is quoted; a timespan such as 7d is written as is.
function Set-KqlParameter {
    param([string]$Text, [string]$Name, [object]$Value)
    $pattern = '(?m)^let ' + [regex]::Escape($Name) + ' = [^;\r\n]*;'
    if ($Text -notmatch $pattern) { return $Text }
    $literal = if ($Value -is [bool]) { $Value.ToString().ToLowerInvariant() }
               elseif ("$Value" -match '^\d+[dhm]$') { "$Value" }
               else { '"' + ("$Value" -replace '\\', '\\' -replace '"', '\"') + '"' }
    [regex]::Replace($Text, $pattern, { param($m) "let $Name = $literal;" }, 'None')
}

# The timespan given to the API caps every table the query reads, lookups included: a two-day timespan hides agent users whose
# last IdentityInfo snapshot is older. So the API always gets the 30 days Advanced Hunting keeps, and the query's own window
# parameter sets the period of the results.
function Invoke-HuntingQuery {
    param([string]$Text)
    $response = Invoke-Graph -Method POST -Uri "$script:GraphV1/security/runHuntingQuery" -Body @{ Query = $Text; Timespan = 'P30D' }
    @($response.results)
}

# A time as ISO 8601 UTC, so a pack reads the same in every culture. Graph times carry no zone once parsed, and they are UTC.
function ConvertTo-UtcText {
    param([object]$Value)
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture) }
    $t = [datetime]$Value
    if ($t.Kind -eq [DateTimeKind]::Unspecified) { $t = [datetime]::SpecifyKind($t, [DateTimeKind]::Utc) }
    $t.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
}

# Objects and lists in a row become JSON, and times ISO 8601 UTC, so every row fits a CSV.
function ConvertTo-FlatRow {
    param([object]$Row)
    $flat = [ordered]@{}
    foreach ($p in $Row.PSObject.Properties) {
        if ($p.Name -like '*@odata.type') { continue }
        $v = $p.Value
        $flat[$p.Name] = if ($null -eq $v) { '' } elseif ($v -is [datetime] -or $v -is [datetimeoffset]) { ConvertTo-UtcText $v } elseif ($v -is [string] -or $v -is [ValueType]) { $v } else { ConvertTo-Json -InputObject $v -Compress -Depth 12 }
    }
    [pscustomobject]$flat
}

function Get-HuntingFailureText {
    param([string]$Name, [string]$Message)
    if ($script:WorkspaceQueries.ContainsKey($Name) -and $Message -match 'AuditLogs|IntuneAuditLogs|MicrosoftGraphActivityLogs|Failed to resolve table') {
        return "$($script:WorkspaceQueries[$Name]) is not available; send it to the workspace connected to Defender to collect this source."
    }
    $Message
}

# ---------------------------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------------------------
# A cell that starts with =, +, - or @ is written with a leading apostrophe, so tenant text cannot run as a formula in Excel.
function Protect-CsvCell {
    param([object]$Value)
    if ($Value -is [string] -and $Value -match '^[=+\-@\t\r]' -and $Value -notmatch '^-?\d+(\.\d+)?$' -and $Value -ne '-') { return "'$Value" }
    $Value
}

function ConvertTo-CsvRows {
    param([object[]]$Rows)
    $columns = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($r in $Rows) { foreach ($prop in $r.PSObject.Properties) { if ($seen.Add($prop.Name)) { $columns.Add($prop.Name) } } }
    foreach ($r in $Rows) {
        $o = [ordered]@{}
        foreach ($c in $columns) {
            $v = $r.$c
            $o[$c] = if ($v -is [datetime] -or $v -is [datetimeoffset]) { ConvertTo-UtcText $v } else { Protect-CsvCell $v }
        }
        [pscustomobject]$o
    }
}

function Export-Rows {
    param([object[]]$Rows, [string]$Path)
    if ($Path -match '\.json$') { ConvertTo-Json -InputObject @($Rows) -Depth 8 | Set-Content -LiteralPath $Path -Encoding utf8 }
    else { ConvertTo-CsvRows @($Rows) | Export-Csv -LiteralPath $Path -Encoding utf8 }
}

$script:Sources = New-Object 'System.Collections.Generic.List[object]'

# Record one source in the pack: write its rows, and note what was asked, how many rows came back, and why it failed or was skipped.
function Write-Source {
    param([string]$Source, [string]$File, [object[]]$Rows, [datetime]$Started, [string]$Request, [string]$ErrorText = '', [string]$Status = '')
    $list = @($Rows | Where-Object { $null -ne $_ })
    if ($File -and $list.Count -gt 0) { Export-Rows -Rows $list -Path (Join-Path $script:PackDir $File) }
    $state = if ($Status) { $Status } elseif ($ErrorText) { 'failed' } else { 'ok' }
    $script:Sources.Add([pscustomobject]@{
        Source  = $Source
        File    = if ($File -and $list.Count -gt 0) { $File } else { '' }
        Rows    = $list.Count
        Status  = $state
        Seconds = [int]((Get-Date) - $Started).TotalSeconds
        Request = $Request
        Error   = $ErrorText
    })
    $colour = switch ($state) { 'ok' { 'Gray' } 'failed' { 'Red' } default { 'Yellow' } }
    Write-Host ('{0,-54} {1,-8} {2,7} rows  {3}' -f $Source, $state, $list.Count, $ErrorText) -ForegroundColor $colour
}

$script:Extensions = @{ 'text/markdown' = '.md'; 'text/plain' = '.txt'; 'text/html' = '.html'; 'text/csv' = '.csv'; 'application/json' = '.json'; 'application/pdf' = '.pdf'; 'image/png' = '.png'; 'image/svg+xml' = '.svg' }

# Session output content can come back as application/octet-stream, so the bytes decide when the header does not.
function Get-OutputExtension {
    param([byte[]]$Bytes, [string]$Type)
    if ($script:Extensions.ContainsKey($Type)) { return $script:Extensions[$Type] }
    if ($Bytes.Length -ge 4) {
        $head = [Text.Encoding]::ASCII.GetString($Bytes, 0, 4)
        if ($head -eq '%PDF') { return '.pdf' }
        if ($head.StartsWith('PK')) { return '.zip' }
        if ($Bytes[0] -eq 0x89 -and $head.Substring(1, 3) -eq 'PNG') { return '.png' }
    }
    if ($Bytes -contains 0) { return '.bin' }
    try { $text = [Text.UTF8Encoding]::new($false, $true).GetString($Bytes).TrimStart([char]0xFEFF).Trim() } catch { return '.bin' }
    if ($text -match '^[\[{]') { try { $null = $text | ConvertFrom-Json -ErrorAction Stop; return '.json' } catch { Write-Verbose 'Not JSON.' } }
    if ($text -match '^<(!doctype html|html)') { return '.html' }
    if ($text -match '(?m)^(#{1,6} |\|.*\||```|[-*] )') { return '.md' }
    '.txt'
}

function Save-SessionOutput {
    param([string]$Uri, [string]$Folder, [string]$BaseName)
    $null = New-Item -ItemType Directory -Force -Path $Folder
    if ($script:AccessToken) {
        $response = Invoke-WebRequest -Method GET -Uri $Uri -Headers @{ Authorization = "Bearer $($script:AccessToken)" } -TimeoutSec 300
        $type = ("$($response.Headers['Content-Type'])" -split ';')[0].Trim()
        $bytes = [byte[]]$response.RawContentStream.ToArray()
    } else {
        $response = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType HttpResponseMessage
        $type = "$($response.Content.Headers.ContentType.MediaType)"
        $bytes = [byte[]]$response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
    }
    $path = Join-Path $Folder ($BaseName + (Get-OutputExtension -Bytes $bytes -Type $type))
    [IO.File]::WriteAllBytes($path, $bytes)
    [pscustomobject]@{ Path = $path; ContentType = $type; Bytes = $bytes.Length }
}

# Every file in the pack with its SHA-256, so a reader can show the evidence has not changed since it was collected.
function Get-PackFiles {
    param([string]$Folder)
    $rootLength = (Resolve-Path -LiteralPath $Folder).Path.TrimEnd('\', '/').Length + 1
    Get-ChildItem -LiteralPath $Folder -Recurse -File | Where-Object { $_.Name -ne 'manifest.json' } | Sort-Object FullName | ForEach-Object {
        [pscustomobject]@{ Path = $_.FullName.Substring($rootLength).Replace('\', '/'); Bytes = $_.Length; Sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
    }
}

function New-Manifest {
    param([string]$Mode, [hashtable]$Parameters, [datetime]$Started, [object]$Context, [object[]]$Sources, [object[]]$Files)
    [ordered]@{
        tool         = $script:ToolName
        version      = if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) { (Get-GitBlobId -Path $PSCommandPath).Substring(0, 12) } else { '' }
        mode         = $Mode
        startedUtc   = $Started.ToUniversalTime().ToString('o')
        finishedUtc  = (Get-Date).ToUniversalTime().ToString('o')
        account      = if ($Context) { [string]$Context.Account } else { '' }
        tenantId     = if ($Context) { [string]$Context.TenantId } else { '' }
        parameters   = $Parameters
        sources      = @($Sources)
        files        = @($Files)
        notCollected = $script:NotCollected
    }
}

# ---------------------------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------------------------
function Invoke-HuntingSource {
    param([string]$Name, [int]$Days, [hashtable]$Parameters = @{}, [string]$File = "hunting-$Name.csv", [scriptblock]$Filter)
    $started = Get-Date
    try {
        $text = Get-QueryText $Name
        $text = Set-KqlParameter -Text $text -Name 'window' -Value "${Days}d"
        foreach ($k in $Parameters.Keys) { $text = Set-KqlParameter -Text $text -Name $k -Value $Parameters[$k] }
        $rows = Invoke-HuntingQuery -Text $text
        if ($Filter) { $rows = @($rows | Where-Object $Filter) }
        Write-Source -Source "Hunting: $Name" -File $File -Rows @($rows | ForEach-Object { ConvertTo-FlatRow $_ }) -Started $started -Request "runHuntingQuery $Name.kql, $Days days"
        return $rows
    } catch {
        $message = "$($_.Exception.Message)"
        Write-Source -Source "Hunting: $Name" -File '' -Rows @() -Started $started -Request "runHuntingQuery $Name.kql, $Days days" -ErrorText (Get-HuntingFailureText -Name $Name -Message $message)
        return @()
    }
}

# Session inputs as text. The Web App Pen Test Agent takes sign-in details and custom request headers as inputs, so those kinds,
# and any value that reads like a credential, are masked: an evidence pack must not carry the application's secrets.
$script:MaskedInputKinds = @('authentication', 'customHeader')
$script:CredentialPattern = '(?i)(password|passwd|pwd|secret|token|api[-_ ]?key|authorization|bearer|cookie|session[-_ ]?id)\s*["'']?\s*[:=]|\bbearer\s+\S'

function Format-SessionInput {
    param([object[]]$Inputs)
    @($Inputs | Where-Object { $null -ne $_ } | ForEach-Object {
        $value = if ($script:MaskedInputKinds -contains "$($_.kind)" -or "$($_.value)" -match $script:CredentialPattern) { '[masked]' } else { "$($_.value)" }
        if ($_.displayName) { "$($_.kind)=$value ($($_.displayName))" } else { "$($_.kind)=$value" }
    }) -join '; '
}

function ConvertTo-SessionRow {
    param([object]$SessionRecord, [object[]]$Runs, [object[]]$Inputs, [int]$OutputCount)
    $by = $SessionRecord.initiatedBy
    [pscustomobject]@{
        CreatedDateTime      = $SessionRecord.createdDateTime
        LastModifiedDateTime = $SessionRecord.lastModifiedDateTime
        SessionId            = $SessionRecord.id
        SessionName          = $SessionRecord.displayName
        Status               = $SessionRecord.status
        StatusDetail         = $SessionRecord.statusDetail
        InitiatedByUserId    = $by.user.id
        InitiatedByUser      = $by.user.displayName
        InitiatedByAppId     = $by.application.id
        InitiatedByApp       = $by.application.displayName
        InitiatedByAgentId   = $by.agent.id
        InitiatedByAgent     = Get-AgentDisplayName $by.agent.displayName
        Agents               = (@($Runs | ForEach-Object { Get-AgentDisplayName $_.agent.displayName } | Select-Object -Unique) -join '; ')
        Inputs               = Format-SessionInput $Inputs
        Outputs              = $OutputCount
        Tags                 = (@($SessionRecord.tags) -join '; ')
    }
}

function ConvertTo-AgentRunRow {
    param([string]$SessionId, [object]$Run)
    [pscustomobject]@{
        SessionId          = $SessionId
        RunId              = $Run.id
        AgentName          = Get-AgentDisplayName $Run.agent.displayName
        AgentApplicationId = $Run.agent.applicationId
        AgentDefinition    = $Run.agent.definitionName
        Status             = $Run.status
        StatusDetail       = $Run.statusDetail
        CreatedDateTime    = $Run.createdDateTime
        StartedDateTime    = $Run.startedDateTime
        CompletedDateTime  = $Run.completedDateTime
        DurationMs         = $Run.durationInMilliseconds
        InitiatedByUserId  = $Run.initiatedBy.user.id
        InitiatedByAppId   = $Run.initiatedBy.application.id
        InitiatedByAgentId = $Run.initiatedBy.agent.id
        FailureInfo        = if ($Run.failureInfo) { $Run.failureInfo | ConvertTo-Json -Compress -Depth 6 } else { '' }
    }
}

# One session's inputs, agent runs and outputs, with the output files saved when asked.
function Get-SessionDetail {
    param([object]$SessionRecord, [switch]$Download, [string]$Folder)
    $base = "$script:GraphBeta/security/agenticSecurity/sessions/$($SessionRecord.id)"
    $errors = @(); $runs = @(); $inputs = @(); $outputs = @()
    try { $runs = @(Get-GraphAll "$base/agentRuns") } catch { $errors += "agent runs: $($_.Exception.Message)" }
    try { $inputs = @(Get-GraphAll "$base/inputs") } catch { $errors += "inputs: $($_.Exception.Message)" }
    try { $outputs = @(Get-GraphAll "$base/outputs") } catch { $errors += "outputs: $($_.Exception.Message)" }
    $outputRows = @()
    $n = 0
    foreach ($o in $outputs) {
        $n++
        $saved = $null
        if ($Download) {
            try { $saved = Save-SessionOutput -Uri "$base/outputs/$($o.id)/content" -Folder (Join-Path $Folder $SessionRecord.id) -BaseName ('{0:D2}-{1}' -f $n, $o.kind) }
            catch { $errors += "output ${n}: $($_.Exception.Message)" }
        }
        $outputRows += [pscustomobject]@{
            SessionId   = $SessionRecord.id
            Number      = $n
            Kind        = $o.kind
            OutputId    = $o.id
            ContentType = if ($saved) { $saved.ContentType } else { '' }
            Bytes       = if ($saved) { $saved.Bytes } else { '' }
            SavedAs     = if ($saved) { Split-Path -Leaf $saved.Path } else { '' }
        }
    }
    [pscustomobject]@{
        Row     = ConvertTo-SessionRow -SessionRecord $SessionRecord -Runs $runs -Inputs $inputs -OutputCount $outputs.Count
        Runs    = @($runs | ForEach-Object { ConvertTo-AgentRunRow -SessionId $SessionRecord.id -Run $_ })
        RawRuns = $runs
        Outputs = $outputRows
        Errors  = $errors
    }
}

function Join-Names {
    param([object[]]$Objects)
    (@($Objects) | ForEach-Object { if ($_.userPrincipalName) { $_.userPrincipalName } else { $_.displayName } }) -join '; '
}

function Get-AgentIdentityRow {
    param([object]$Agent)
    $errors = @(); $sp = $null; $owners = ''; $spSponsors = ''; $user = $null; $userSponsors = ''
    if ($Agent.EntraAgentID) {
        try { $sp = Invoke-Graph -Uri "$script:GraphBeta/servicePrincipals(appId='$($Agent.EntraAgentID)')" }
        catch {
            try { $sp = Invoke-Graph -Uri "$script:GraphBeta/servicePrincipals/$($Agent.EntraAgentID)" } catch { $errors += "identity: $($_.Exception.Message)" }
        }
        if ($sp) {
            try { $owners = Join-Names @(Get-GraphAll "$script:GraphBeta/servicePrincipals/$($sp.id)/owners") } catch { $errors += "owners: $($_.Exception.Message)" }
            try { $spSponsors = Join-Names @(Get-GraphAll "$script:GraphBeta/servicePrincipals/$($sp.id)/microsoft.graph.agentIdentity/sponsors") } catch { $errors += "identity sponsors: $($_.Exception.Message)" }
        }
    }
    if ($Agent.AgentUserId) {
        try { $user = Invoke-Graph -Uri "$script:GraphBeta/users/$($Agent.AgentUserId)?`$select=id,displayName,userPrincipalName,accountEnabled,createdDateTime" } catch { $errors += "agent user: $($_.Exception.Message)" }
        try { $userSponsors = Join-Names @(Get-GraphAll "$script:GraphBeta/users/$($Agent.AgentUserId)/sponsors") } catch { $errors += "user sponsors: $($_.Exception.Message)" }
    }
    [pscustomobject]@{
        AgentName         = $Agent.AgentName
        PerceptionAgentId = $Agent.PerceptionAgentId
        EntraAgentID      = $Agent.EntraAgentID
        IdentityObjectId  = if ($sp) { $sp.id } else { '' }
        IdentityName      = if ($sp) { $sp.displayName } else { '' }
        IdentityType      = if ($sp) { $sp.servicePrincipalType } else { '' }
        IdentityEnabled   = if ($sp) { $sp.accountEnabled } else { '' }
        IdentityCreated   = if ($sp) { $sp.createdDateTime } else { '' }
        IdentityOwners    = $owners
        IdentitySponsors  = $spSponsors
        EntraBlueprintID  = $Agent.EntraBlueprintID
        AgentUserId       = $Agent.AgentUserId
        AgentUserUpn      = if ($user) { $user.userPrincipalName } else { '' }
        AgentUserName     = if ($user) { $user.displayName } else { '' }
        AgentUserEnabled  = if ($user) { $user.accountEnabled } else { '' }
        AgentUserCreated  = if ($user) { $user.createdDateTime } else { '' }
        AgentUserSponsors = $userSponsors
        Errors            = $errors -join ' | '
    }
}

function Get-AgentSignInRows {
    param([object]$Agent, [string]$Since, [int]$Max)
    $targets = @()
    if ($Agent.AgentUserId) { $targets += @{ Kind = 'Agent user'; Filter = "userId eq '$($Agent.AgentUserId)' and signInEventTypes/any(t: t eq 'nonInteractiveUser')" } }
    if ($Agent.EntraAgentID) { $targets += @{ Kind = 'Agent identity'; Filter = "appId eq '$($Agent.EntraAgentID)' and signInEventTypes/any(t: t eq 'servicePrincipal')" } }
    foreach ($t in $targets) {
        $filter = [uri]::EscapeDataString("createdDateTime ge $Since and $($t.Filter)")
        foreach ($s in (Get-GraphAll -Uri "$script:GraphBeta/auditLogs/signIns?`$filter=$filter&`$top=1000" -Max $Max)) {
            [pscustomobject]@{
                CreatedDateTime   = $s.createdDateTime
                AgentName         = $Agent.AgentName
                SignInAs          = $t.Kind
                Account           = if ($s.userPrincipalName) { $s.userPrincipalName } else { $s.servicePrincipalName }
                ClientApp         = $s.appDisplayName
                ClientAppId       = $s.appId
                Resource          = $s.resourceDisplayName
                ResourceId        = $s.resourceId
                IpAddress         = $s.ipAddress
                ErrorCode         = $s.status.errorCode
                FailureReason     = $s.status.failureReason
                ConditionalAccess = $s.conditionalAccessStatus
                EventTypes        = (@($s.signInEventTypes) -join ', ')
                CorrelationId     = $s.correlationId
                SignInId          = $s.id
            }
        }
    }
}

function Get-AgentDirectoryAuditRows {
    param([object]$Agent, [string]$Since)
    foreach ($id in @($Agent.EntraAgentID, $Agent.AgentUserId) | Where-Object { $_ }) {
        $filter = [uri]::EscapeDataString("activityDateTime ge $Since and targetResources/any(t: t/id eq '$id')")
        foreach ($e in (Get-GraphAll "$script:GraphV1/auditLogs/directoryAudits?`$filter=$filter")) {
            [pscustomobject]@{
                ActivityDateTime  = $e.activityDateTime
                AgentName         = $Agent.AgentName
                TargetId          = $id
                Activity          = $e.activityDisplayName
                Category          = $e.category
                Result            = $e.result
                InitiatedByUser   = $e.initiatedBy.user.userPrincipalName
                InitiatedByApp    = $e.initiatedBy.app.displayName
                TargetResources   = ($e.targetResources | ConvertTo-Json -Compress -Depth 8)
                AdditionalDetails = ($e.additionalDetails | ConvertTo-Json -Compress -Depth 6)
                AuditId           = $e.id
            }
        }
    }
}

function Get-AuditField {
    param([object]$Data, [string[]]$Names)
    if ($null -eq $Data) { return '' }
    foreach ($n in $Names) {
        $p = $Data.PSObject.Properties[$n]
        if ($p -and $null -ne $p.Value -and "$($p.Value)" -ne '') { return $p.Value }
    }
    ''
}

# A Purview audit search: create it, wait for it, read every record. Returns the rows and a note when the record limit was reached.
function Invoke-AuditSearch {
    param([datetime]$Start, [datetime]$End, [string[]]$Operations, [string[]]$UserPrincipalNames, [int]$TimeoutMinutes = 30, [int]$PollSeconds = 30)
    $base = "$script:GraphV1/security/auditLog/queries"
    $query = [ordered]@{
        displayName         = "Perception audit $($Start.ToString('yyyy-MM-dd')) to $($End.ToString('yyyy-MM-dd'))"
        filterStartDateTime = $Start.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        filterEndDateTime   = $End.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        operationFilters    = @($Operations)
    }
    if ($UserPrincipalNames) { $query['userPrincipalNameFilters'] = @($UserPrincipalNames) }
    $created = Invoke-Graph -Method POST -Uri $base -Body $query
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    do {
        Wait-Responsive $PollSeconds
        $state = Invoke-Graph -Uri "$base/$($created.id)"
        if ($state.status -in 'failed', 'cancelled') { throw "The audit search ended with status $($state.status)." }
        if ((Get-Date) -gt $deadline) { throw "The audit search was still $($state.status) after $TimeoutMinutes minutes. Its id is $($created.id)." }
    } while ($state.status -ne 'succeeded')
    $note = if ($state.isRecordCountLimitExceeded) { "The search reached the record limit of $($state.recordCountLimit); the results are incomplete. Narrow the date range." } else { '' }
    $rows = foreach ($r in (Get-GraphAll "$base/$($created.id)/records?`$top=1000")) {
        $d = $r.auditData
        [pscustomobject]@{
            CreatedDateTime   = $r.createdDateTime
            RecordType        = $r.auditLogRecordType
            Operation         = $r.operation
            Service           = $r.service
            UserPrincipalName = $r.userPrincipalName
            UserId            = $r.userId
            ClientIp          = $r.clientIp
            ObjectId          = $r.objectId
            AgentInstanceId   = Get-AuditField $d @('AgentInstanceID', 'AgentInstanceId')
            AgentName         = Get-AuditField $d @('AgentName', 'AgentDisplayName')
            ToolName          = Get-AuditField $d @('ToolName')
            InputParameters   = Get-AuditField $d @('InputParameters')
            FailureReason     = Get-AuditField $d @('FailureReason')
            RecordId          = $r.id
            AuditData         = ($d | ConvertTo-Json -Compress -Depth 10)
        }
    }
    [pscustomobject]@{ Rows = @($rows | Sort-Object CreatedDateTime); Note = $note; QueryId = $created.id }
}

# Without a date filter the sessions API returns only sessions updated in the last 7 days, and a filter that starts 30 days
# back can be refused, so the period is read in windows of at most 7 days on createdDateTime.
function Get-PerceptionSessionWindow {
    param([datetime]$Start, [datetime]$End, [int]$WindowDays = 7)
    $from = $Start.ToUniversalTime(); $last = $End.ToUniversalTime()
    while ($from -lt $last) {
        $to = if ($from.AddDays($WindowDays) -lt $last) { $from.AddDays($WindowDays) } else { $last }
        [pscustomobject]@{ Start = $from; End = $to }
        $from = $to
    }
}

function Get-PerceptionSessionList {
    param([datetime]$Start, [datetime]$End)
    $seen = @{}
    foreach ($w in (Get-PerceptionSessionWindow -Start $Start -End $End)) {
        $iso = 'yyyy-MM-ddTHH:mm:ssZ'; $inv = [cultureinfo]::InvariantCulture
        $filter = [uri]::EscapeDataString("createdDateTime ge $($w.Start.ToString($iso, $inv)) and createdDateTime le $($w.End.ToString($iso, $inv))")
        foreach ($s in (Get-GraphAll "$script:GraphBeta/security/agenticSecurity/sessions?`$filter=$filter&`$top=100")) {
            if ($s.id -and -not $seen.ContainsKey("$($s.id)")) { $seen["$($s.id)"] = $true; $s }
        }
    }
}

# The agent's name as people know it: some records carry the internal name Global.Microsoft.Defender.<Name> instead.
function Get-AgentDisplayName {
    param([string]$Name)
    if ($Name -notlike 'Global.Microsoft.Defender.*') { return $Name }
    $short = $Name.Substring(26)
    if ($script:InternalAgentNames.ContainsKey($short)) { return $script:InternalAgentNames[$short] }
    [regex]::Replace($short, '([a-z])([A-Z])', '$1 $2')
}

function Get-OutcomeType {
    param([string]$AgentName)
    foreach ($k in $script:OutcomeTypes.Keys) { if ($AgentName -eq $k) { return $script:OutcomeTypes[$k] } }
    ''
}

function Read-RateCard {
    param([string]$Path)
    if (-not $Path) { return $null }
    if (-not (Test-Path -LiteralPath $Path)) { throw "The rate card $Path was not found." }
    $raw = Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json
    $known = @($script:OutcomeTypes.Values)
    $rates = @{}
    foreach ($p in $raw.PSObject.Properties) {
        if ($p.Name -eq 'currency') { continue }
        if ($known -notcontains $p.Name) { throw "The rate card names '$($p.Name)', which is not an agent outcome. Use: $($known -join ', ')." }
        $value = 0.0
        if (-not [double]::TryParse("$($p.Value)", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$value) -or $value -lt 0) { throw "The rate for '$($p.Name)' must be a number of zero or more." }
        $rates[$p.Name] = $value
    }
    [pscustomobject]@{ Currency = if ($raw.PSObject.Properties['currency']) { [string]$raw.currency } else { '' }; Rates = $rates }
}

# Agent outcomes per day: the runs of the agents Perception bills by outcome, priced from the rate card when one is given. Each
# succeeded run counts as one outcome; Microsoft's own count, and the actual spend, are on the Cost & usage page.
function Get-OutcomeRows {
    param([object[]]$Runs, [object]$Card)
    $counted = foreach ($r in $Runs) {
        $type = Get-OutcomeType "$($r.AgentName)"
        if (-not $type) { continue }
        $when = if ($r.CompletedDateTime) { $r.CompletedDateTime } else { $r.CreatedDateTime }
        if (-not $when) { continue }
        [pscustomobject]@{ Day = ([datetime]$when).ToUniversalTime().ToString('yyyy-MM-dd'); Outcome = $type; Agent = "$($r.AgentName)"; Succeeded = ("$($r.Status)" -eq 'succeeded') }
    }
    foreach ($g in @($counted | Group-Object Day, Outcome | Sort-Object Name)) {
        $first = $g.Group[0]
        $done = @($g.Group | Where-Object Succeeded).Count
        $row = [ordered]@{ Day = $first.Day; Outcome = $first.Outcome; Agent = $first.Agent; CompletedOutcomes = $done; OtherRuns = $g.Count - $done }
        if ($Card) {
            $hasRate = $Card.Rates.ContainsKey($first.Outcome)
            $row['UnitPrice'] = if ($hasRate) { $Card.Rates[$first.Outcome] } else { '' }
            $row['EstimatedCost'] = if ($hasRate) { [Math]::Round($done * $Card.Rates[$first.Outcome], 2) } else { '' }
            $row['Currency'] = $Card.Currency
        }
        [pscustomobject]$row
    }
}

# The time a session covers, from its record and its agent runs, widened a little so records written at the edges are kept.
function Get-SessionWindow {
    param([object]$SessionRecord, [object[]]$Runs, [datetime]$Now = (Get-Date).ToUniversalTime(), [int]$MarginMinutes = 5)
    $starts = @(@($SessionRecord.createdDateTime) + @($Runs | ForEach-Object { $_.createdDateTime }) | Where-Object { $_ } | ForEach-Object { ([datetime]$_).ToUniversalTime() })
    $ends = @(@($SessionRecord.lastModifiedDateTime) + @($Runs | ForEach-Object { $_.completedDateTime }) | Where-Object { $_ } | ForEach-Object { ([datetime]$_).ToUniversalTime() })
    $start = if ($starts) { ($starts | Measure-Object -Minimum).Minimum } else { $Now.AddDays(-30) }
    $running = "$($SessionRecord.status)" -eq 'running'
    $end = if ($running -or -not $ends) { $Now } else { ($ends | Measure-Object -Maximum).Maximum }
    $days = [Math]::Min(30, [Math]::Max(1, [int][Math]::Ceiling(($Now - $start).TotalDays) + 1))
    [pscustomobject]@{ Start = $start.AddMinutes(-$MarginMinutes); End = $end.AddMinutes($MarginMinutes); Days = $days; OlderThanHunting = ($Now - $start).TotalDays -gt 30 }
}

function Test-InWindow {
    param([object]$Value, [datetime]$Start, [datetime]$End)
    if (-not $Value) { return $false }
    $t = ([datetime]$Value).ToUniversalTime()
    $t -ge $Start.ToUniversalTime() -and $t -le $End.ToUniversalTime()
}

function New-PackFolder {
    param([string]$Requested, [string]$Name)
    $folder = if ($Requested) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Requested) } else { Join-Path (Join-Path $script:DataRoot 'packs') $Name }
    $null = New-Item -ItemType Directory -Force -Path $folder
    $folder
}

# ---------------------------------------------------------------------------------------------
# Modes
# ---------------------------------------------------------------------------------------------
function Invoke-Collect {
    $now = (Get-Date).ToUniversalTime()
    $card = Read-RateCard $RateCard
    $since = $now.AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $agents = @()

    if ($Skip -notcontains 'Hunting') {
        $agentFilter = if ($AgentName) { { -not ($_.PSObject.Properties['AgentName']) -or $_.AgentName -eq $AgentName } } else { $null }
        foreach ($name in $script:CollectQueries) {
            $params = @{}
            if ($AgentName) { $params['agentName'] = $AgentName }
            $rows = Invoke-HuntingSource -Name $name -Days $Days -Parameters $params -Filter $agentFilter
            if ($name -eq 'perception-agent-inventory') { $agents = @($rows) }
        }
    } else {
        $agents = @(Invoke-HuntingSource -Name 'perception-agent-inventory' -Days $Days -Filter $(if ($AgentName) { { $_.AgentName -eq $AgentName } }))
    }
    $agents = @($agents | Where-Object { $_.PSObject.Properties['AgentName'] -and $_.AgentName -ne 'Unresolved agent user' })
    if (-not $agents) { Write-Warning 'No Perception agents found in Advanced Hunting; the identity, sign-in and directory sources are skipped.' }

    $sessionSkip = Get-ScopeSkipReason 'Perception.Read.All'
    if ($Skip -notcontains 'Sessions' -and $sessionSkip) {
        foreach ($name in 'Perception: sessions', 'Perception: agent runs', 'Perception: session outputs', 'Consumption: agent outcomes') {
            Write-Source -Source $name -File '' -Rows @() -Started (Get-Date) -Request 'GET /beta/security/agenticSecurity/sessions' -ErrorText $sessionSkip -Status 'skipped'
        }
    } elseif ($Skip -notcontains 'Sessions') {
        $started = Get-Date
        $listed = $false
        $errors = @(); $sessionRows = @(); $runRows = @(); $outputRows = @()
        $agentAppIds = @($agents | Where-Object { $_.EntraAgentID } | ForEach-Object { "$($_.EntraAgentID)" })
        try {
            $sessions = @(Get-PerceptionSessionList -Start $now.AddDays(-$Days) -End $now | Sort-Object { [datetime]$_.createdDateTime } -Descending | Select-Object -First $MaxSessions)
            $listed = $true
            foreach ($s in $sessions) {
                $detail = Get-SessionDetail -SessionRecord $s -Download:$DownloadOutputs -Folder (Join-Path $script:PackDir 'session-outputs')
                if ($AgentName -and -not ($detail.RawRuns | Where-Object { (Get-AgentDisplayName $_.agent.displayName) -eq $AgentName -or $agentAppIds -contains "$($_.agent.applicationId)" })) { continue }
                $sessionRows += $detail.Row; $runRows += $detail.Runs; $outputRows += $detail.Outputs
                $errors += @($detail.Errors | ForEach-Object { "$($s.id) $_" })
            }
        } catch { $errors += $_.Exception.Message }
        $request = 'GET /beta/security/agenticSecurity/sessions, agentRuns, inputs, outputs'
        Write-Source -Source 'Perception: sessions' -File 'perception-sessions.csv' -Rows $sessionRows -Started $started -Request $request -ErrorText ($errors -join ' | ')
        if (-not $listed) {
            foreach ($name in 'Perception: agent runs', 'Perception: session outputs', 'Consumption: agent outcomes') {
                Write-Source -Source $name -File '' -Rows @() -Started (Get-Date) -Request $request -ErrorText 'Needs the session list, which could not be read.' -Status 'skipped'
            }
        } else {
            Write-Source -Source 'Perception: agent runs' -File 'perception-agent-runs.csv' -Rows $runRows -Started $started -Request $request
            Write-Source -Source 'Perception: session outputs' -File 'perception-session-outputs.csv' -Rows $outputRows -Started $started -Request $request
            $started = Get-Date
            $request = 'Succeeded agent runs from the sessions API, one outcome each'
            try {
                $outcomes = @(Get-OutcomeRows -Runs $runRows -Card $card)
                $note = if ($card) { 'Estimated from your rate card; the Cost & usage page in the Defender portal is the record of actual spend.' } else { '' }
                Write-Source -Source 'Consumption: agent outcomes' -File 'consumption-agent-outcomes.csv' -Rows $outcomes -Started $started -Request $request -ErrorText $note -Status $(if ($card) { 'estimate' })
            } catch { Write-Source -Source 'Consumption: agent outcomes' -File '' -Rows @() -Started $started -Request $request -ErrorText $_.Exception.Message }
        }
    }

    if ($Skip -notcontains 'Identities' -and $agents) {
        $started = Get-Date
        $rows = @($agents | ForEach-Object { Get-AgentIdentityRow $_ })
        Write-Source -Source 'Entra: identities' -File 'entra-identities.csv' -Rows $rows -Started $started -Request 'GET /beta/servicePrincipals, owners, sponsors; /beta/users, sponsors'
    }

    if ($Skip -notcontains 'SignIns' -and $agents) {
        $started = Get-Date
        $errors = @(); $rows = @()
        foreach ($a in $agents) { try { $rows += @(Get-AgentSignInRows -Agent $a -Since $since -Max $MaxSignInsPerAgent) } catch { $errors += "$($a.AgentName): $($_.Exception.Message)" } }
        Write-Source -Source 'Entra: sign-ins' -File 'entra-signins.csv' -Rows @($rows | Sort-Object CreatedDateTime) -Started $started -Request "GET /beta/auditLogs/signIns since $since" -ErrorText ($errors -join ' | ')
    }

    if ($Skip -notcontains 'DirectoryAudits' -and $agents) {
        $started = Get-Date
        $errors = @(); $rows = @()
        foreach ($a in $agents) { try { $rows += @(Get-AgentDirectoryAuditRows -Agent $a -Since $since) } catch { $errors += "$($a.AgentName): $($_.Exception.Message)" } }
        Write-Source -Source 'Entra: directory audits' -File 'entra-directory-audits.csv' -Rows @($rows | Sort-Object ActivityDateTime) -Started $started -Request "GET /v1.0/auditLogs/directoryAudits since $since" -ErrorText ($errors -join ' | ')
    }

    $auditSkip = Get-ScopeSkipReason 'AuditLogsQuery.Read.All'
    if ($Skip -notcontains 'Audit' -and $auditSkip) {
        Write-Source -Source 'Audit: setup, triggers, roles' -File '' -Rows @() -Started (Get-Date) -Request 'POST /v1.0/security/auditLog/queries' -ErrorText $auditSkip -Status 'skipped'
    } elseif ($Skip -notcontains 'Audit') {
        $start = $now.AddDays(-$AuditDays)
        $keys = @($agents | ForEach-Object { $_.PerceptionAgentId, $_.EntraAgentID, $_.AgentUserId, $_.AgentUserUpn } | Where-Object { $_ })
        $started = Get-Date
        $request = "POST /v1.0/security/auditLog/queries, $AuditDays days, setup operations"
        try {
            Write-Host 'Searching the Purview audit log; this takes a few minutes...' -ForegroundColor DarkGray
            $result = Invoke-AuditSearch -Start $start -End $now -Operations $script:SetupOperations
            $rows = $result.Rows
            if ($AgentName -and $keys) { $rows = @($rows | Where-Object { $r = $_; $keys | Where-Object { $r.AuditData -match [regex]::Escape($_) } | Select-Object -First 1 }) }
            Write-Source -Source 'Audit: setup, triggers, roles' -File 'audit-setup-records.csv' -Rows $rows -Started $started -Request $request -ErrorText $result.Note -Status $(if ($result.Note) { 'partial' })
        } catch { Write-Source -Source 'Audit: setup, triggers, roles' -File '' -Rows @() -Started $started -Request $request -ErrorText $_.Exception.Message }
        if ($IncludeToolRunsFromAudit) {
            $started = Get-Date
            $request = "POST /v1.0/security/auditLog/queries, $AuditDays days, SentinelAIToolRunCompleted by agent users"
            $upns = @($agents | Where-Object { $_.AgentUserUpn } | ForEach-Object { $_.AgentUserUpn } | Select-Object -Unique)
            if (-not $upns) {
                Write-Source -Source 'Audit: tool runs' -File '' -Rows @() -Started $started -Request $request -Status 'skipped' -ErrorText 'No agent user is known yet: agent users appear once an agent has run, and in IdentityInfo up to a day after it is set up.'
            } else { try {
                $result = Invoke-AuditSearch -Start $start -End $now -Operations @('SentinelAIToolRunCompleted') -UserPrincipalNames $upns
                Write-Source -Source 'Audit: tool runs' -File 'audit-tool-runs.csv' -Rows $result.Rows -Started $started -Request $request -ErrorText $result.Note -Status $(if ($result.Note) { 'partial' })
            } catch { Write-Source -Source 'Audit: tool runs' -File '' -Rows @() -Started $started -Request $request -ErrorText $_.Exception.Message } }
        }
    }
    @($agents).Count
}

function Invoke-SessionCollect {
    param([string]$SessionId, [switch]$WithTranscript)
    $now = (Get-Date).ToUniversalTime()
    $started = Get-Date
    $request = "GET /beta/security/agenticSecurity/sessions/$SessionId, agentRuns, inputs, outputs"
    $record = $null; $runs = @()
    $skipReason = if ($Skip -contains 'Sessions') { 'Left out with -Skip Sessions.' } else { Get-ScopeSkipReason 'Perception.Read.All' }
    if ($skipReason) {
        Write-Source -Source 'Perception: session' -File '' -Rows @() -Started $started -Request $request -ErrorText "$skipReason The hunting sources below still run on the session id." -Status 'skipped'
    } else { try {
        $record = Invoke-Graph -Uri "$script:GraphBeta/security/agenticSecurity/sessions/$SessionId"
        $detail = Get-SessionDetail -SessionRecord $record -Download:(-not $NoOutputs) -Folder (Join-Path $script:PackDir 'session-outputs')
        $runs = @($detail.RawRuns)
        Write-Source -Source 'Perception: session' -File 'perception-session.csv' -Rows @($detail.Row) -Started $started -Request $request -ErrorText ($detail.Errors -join ' | ')
        Write-Source -Source 'Perception: agent runs' -File 'perception-agent-runs.csv' -Rows $detail.Runs -Started $started -Request $request
        Write-Source -Source 'Perception: session outputs' -File 'perception-session-outputs.csv' -Rows $detail.Outputs -Started $started -Request $request
    } catch {
        Write-Source -Source 'Perception: session' -File '' -Rows @() -Started $started -Request $request -ErrorText "$($_.Exception.Message) The hunting sources below still run on the session id."
    } }

    $window = if ($record) { Get-SessionWindow -SessionRecord $record -Runs $runs -Now $now } else { $null }
    if ($window -and $window.OlderThanHunting) {
        if ($WithTranscript) { Write-TranscriptSources -SessionId $SessionId }
        foreach ($name in 'perception-sessions', 'perception-session-trail', 'perception-session-tools', 'perception-agent-policy-changes') {
            Write-Source -Source "Hunting: $name" -File '' -Rows @() -Started (Get-Date) -Request "runHuntingQuery $name.kql" -ErrorText 'The session started more than 30 days ago, beyond what Advanced Hunting keeps.' -Status 'skipped'
        }
        return
    }
    if ($WithTranscript) { Write-TranscriptSources -SessionId $SessionId }
    $days = if ($window) { $window.Days } else { 30 }
    $null = Invoke-HuntingSource -Name 'perception-sessions' -Days $days -Parameters @{ sessionId = $SessionId }
    $trail = @(Invoke-HuntingSource -Name 'perception-session-trail' -Days 30 -Parameters @{ sessionId = $SessionId; window = "${days}d" })
    $null = Invoke-HuntingSource -Name 'perception-session-tools' -Days $days -Parameters @{ sessionId = $SessionId }
    # Without the session record, the trail's first and last records give the window for the policy changes.
    if (-not $window -and $trail) {
        $times = @($trail | Where-Object { $_.Timestamp } | ForEach-Object { ([datetime]$_.Timestamp).ToUniversalTime() })
        if ($times) { $window = [pscustomobject]@{ Start = ($times | Measure-Object -Minimum).Minimum.AddMinutes(-5); End = ($times | Measure-Object -Maximum).Maximum.AddMinutes(5); Days = $days } }
    }
    if ($window) {
        $s = $window.Start; $e = $window.End
        $null = Invoke-HuntingSource -Name 'perception-agent-policy-changes' -Days $days -Filter { Test-InWindow -Value $_.Timestamp -Start $s -End $e }.GetNewClosure()
    } else {
        Write-Source -Source 'Hunting: perception-agent-policy-changes' -File '' -Rows @() -Started (Get-Date) -Request 'runHuntingQuery perception-agent-policy-changes.kql' -ErrorText 'No session record or trail gave the time the session ran.' -Status 'skipped'
    }
}

function Complete-Pack {
    param([string]$Mode, [hashtable]$Parameters, [datetime]$Started, [string]$Note)
    $script:Sources | Export-Csv -LiteralPath (Join-Path $script:PackDir '_summary.csv') -Encoding utf8
    $context = if ($script:ContextInfo) { $script:ContextInfo } else { try { Get-MgContext } catch { $null } }
    $manifest = New-Manifest -Mode $Mode -Parameters $Parameters -Started $Started -Context $context -Sources $script:Sources.ToArray() -Files @(Get-PackFiles $script:PackDir)
    $manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $script:PackDir 'manifest.json') -Encoding utf8
    $counts = $script:Sources | Group-Object Status | ForEach-Object { "$($_.Count) $($_.Name)" }
    Write-Host ''
    Write-Host ("Sources: {0}. {1}" -f ($counts -join ', '), $Note)
    $result = $script:PackDir
    if ($Zip) {
        $zipPath = "$($script:PackDir).zip"
        Compress-Archive -Path (Join-Path $script:PackDir '*') -DestinationPath $zipPath -Force
        $result = $zipPath
    }
    $script:LastPack = $result
    Write-Host "Evidence pack: $result" -ForegroundColor Cyan
    Write-Host 'The pack holds tenant data. Keep it where your evidence handling rules allow.' -ForegroundColor DarkGray
}

# ---------------------------------------------------------------------------------------------
# Perception MCP: the session transcript. The MCP server is the only documented source of what agents said and did inside a
# session: their messages, tool requests and outputs, and permission requests and answers. It takes a delegated token for the
# Security Copilot API, a different resource from Microsoft Graph, so it needs a sign-in of its own.
# Read-only: only the tools below can be called; starting or stopping a session is refused.
# ---------------------------------------------------------------------------------------------
$script:McpEndpoint = 'https://perception.microsoft.com/mcp'
$script:McpScope = 'https://api.securitycopilot.microsoft.com/Perception.Operate.All'
$script:GraphCliClientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'
$script:McpReadTools = @('list_playbooks', 'list_sessions', 'get_session', 'list_agent_runs', 'get_agent_run', 'get_agent_run_messages', 'list_outputs', 'read_output', 'get_session_summary')
$script:McpRequestId = 0

# The sign-in library ships with the Graph module; it is loaded from there when the Graph module has not loaded it yet.
function Initialize-Msal {
    if ('Microsoft.Identity.Client.PublicClientApplicationBuilder' -as [type]) { return }
    $module = Get-Module Microsoft.Graph.Authentication
    if (-not $module) { $module = Get-Module -ListAvailable Microsoft.Graph.Authentication | Sort-Object Version -Descending | Select-Object -First 1 }
    if (-not $module) { throw 'The Microsoft.Graph.Authentication module is needed for the transcript sign-in.' }
    # MSAL needs Microsoft.IdentityModel.Abstractions loaded first; the module ships a newer version than MSAL names, which .NET accepts.
    if (-not ([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -eq 'Microsoft.IdentityModel.Abstractions' })) {
        Add-Type -Path (Join-Path $module.ModuleBase 'Dependencies/Microsoft.IdentityModel.Abstractions.dll')
    }
    Add-Type -Path (Join-Path $module.ModuleBase 'Dependencies/Core/Microsoft.Identity.Client.dll')
}

# A token for the Perception MCP server. A token still valid for five minutes is reused, then a silent refresh is tried, then the
# Microsoft sign-in page opens in the browser. The Graph module's sign-in cannot be reused: it holds Graph tokens only.
function Get-PerceptionMcpToken {
    param([string]$Tenant = 'organizations', [string]$Client = $script:GraphCliClientId, [string]$LoginHint, [int]$TimeoutMinutes = 5)
    if ($script:McpAccessToken) { return $script:McpAccessToken }
    if ($script:McpToken -and $script:McpToken.ExpiresOn -gt (Get-Date).ToUniversalTime().AddMinutes(5)) { return $script:McpToken.AccessToken }
    Initialize-Msal
    if (-not $script:McpApp) {
        $script:McpApp = [Microsoft.Identity.Client.PublicClientApplicationBuilder]::Create($Client).WithAuthority("https://login.microsoftonline.com/$Tenant").WithRedirectUri('http://localhost').Build()
    }
    $scopes = [string[]]@($script:McpScope)
    $result = $null
    $account = @($script:McpApp.GetAccountsAsync().GetAwaiter().GetResult()) | Select-Object -First 1
    if ($account) {
        try { $result = $script:McpApp.AcquireTokenSilent($scopes, $account).ExecuteAsync().GetAwaiter().GetResult() } catch { Write-Verbose $_.Exception.Message }
    }
    if (-not $result) {
        $builder = $script:McpApp.AcquireTokenInteractive($scopes)
        if ($LoginHint) { $builder = $builder.WithLoginHint($LoginHint) }
        $cancel = [Threading.CancellationTokenSource]::new([TimeSpan]::FromMinutes($TimeoutMinutes))
        try { $result = $builder.ExecuteAsync($cancel.Token).GetAwaiter().GetResult() }
        catch { throw (Get-McpSignInHelp "$($_.Exception.Message)") }
        finally { $cancel.Dispose() }
    }
    $script:McpToken = [pscustomobject]@{ AccessToken = $result.AccessToken; ExpiresOn = $result.ExpiresOn.UtcDateTime; Account = "$($result.Account.Username)" }
    $result.AccessToken
}

function Get-McpSignInHelp {
    param([string]$Message)
    $first = $Message.Split("`n")[0].Trim()
    $hint = switch -Regex ($Message) {
        'AADSTS65001|AADSTS90094|AADSTS90008|admin' { 'Perception.Operate.All on the Security Copilot API has not been consented for this app. An administrator grants it once, for Microsoft Graph Command Line Tools or for your own app registration (-ClientId).' }
        'AADSTS650057|AADSTS500011|AADSTS650052' { 'The Security Copilot API does not accept this app. Sign in with an app registration of your own that has Perception.Operate.All (-ClientId).' }
        'AADSTS50011' { 'The app has no matching redirect URI. Add http://localhost under Authentication > Mobile and desktop applications.' }
        '(?i)cancel|timed out|timeout' { 'The transcript sign-in was not completed.' }
    }
    if ($hint) { "$hint (Original error: $first)" } else { $Message }
}

# An MCP message from a response body: plain JSON, or a server-sent event stream whose data lines hold JSON-RPC messages.
function ConvertFrom-McpPayload {
    param([string]$Text, [object]$Id)
    $trimmed = $Text.Trim()
    if ($trimmed.StartsWith('{') -or $trimmed.StartsWith('[')) { return ($trimmed | ConvertFrom-Json -Depth 64) }
    $messages = foreach ($line in $Text -split "`r?`n") {
        if ($line -match '^data:\s?(.*)$' -and $Matches[1].Trim()) { $Matches[1] | ConvertFrom-Json -Depth 64 }
    }
    $answer = @($messages | Where-Object { $_.PSObject.Properties['id'] -and "$($_.id)" -eq "$Id" }) | Select-Object -Last 1
    if ($answer) { return $answer }
    @($messages) | Select-Object -Last 1
}

function Invoke-McpRequest {
    param([string]$Method, [hashtable]$Params, [switch]$Notification)
    $body = [ordered]@{ jsonrpc = '2.0'; method = $Method }
    $id = $null
    if (-not $Notification) { $script:McpRequestId++; $id = $script:McpRequestId; $body['id'] = $id }
    if ($Params) { $body['params'] = $Params }
    $headers = @{ Authorization = "Bearer $(Get-PerceptionMcpToken)"; Accept = 'application/json, text/event-stream'; 'MCP-Protocol-Version' = '2025-06-18' }
    if ($script:McpSessionId) { $headers['Mcp-Session-Id'] = $script:McpSessionId }
    $response = Invoke-WebRequest -Method POST -Uri $script:McpEndpoint -Headers $headers -Body ($body | ConvertTo-Json -Depth 12 -Compress) -ContentType 'application/json' -TimeoutSec 180
    $session = @($response.Headers['Mcp-Session-Id']) | Select-Object -First 1
    if ($session) { $script:McpSessionId = "$session" }
    if ($Notification) { return }
    $text = if ($response.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($response.Content) } else { "$($response.Content)" }
    $message = ConvertFrom-McpPayload -Text $text -Id $id
    if ($message.PSObject.Properties['error'] -and $message.error) { throw "MCP $Method failed: $($message.error.code) $($message.error.message)" }
    $message.result
}

function Connect-PerceptionMcp {
    if ($script:McpConnected) { return }
    $script:McpSessionId = $null
    $null = Invoke-McpRequest -Method 'initialize' -Params @{ protocolVersion = '2025-06-18'; capabilities = @{}; clientInfo = @{ name = 'Perception-Audit-Console'; version = '1.0' } }
    Invoke-McpRequest -Method 'notifications/initialized' -Notification
    $script:McpConnected = $true
}

# Call one read-only MCP tool and return its structured result, or its text parsed as JSON when it is JSON.
function Invoke-McpTool {
    param([string]$Name, [hashtable]$Arguments = @{})
    if ($script:McpReadTools -notcontains $Name) { throw "The MCP tool $Name is not one this read-only tool calls." }
    Connect-PerceptionMcp
    $result = Invoke-McpRequest -Method 'tools/call' -Params @{ name = $Name; arguments = $Arguments }
    $text = (@($result.content) | Where-Object { $_.type -eq 'text' } | ForEach-Object { $_.text }) -join "`n"
    if ($result.PSObject.Properties['isError'] -and $result.isError) { throw "MCP tool $Name failed: $text" }
    if ($result.PSObject.Properties['structuredContent'] -and $null -ne $result.structuredContent) { return $result.structuredContent }
    if ($text -match '^\s*[\[{]') { try { return ($text | ConvertFrom-Json -Depth 64) } catch { Write-Verbose 'Not JSON.' } }
    [pscustomobject]@{ text = $text }
}

# Every item of a paged MCP tool, following continuationToken.
function Get-McpPaged {
    param([string]$Name, [hashtable]$Arguments = @{}, [int]$Max = 100000)
    $n = 0
    $token = $null
    do {
        $args2 = @{} + $Arguments
        if ($token) { $args2['continuationToken'] = $token }
        $page = Invoke-McpTool -Name $Name -Arguments $args2
        foreach ($v in @($page.value)) { if ($null -ne $v -and $n -lt $Max) { $v; $n++ } }
        $token = if ($page.PSObject.Properties['continuationToken']) { [string]$page.continuationToken } else { '' }
    } while ($token -and $n -lt $Max)
}

# Playbooks and the playbook each session ran. No hunting or audit record names the playbook; the Perception MCP server lists
# the playbooks with their agents and inputs, and tags each session with its playbook and how it was started.
$script:InternalAgentNames = @{ InvestigationAgent = 'Attack Investigation Agent'; WebAppRedAgent = 'Web App Pen Test Agent'; DefenderActionAgent = 'Web App Risk Reduction Agent' }

function ConvertTo-AgentDisplayName {
    param([string]$Id)
    $short = $Id -replace '^(Global\.)?Microsoft\.Defender\.', ''
    if ($script:InternalAgentNames.ContainsKey($short)) { return $script:InternalAgentNames[$short] }
    $short -creplace '([a-z])([A-Z])', '$1 $2'
}

function ConvertTo-PlaybookRow {
    param([object]$Playbook)
    $inputs = foreach ($t in @($Playbook.triggers)) {
        foreach ($i in @($t.inputs)) {
            if (-not $i) { continue }
            '{0} ({1}{2})' -f $i.displayName, (@($i.acceptedInputTypes) -join ' or '), $(if ($i.required) { ', required' } else { ', optional' })
        }
    }
    [pscustomobject][ordered]@{
        Playbook    = "$($Playbook.displayName)"
        Description = "$($Playbook.description)"
        Agents      = (@($Playbook.agents | ForEach-Object { ConvertTo-AgentDisplayName "$($_.id)" }) -join ', ')
        Inputs      = (@($inputs) -join '; ')
        Sessions    = 0
        Manual      = 0
        Automated   = 0
        NotRecorded = 0
        LastRun     = ''
        PlaybookKey = "$($Playbook.uniqueName)"
        PlaybookId  = "$($Playbook.id)"
        PortalLink  = "$($Playbook.webUrl)"
    }
}

function ConvertTo-McpSessionRow {
    param([object]$Session)
    $tags = @($Session.tags | ForEach-Object { "$_" })
    $playbook = @($tags | Where-Object { $_ -like 'playbookId=*' } | ForEach-Object { $_.Substring(11) }) | Select-Object -First 1
    $method = @($tags | Where-Object { $_ -like 'method:*' } | ForEach-Object { $_.Substring(7) }) | Select-Object -First 1
    [pscustomobject][ordered]@{
        SessionId   = "$($Session.id)"
        PlaybookKey = "$playbook"
        StartedHow  = if ($method) { "$method" } else { 'Not recorded' }
        Status      = (@("$($Session.status)", "$($Session.statusDetail)") | Where-Object { $_ }) -join ', '
        Inputs      = (@($Session.inputs | ForEach-Object { if ($_.displayName) { "$($_.displayName)" } else { "$($_.type): $($_.value)" } }) -join '; ')
        Created     = if ($Session.createdAt) { ConvertTo-UtcText ([datetimeoffset]::Parse("$($Session.createdAt)", [Globalization.CultureInfo]::InvariantCulture)) } else { '' }
        SessionName = "$($Session.displayName)"
    }
}

# Every playbook, and every session created in the last $Days days with its playbook, start method, status and inputs.
function Get-PlaybookData {
    param([int]$Days = 7)
    $playbooks = @((Invoke-McpTool -Name 'list_playbooks').value | Where-Object { $_ } | ForEach-Object { ConvertTo-PlaybookRow $_ })
    $since = (Get-Date).ToUniversalTime().AddDays(-$Days)
    $sessions = [Collections.Generic.List[object]]::new()
    $token = $null
    do {
        $arguments = @{ pageSize = 100 }
        if ($token) { $arguments['continuationToken'] = $token }
        $page = Invoke-McpTool -Name 'list_sessions' -Arguments $arguments
        $older = $false
        foreach ($s in @($page.value)) {
            if (-not $s) { continue }
            if ($s.createdAt -and [datetimeoffset]::Parse("$($s.createdAt)", [Globalization.CultureInfo]::InvariantCulture).UtcDateTime -lt $since) { $older = $true; continue }
            $sessions.Add((ConvertTo-McpSessionRow $s))
        }
        $token = if ($page.PSObject.Properties['continuationToken']) { [string]$page.continuationToken } else { '' }
    } while ($token -and -not $older)
    $names = @{}; foreach ($p in $playbooks) { $names[$p.PlaybookKey] = $p.Playbook }
    foreach ($s in $sessions) {
        $name = if ($names[$s.PlaybookKey]) { $names[$s.PlaybookKey] } elseif ($s.PlaybookKey) { '{0} (no longer listed)' -f ((Get-Culture).TextInfo.ToTitleCase(($s.PlaybookKey -replace '-', ' ')) -replace '^(\w+)', '$1') } else { '' }
        $s | Add-Member -NotePropertyName Playbook -NotePropertyValue $name -Force
    }
    foreach ($p in $playbooks) {
        $runs = @($sessions | Where-Object PlaybookKey -eq $p.PlaybookKey)
        $p.Sessions = $runs.Count
        $p.Manual = @($runs | Where-Object StartedHow -eq 'Manual').Count
        $p.NotRecorded = @($runs | Where-Object StartedHow -eq 'Not recorded').Count
        $p.Automated = $runs.Count - $p.Manual - $p.NotRecorded
        $p.LastRun = "$(@($runs | Sort-Object Created -Descending | Select-Object -First 1).Created)"
    }
    [pscustomobject]@{ Playbooks = $playbooks; Sessions = @($sessions) }
}

# Session rows from the observability records with the playbook, start method, status and inputs added where the MCP server
# returned the session.
function Merge-SessionPlaybook {
    param([object[]]$Rows, [object[]]$McpSessions)
    $byId = @{}; foreach ($m in @($McpSessions | Where-Object { $_ })) { $byId["$($m.SessionId)".ToLowerInvariant()] = $m }
    foreach ($r in @($Rows | Where-Object { $_ })) {
        $m = $byId["$($r.SessionId)".ToLowerInvariant()]
        $o = [ordered]@{ Started = $r.Started; Playbook = "$($m.Playbook)"; StartedHow = "$($m.StartedHow)"; Status = "$($m.Status)"; Inputs = "$($m.Inputs)" }
        foreach ($p in $r.PSObject.Properties) { if (-not $o.Contains($p.Name)) { $o[$p.Name] = $p.Value } }
        [pscustomobject]$o
    }
}

# A message's content as text: structured content is kept as JSON.
function ConvertTo-MessageText {
    param([object]$Content)
    if ($null -eq $Content) { return '' }
    if ($Content -is [string]) { return $Content }
    $Content | ConvertTo-Json -Compress -Depth 20
}

# One transcript message as a row. Tool requests read "[Tool Call] name(arguments)" and tool outputs "[Tool Result] name: output",
# so the tool's name is lifted into its own column. Message times come with the server's offset and are written as UTC.
function ConvertTo-TranscriptRow {
    param([object]$Message, [string]$Agent, [string]$RunId)
    $content = ConvertTo-MessageText $Message.content
    $tool = ''
    if ($content -match '^\[Tool Call\]\s+([^\s(]+)\(') { $tool = $Matches[1] }
    elseif ($content -match '^\[Tool Result\]\s+([^:\s]+):') { $tool = $Matches[1] }
    $when = $Message.timestamp
    $time = if ($when -is [datetime] -or $when -is [datetimeoffset]) { ConvertTo-UtcText $when }
            elseif ("$when") { try { ConvertTo-UtcText ([datetimeoffset]::Parse("$when", [Globalization.CultureInfo]::InvariantCulture)) } catch { "$when" } }
            else { '' }
    [pscustomobject][ordered]@{
        Timestamp = $time
        Agent     = $Agent
        Role      = "$($Message.role)"
        Type      = "$($Message.type)"
        Tool      = $tool
        Content   = $content
        Author    = if ($Message.author) { "$($Message.author.role) $($Message.author.id)".Trim() } else { '' }
        TurnId    = "$($Message.turnId)"
        Sequence  = "$($Message.sequenceId)"
        RunId     = $RunId
        MessageId = "$($Message.messageId)"
    }
}

# The approval requests in a transcript and the reply to each. An agent asks with a system message whose data carries an
# interactionId, a kind such as tool_permission, and the prompt (a Web App Pen Test plan, or a remediation action); the
# person answers with a user message carrying the same interactionId and the decision. The reply is the only record of who
# decided and what they decided.
function Get-TranscriptApproval {
    param([object[]]$Rows)
    $requests = [ordered]@{}
    $replies = @{}
    foreach ($r in @($Rows | Where-Object { $null -ne $_ })) {
        $text = "$($r.Content)".Trim()
        if (-not ($text.StartsWith('[') -or $text.StartsWith('{'))) { continue }
        try { $items = @($text | ConvertFrom-Json -Depth 32) } catch { continue }
        foreach ($i in $items) {
            if ($null -eq $i -or -not $i.PSObject.Properties['data']) { continue }
            $data = $i.data
            if ($null -eq $data -or -not $data.PSObject.Properties['interactionId']) { continue }
            $id = "$($data.interactionId)"
            if ($data.PSObject.Properties['prompt'] -or $data.PSObject.Properties['kind']) {
                if (-not $requests.Contains($id)) { $requests[$id] = [pscustomobject]@{ Row = $r; Data = $data } }
            } elseif (-not $replies.ContainsKey($id)) { $replies[$id] = [pscustomobject]@{ Row = $r; Data = $data } }
        }
    }
    foreach ($id in $requests.Keys) {
        $q = $requests[$id]
        $a = $replies[$id]
        $prompt = "$($q.Data.prompt)"
        $title = @($prompt -split "`r?`n" | ForEach-Object { ($_ -replace '^[\s#*>-]+', '' -replace '\*\*', '').Trim() } | Where-Object { $_ -match '\w' }) | Select-Object -First 1
        if ("$title".Length -gt 120) { $title = "$title".Substring(0, 117) + '...' }
        $decision = ''
        if ($a) {
            $decision = if ($a.Data.PSObject.Properties['decision']) { "$($a.Data.decision)" }
                        else { ($a.Data.PSObject.Properties | Where-Object Name -ne 'interactionId' | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '; ' }
        }
        $waited = ''
        if ($a) {
            try {
                $from = [datetimeoffset]::Parse("$($q.Row.Timestamp)", [Globalization.CultureInfo]::InvariantCulture)
                $to = [datetimeoffset]::Parse("$($a.Row.Timestamp)", [Globalization.CultureInfo]::InvariantCulture)
                $waited = [Math]::Round(($to - $from).TotalMinutes, 1)
            } catch { Write-Verbose 'Unreadable message time.' }
        }
        [pscustomobject][ordered]@{
            RequestedAt   = "$($q.Row.Timestamp)"
            Agent         = "$($q.Row.Agent)"
            Kind          = "$($q.Data.kind)"
            Request       = "$title"
            Decision      = if ($a) { $decision } else { 'No reply in the transcript' }
            DecidedAt     = if ($a) { "$($a.Row.Timestamp)" } else { '' }
            DecidedBy     = if ($a) { @("$($a.Row.Author)" -split ' ')[-1] } else { '' }
            WaitedMinutes = $waited
            InteractionId = $id
            Content       = $prompt
        }
    }
}

# The whole transcript of a session: every message of every agent run, oldest first.
function Get-SessionTranscript {
    param([string]$SessionId, [int]$MaxMessagesPerRun = 5000)
    $runs = @(Get-McpPaged -Name 'list_agent_runs' -Arguments @{ sessionId = $SessionId })
    $rows = foreach ($run in $runs) {
        $agent = if ($run.agent) { Get-AgentDisplayName "$($run.agent.displayName)" } else { '' }
        foreach ($m in (Get-McpPaged -Name 'get_agent_run_messages' -Arguments @{ sessionId = $SessionId; agentRunId = "$($run.id)"; pageSize = 200 } -Max $MaxMessagesPerRun)) {
            ConvertTo-TranscriptRow -Message $m -Agent $agent -RunId "$($run.id)"
        }
    }
    @($rows | Sort-Object Timestamp, Sequence)
}

# A token for the transcript, as data the console can keep and hand to its background work.
function Get-McpTokenInfo {
    param([string]$Tenant)
    $null = Get-PerceptionMcpToken -Tenant $Tenant
    $script:McpToken
}

# The transcript and summary of a session for the evidence pack.
function Write-TranscriptSources {
    param([string]$SessionId)
    $started = Get-Date
    $request = 'Perception MCP server: list_agent_runs, get_agent_run_messages'
    try {
        $rows = @(Get-SessionTranscript -SessionId $SessionId)
        Write-Source -Source 'Perception MCP: transcript' -File 'perception-transcript.csv' -Rows $rows -Started $started -Request $request
        $approvals = @(Get-TranscriptApproval -Rows $rows)
        Write-Source -Source 'Perception MCP: approvals' -File 'perception-approvals.csv' -Rows $approvals -Started $started -Request 'Approval requests and replies read from the transcript' -Status $(if ($approvals.Count) { 'ok' } else { 'skipped' }) -ErrorText $(if ($approvals.Count) { '' } else { 'The transcript holds no approval request.' })
    } catch { Write-Source -Source 'Perception MCP: transcript' -File '' -Rows @() -Started $started -Request $request -ErrorText "$($_.Exception.Message)" }
    $started = Get-Date
    try {
        $summary = Invoke-McpTool -Name 'get_session_summary' -Arguments @{ sessionId = $SessionId }
        $text = "$($summary.text)"
        if ($text) { Set-Content -LiteralPath (Join-Path $script:PackDir 'session-summary.md') -Value $text -Encoding utf8 }
        Write-Source -Source 'Perception MCP: session summary' -File '' -Rows @() -Started $started -Request 'Perception MCP server: get_session_summary' -Status $(if ($text) { 'ok' } else { 'skipped' }) -ErrorText $(if ($text) { 'Saved as session-summary.md' } else { 'The session has no summary.' })
    } catch { Write-Source -Source 'Perception MCP: session summary' -File '' -Rows @() -Started $started -Request 'Perception MCP server: get_session_summary' -ErrorText "$($_.Exception.Message)" }
}

# ---------------------------------------------------------------------------------------------
# Console: data. These shape query rows for the pages and hold no window code, so the tests can reach them.
# ---------------------------------------------------------------------------------------------
$script:ScriptPath = $PSCommandPath

# A query from ./queries with its parameters set, returned as rows ready for a grid.
function Invoke-NamedQuery {
    param([string]$Name, [hashtable]$Parameters = @{})
    $text = Get-QueryText $Name
    foreach ($k in $Parameters.Keys) { $text = Set-KqlParameter -Text $text -Name $k -Value $Parameters[$k] }
    @(Invoke-HuntingQuery -Text $text | ForEach-Object { ConvertTo-FlatRow $_ })
}

# Names and real types for the objects an agent touched. Hunting names most groups and service principals from the exposure
# graph, but few users and no applications or roles, so the rest are read from Microsoft Graph with the signed-in user's
# directory permissions. Graph also returns each object's real type, which explains a failed request for an id of another type,
# such as an agent identity blueprint asked for as a service principal. Without directory read permission the rows stay as
# hunting returned them.
$script:GraphTypeFamily = @{
    user = 'users'; agentUser = 'users'; group = 'groups'; servicePrincipal = 'servicePrincipals'; agentIdentity = 'servicePrincipals'
    agentIdentityBlueprintPrincipal = 'servicePrincipals'; application = 'applications'; agentIdentityBlueprint = 'applications'
    directoryRole = 'directoryRoles'; device = 'devices'; administrativeUnit = 'administrativeUnits'
}

function Get-DirectoryObjectName {
    param([string[]]$Ids)
    $found = @{}
    $ids = @($Ids | Where-Object { $_ -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
    for ($i = 0; $i -lt $ids.Count; $i += 1000) {
        $batch = @($ids[$i..([Math]::Min($i + 999, $ids.Count - 1))])
        $page = Invoke-Graph -Method POST -Uri "$script:GraphV1/directoryObjects/getByIds" -Body @{ ids = $batch }
        foreach ($o in @($page.value)) {
            if ($null -eq $o) { continue }
            $type = "$($o.'@odata.type')" -replace '^#microsoft\.graph\.', ''
            $found["$($o.id)".ToLowerInvariant()] = [pscustomobject]@{ Name = "$($o.displayName)"; Type = $type }
        }
    }
    $roles = @(Get-GraphAll "$script:GraphV1/roleManagement/directory/roleDefinitions?`$select=id,displayName,templateId")
    foreach ($r in $roles) {
        foreach ($id in @("$($r.id)", "$($r.templateId)") | Where-Object { $_ }) {
            $k = $id.ToLowerInvariant()
            if (-not $found.ContainsKey($k)) { $found[$k] = [pscustomobject]@{ Name = "$($r.displayName)"; Type = 'roleDefinition' } }
        }
    }
    $found
}

function Add-ObjectName {
    param([object[]]$Rows, [hashtable]$Found)
    foreach ($row in @($Rows | Where-Object { $null -ne $_ })) {
        $hit = $Found["$($row.ObjectId)".ToLowerInvariant()]
        $source = if ("$($row.ObjectName)") { 'Defender exposure graph' } else { '' }
        if ($hit) {
            if (-not "$($row.ObjectName)") { $row.ObjectName = $hit.Name; $source = 'Microsoft Graph' }
            $row.ObjectKind = $hit.Type
            $family = $script:GraphTypeFamily[$hit.Type]
            if ([int]"0$($row.Failed)" -gt 0 -and "$($row.FailureCodes)" -match '404' -and $family -and $row.ObjectType -notlike "*$family*" -and $row.ObjectType -notmatch '^directory(Role|Object)') {
                $words = ($hit.Type -creplace '([a-z])([A-Z])', '$1 $2').ToLowerInvariant()
                $article = if ($words -match '^[aeiou]') { 'an' } else { 'a' }
                $row.FailureMeaning = "Not found: the id is $article $words, asked for as $($row.ObjectType)"
            }
        }
        elseif (-not "$($row.ObjectName)" -and [int]"0$($row.Failed)" -gt 0 -and [int]"0$($row.Succeeded)" -eq 0) {
            $row.ObjectName = '(not in the directory)'
        }
        $row | Add-Member -NotePropertyName NameSource -NotePropertyValue $source -Force
    }
    @($Rows)
}

# Incident and alert names for the objects view, from Microsoft Graph. Graph throttles both, so Add-ObjectAlertName names them
# after the view shows.
function Add-SecurityObjectName {
    param([object[]]$Rows, [string[]]$Types = @('incidents'))
    $requests = @{}
    foreach ($row in @($Rows | Where-Object { $null -ne $_ -and -not "$($_.ObjectName)" -and $Types -contains "$($_.ObjectType)" })) {
        $id = [uri]::EscapeDataString("$($row.ObjectId)")
        $requests["$($row.ObjectType)|$($row.ObjectId)"] = if ($row.ObjectType -eq 'incidents') { "/security/incidents/${id}?`$select=displayName" } else { "/security/alerts_v2/${id}?`$select=title" }
    }
    $found = if ($requests.Count) { Invoke-GraphBatch $requests } else { @{} }
    foreach ($row in @($Rows | Where-Object { $null -ne $_ })) {
        $b = $found["$($row.ObjectType)|$($row.ObjectId)"]
        if ($b) {
            $row.ObjectName = "$(@($b.title, $b.displayName) | Where-Object { $_ } | Select-Object -First 1)"
            $row.ObjectKind = if ($row.ObjectType -eq 'incidents') { 'incident' } else { 'alert' }
            $row | Add-Member -NotePropertyName NameSource -NotePropertyValue 'Microsoft Graph' -Force
        }
    }
    @($Rows)
}

function Add-ObjectAlertName {
    param([object[]]$Rows)
    try { Add-SecurityObjectName -Rows $Rows -Types 'incidents', 'alerts_v2' }
    catch { Write-Verbose "Alert names from Graph not available: $($_.Exception.Message)"; @($Rows) }
}

function Invoke-ObjectsTouchedQuery {
    param([string]$Name, [hashtable]$Parameters = @{})
    $rows = @(Invoke-NamedQuery -Name $Name -Parameters $Parameters)
    if (-not $rows -or $rows[0].PSObject.Properties.Name -notcontains 'ObjectId') { return $rows }
    try {
        $directoryIds = @($rows | Where-Object { $_.ObjectType -notin 'incidents', 'alerts_v2' } | ForEach-Object { "$($_.ObjectId)" })
        $found = if ($directoryIds.Count) { Get-DirectoryObjectName -Ids $directoryIds } else { @{} }
        $rows = Add-ObjectName -Rows $rows -Found $found
    }
    catch { Write-Verbose "Object names from Graph not available: $($_.Exception.Message)" }
    @($rows)
}

# Several Graph reads in one request, 20 at a time. Returns each response body by the key it was asked under; reads that fail
# are left out.
function Invoke-GraphBatch {
    param([hashtable]$Requests)
    # A read throttled inside a batch comes back as 429 while the batch itself succeeds, so those reads are sent again after the
    # wait Graph asks for.
    $out = @{}
    $pending = [Collections.Generic.List[string]]::new([string[]]@($Requests.Keys))
    for ($round = 1; $pending.Count -and $round -le 5; $round++) {
        $retry = [Collections.Generic.List[string]]::new()
        $wait = 0
        for ($i = 0; $i -lt $pending.Count; $i += 20) {
            $chunk = @($pending[$i..([Math]::Min($i + 19, $pending.Count - 1))])
            $n = 0; $byId = @{}
            $body = @{ requests = @($chunk | ForEach-Object { $n++; $byId["$n"] = $_; @{ id = "$n"; method = 'GET'; url = $Requests[$_] } }) }
            $resp = Invoke-Graph -Method POST -Uri "$script:GraphV1/`$batch" -Body $body
            foreach ($r in @($resp.responses)) {
                if (-not $r) { continue }
                $key = $byId["$($r.id)"]
                if ([int]$r.status -eq 200) { $out[$key] = $r.body }
                elseif ([int]$r.status -in 429, 503, 504) {
                    $retry.Add($key)
                    $after = 0; if ($r.headers -and [int]::TryParse("$($r.headers.'Retry-After')", [ref]$after)) { $wait = [Math]::Max($wait, $after) }
                }
            }
        }
        $pending = $retry
        if ($pending.Count) { Wait-Responsive ([Math]::Max($wait, 5 * $round)) }
    }
    $out
}

# Names for the work items an agent handled that hunting could not name: alerts older than AlertInfo keeps, incidents,
# threat intelligence articles and users, read from Microsoft Graph with the signed-in user's permissions.
function Add-WorkItemName {
    param([object[]]$Rows, [string[]]$Types = @('Incident', 'Threat intelligence article', 'User', 'Group', 'Service principal', 'Application', 'Directory role', 'Role definition', 'Administrative unit'))
    $directoryTypes = @('User', 'Group', 'Service principal', 'Application', 'Directory role', 'Role definition', 'Administrative unit', 'Device')
    $directoryIds = @($Rows | Where-Object { $null -ne $_ -and -not "$($_.ItemName)" -and $Types -contains "$($_.ItemType)" -and $directoryTypes -contains "$($_.ItemType)" -and "$($_.Item)" -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { "$($_.Item)" })
    $directory = @{}; $directoryRead = $false
    if ($directoryIds.Count) {
        try { $directory = Get-DirectoryObjectName -Ids $directoryIds; $directoryRead = $true }
        catch { Write-Verbose "Directory names not available: $($_.Exception.Message)" }
    }
    $requests = @{}
    foreach ($row in @($Rows | Where-Object { $null -ne $_ -and -not "$($_.ItemName)" -and $Types -contains "$($_.ItemType)" })) {
        $id = [uri]::EscapeDataString("$($row.Item)")
        $url = switch ("$($row.ItemType)") {
            'Alert' { "/security/alerts_v2/${id}?`$select=title,severity,serviceSource" }
            'Incident' { "/security/incidents/${id}?`$select=displayName,severity,status" }
            'Threat intelligence article' { "/security/threatIntelligence/articles/${id}?`$select=title" }
            default { $null }
        }
        if ($url) { $requests["$($row.ItemType)|$($row.Item)"] = $url }
    }
    $found = if ($requests.Count) { Invoke-GraphBatch $requests } else { @{} }
    foreach ($row in @($Rows | Where-Object { $null -ne $_ })) {
        $source = if ($row.PSObject.Properties.Name -contains 'NameSource' -and "$($row.NameSource)") { $row.NameSource } elseif ("$($row.ItemName)") { 'Defender hunting' } else { '' }
        $b = $found["$($row.ItemType)|$($row.Item)"]
        $dir = if ($directoryTypes -contains "$($row.ItemType)" -and "$($row.Item)") { $directory["$($row.Item)".ToLowerInvariant()] }
        if ($dir -and -not "$($row.ItemName)") {
            $row.ItemName = $dir.Name
            if (-not "$($row.Detail)") { $row.Detail = $dir.Type }
            $source = 'Microsoft Graph'
        }
        elseif ($dir) { if (-not "$($row.Detail)") { $row.Detail = $dir.Type } }
        elseif ($directoryRead -and -not "$($row.ItemName)" -and $directoryIds -contains "$($row.Item)" -and [int]"0$($row.Failed)" -gt 0) { $row.ItemName = '(not in the directory)' }
        elseif ($b) {
            $row.ItemName = "$(@($b.title, $b.displayName) | Where-Object { $_ } | Select-Object -First 1)"
            if (-not "$($row.Detail)") {
                $row.Detail = switch ("$($row.ItemType)") {
                    'Alert' { "$($b.severity) severity, $($b.serviceSource)" }
                    'Incident' { "$($b.severity) severity, $($b.status)" }
                    'User' { "$($b.userPrincipalName)" }
                    default { '' }
                }
            }
            $source = 'Microsoft Graph'
        }
        $row | Add-Member -NotePropertyName NameSource -NotePropertyValue $source -Force
    }
    @($Rows)
}

function Invoke-WorkItemsQuery {
    param([string]$Name, [hashtable]$Parameters = @{})
    $rows = @(Invoke-NamedQuery -Name $Name -Parameters $Parameters)
    if (-not $rows -or $rows[0].PSObject.Properties.Name -notcontains 'ItemType') { return $rows }
    try { Add-WorkItemName -Rows $rows }
    catch { Write-Verbose "Work item names from Graph not available: $($_.Exception.Message)"; $rows }
}

# Alert names from Graph, run after the view shows: Graph throttles single-alert reads hard, so several hundred alerts take
# minutes, and the rows should not wait for them.
function Add-AlertName {
    param([object[]]$Rows)
    try { Add-WorkItemName -Rows $Rows -Types 'Alert' }
    catch { Write-Verbose "Alert names from Graph not available: $($_.Exception.Message)"; @($Rows) }
}

# A JSON list from a query cell, as plain text.
function ConvertTo-ListText {
    param([object]$Value)
    if ($null -eq $Value -or "$Value" -eq '') { return '' }
    $text = "$Value"
    if ($text -notmatch '^\s*\[') { return $text }
    try { (@($text | ConvertFrom-Json) | ForEach-Object { "$_" }) -join ', ' } catch { $text }
}

function ConvertTo-Number {
    param([object]$Value)
    $n = 0.0
    if ([double]::TryParse("$Value", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$n)) { $n } else { 0 }
}

function Format-Count {
    param([double]$Value)
    if ($Value -ge 1000000) { return ('{0:0.#}M' -f ($Value / 1000000)) }
    if ($Value -ge 10000) { return ('{0:0.#}k' -f ($Value / 1000)) }
    ('{0:N0}' -f $Value)
}

# The Sessions page rows: one per session, newest first.
function ConvertTo-SessionListRow {
    param([object[]]$Rows)
    foreach ($r in @($Rows | Sort-Object { "$($_.Started)" } -Descending)) {
        [pscustomobject][ordered]@{
            Started      = $r.Started
            Minutes      = ConvertTo-Number $r.DurationMinutes
            StartedBy    = ConvertTo-ListText $r.StartedBy
            Initiation   = $r.Initiation
            Agents       = ConvertTo-ListText $r.Agents
            ToolCalls    = ConvertTo-Number $r.ToolCalls
            McpToolCalls = ConvertTo-Number $r.McpToolCalls
            SkillCalls   = ConvertTo-Number $r.SkillCalls
            FailedTools  = ConvertTo-Number $r.FailedToolCalls
            ModelCalls   = ConvertTo-Number $r.ModelCalls
            Outputs      = ConvertTo-Number $r.OutputMessages
            SessionId    = $r.SessionId
        }
    }
}

# The work each agent did in the period, most model calls first.
function Get-AgentWorkRows {
    param([object[]]$Consumption)
    foreach ($g in @($Consumption | Group-Object Agent)) {
        $sum = { param($n) ($g.Group | ForEach-Object { ConvertTo-Number $_.$n } | Measure-Object -Sum).Sum }
        [pscustomobject][ordered]@{
            Agent          = $g.Name
            Days           = @($g.Group | Select-Object -ExpandProperty Day -Unique).Count
            Sessions       = & $sum 'Sessions'
            ModelCalls     = & $sum 'ModelCalls'
            ToolCalls      = & $sum 'ToolCalls'
            McpToolCalls   = & $sum 'McpToolCalls'
            FailedTools    = & $sum 'FailedToolCalls'
            OutputMessages = & $sum 'OutputMessages'
            ActiveMinutes  = & $sum 'ActiveMinutes'
        }
    }
}

# The Home cards. A dataset that has not arrived is $null and its card says so; one that failed shows why.
function Get-HomeCards {
    param([hashtable]$Data, [hashtable]$Errors = @{})
    $state = {
        param([string]$Key)
        if ($Errors.ContainsKey($Key)) { return 'failed' }
        if (-not $Data.ContainsKey($Key) -or $null -eq $Data[$Key]) { return 'loading' }
        'ready'
    }
    $card = {
        param([string]$Key, [string]$Title, [string]$Target, [scriptblock]$Fill)
        $s = & $state $Key
        $value = '...'; $note = 'Loading'
        if ($s -eq 'failed') { $value = '-'; $note = "Not available: $($Errors[$Key])" }
        elseif ($s -eq 'ready') { $v = & $Fill @($Data[$Key]); $value = $v[0]; $note = $v[1] }
        [pscustomobject]@{ Key = $Key; Title = $Title; Value = $value; Note = $note; Target = $Target }
    }
    & $card 'sessions' 'Sessions' 'Sessions' {
        param($rows)
        $byPerson = @($rows | Where-Object { (ConvertTo-ListText $_.StartedBy) -ne '' }).Count
        (Format-Count $rows.Count), ('{0} started by a person, {1} by an agent or automation' -f $byPerson, ($rows.Count - $byPerson))
    }
    & $card 'sessions' 'People who ran agents' 'Sessions' {
        param($rows)
        $people = @($rows | ForEach-Object { (ConvertTo-ListText $_.StartedBy) -split ',\s*' } | Where-Object { $_ } | Select-Object -Unique)
        (Format-Count $people.Count), 'Distinct users who started a session'
    }
    & $card 'consumption' 'Model calls' 'Sessions' {
        param($rows)
        $calls = ($rows | ForEach-Object { ConvertTo-Number $_.ModelCalls } | Measure-Object -Sum).Sum
        $failed = ($rows | ForEach-Object { ConvertTo-Number $_.FailedModelCalls } | Measure-Object -Sum).Sum
        (Format-Count $calls), ('{0} failed' -f (Format-Count $failed))
    }
    & $card 'consumption' 'Tool calls' 'Activity|All tool calls per agent' {
        param($rows)
        $calls = ($rows | ForEach-Object { ConvertTo-Number $_.ToolCalls } | Measure-Object -Sum).Sum
        $mcp = ($rows | ForEach-Object { ConvertTo-Number $_.McpToolCalls } | Measure-Object -Sum).Sum
        $failed = ($rows | ForEach-Object { ConvertTo-Number $_.FailedToolCalls } | Measure-Object -Sum).Sum
        (Format-Count $calls), ('{0} to MCP servers, {1} failed' -f (Format-Count $mcp), (Format-Count $failed))
    }
    & $card 'inventory' 'Agents' 'Agents' {
        param($rows)
        $agents = @($rows | Where-Object { $_.AgentName -and $_.AgentName -ne 'Unresolved agent user' })
        $risky = @($agents | Where-Object { (ConvertTo-ListText $_.ActiveRiskIndicators) -ne '' })
        (Format-Count $agents.Count), ('{0} with an active risk indicator' -f $risky.Count)
    }
    & $card 'mcpClients' 'MCP and API clients' 'Activity|MCP and API clients' {
        param($rows)
        $users = @($rows | Select-Object -ExpandProperty User -ErrorAction SilentlyContinue | Select-Object -Unique)
        $apps = @($rows | Select-Object -ExpandProperty Application -ErrorAction SilentlyContinue | Select-Object -Unique)
        (Format-Count $users.Count), ('Users signing in from {0}' -f $(if ($apps) { $apps -join ', ' } else { 'no client outside the portals' }))
    }
    # Playbooks need the MCP sign-in, so this card waits for the user instead of showing Loading.
    if ($Data.ContainsKey('playbooks') -or $Errors.ContainsKey('playbooks')) {
        & $card 'playbooks' 'Playbooks' 'Playbooks' {
            param($rows)
            $sessions = ($rows | ForEach-Object { ConvertTo-Number $_.Sessions } | Measure-Object -Sum).Sum
            $top = @($rows | Sort-Object { ConvertTo-Number $_.Sessions } -Descending | Select-Object -First 1)
            (Format-Count $rows.Count), ('{0} sessions in the period; most run: {1} ({2})' -f (Format-Count $sessions), $top[0].Playbook, $top[0].Sessions)
        }
    }
    else { [pscustomobject]@{ Key = 'playbooks'; Title = 'Playbooks'; Value = '-'; Note = 'Select to load them from the Perception MCP server (browser sign-in)'; Target = 'Playbooks' } }
    & $card 'policyChanges' 'Changes made by agents' 'Changes|Changes made by agents' {
        param($rows)
        (Format-Count $rows.Count), 'Entra, Conditional Access, PIM and Intune changes by Perception agents'
    }
}

# Permission rows for the Coverage page, from what the sign-in holds.
function Get-PermissionRows {
    param([string[]]$Granted)
    $uses = [ordered]@{
        'ThreatHunting.Read.All'  = 'Every hunting query: sessions, timelines, tools, consumption'
        'Perception.Read.All'     = 'Session records, inputs, agent runs, output files, agent outcomes'
        'Application.Read.All'    = 'Agent identities, owners and sponsors'
        'User.Read.All'           = 'Agent users and their sponsors'
        'AuditLog.Read.All'       = 'Entra sign-ins and directory audits for each agent'
        'AuditLogsQuery.Read.All' = 'Purview audit search (also needs an audit role)'
    }
    foreach ($k in $uses.Keys) {
        [pscustomobject][ordered]@{ Area = 'Permission'; Check = $k; Status = $(if ($Granted -contains $k) { 'Available' } else { 'Not consented' }); Detail = $uses[$k] }
    }
}

# Live checks for the Coverage page: which records arrive and which sources answer. Runs as background work.
function Get-CoverageProbeRows {
    $count = {
        param([string]$Text)
        $r = @(Invoke-HuntingQuery -Text $Text)
        # Graph puts a "<column>@odata.type" property before the value, so the count is the first property without one.
        if ($r) { ConvertTo-Number ($r[0].PSObject.Properties | Where-Object Name -notlike '*@odata.type' | Select-Object -First 1).Value } else { 0 }
    }
    $probe = {
        param([string]$Area, [string]$Check, [scriptblock]$Test)
        try { $detail = & $Test; [pscustomobject][ordered]@{ Area = $Area; Check = $Check; Status = 'Available'; Detail = "$detail" } }
        catch {
            $m = "$($_.Exception.Message)"
            $status = if ($m -match 'Failed to resolve table|could not be resolved|not available') { 'Not connected' } elseif ($m -match 'Forbidden|403|Authorization|denied') { 'No access' } else { 'Failed' }
            [pscustomobject][ordered]@{ Area = $Area; Check = $Check; Status = $status; Detail = $m.Split("`n")[0] }
        }
    }
    & $probe 'Records' 'Agent 365 observability' { '{0:N0} Perception records in the last day' -f (& $count 'CloudAppEvents | where Timestamp > ago(1d) and ActionType in ("InvokeAgent", "ExecuteToolBySDK", "InferenceCall", "AISpanOutput") | where coalesce(tostring(RawEventData.TargetAgentName), tostring(RawEventData.AgentName)) startswith "Global.Microsoft.Defender." | count') }
    & $probe 'Records' 'Agent tool runs (audit)' { '{0:N0} tool runs by agent users in the last day' -f (& $count 'CloudAppEvents | where Timestamp > ago(1d) and ActionType == "SentinelAIToolRunCompleted" | where tostring(RawEventData.UserId) startswith "SecurityCopilotAgentUser-" | count') }
    & $probe 'Records' 'Graph requests (GraphAPIAuditEvents)' { '{0:N0} requests in the last day' -f (& $count 'GraphAPIAuditEvents | where Timestamp > ago(1d) | count') }
    & $probe 'Records' 'Entra sign-ins (EntraIdSignInEvents)' { '{0:N0} sign-ins in the last day' -f (& $count 'EntraIdSignInEvents | where Timestamp > ago(1d) | count') }
    foreach ($t in 'AuditLogs', 'IntuneAuditLogs', 'MicrosoftGraphActivityLogs') {
        $table = $t
        & $probe 'Workspace table' $table { '{0:N0} records in the last day' -f (& $count "$table | where TimeGenerated > ago(1d) | count") }
    }
    if (Get-ScopeSkipReason 'Perception.Read.All') {
        [pscustomobject][ordered]@{ Area = 'API'; Check = 'Perception sessions API'; Status = 'Not consented'; Detail = 'Perception.Read.All is not consented, so session records, agent runs and output files are not available' }
    } else {
        & $probe 'API' 'Perception sessions API' { $null = Invoke-Graph -Uri "$script:GraphBeta/security/agenticSecurity/sessions?`$top=1"; 'Answers' }
    }
    if (Get-ScopeSkipReason 'AuditLog.Read.All') {
        [pscustomobject][ordered]@{ Area = 'API'; Check = 'Entra sign-in and audit logs'; Status = 'Not consented'; Detail = 'AuditLog.Read.All is not consented' }
    } else {
        & $probe 'API' 'Entra sign-in and audit logs' { $null = Invoke-Graph -Uri "$script:GraphBeta/auditLogs/signIns?`$top=1"; 'Answers' }
    }
}

# One session's record from the sessions API, as Field and Value rows for the Summary tab.
function Get-SessionRecordRows {
    param([string]$SessionId)
    $reason = Get-ScopeSkipReason 'Perception.Read.All'
    if ($reason) { return @([pscustomobject]@{ Field = 'Session record'; Value = $reason }) }
    $record = Invoke-Graph -Uri "$script:GraphBeta/security/agenticSecurity/sessions/$SessionId"
    $detail = Get-SessionDetail -SessionRecord $record
    foreach ($p in $detail.Row.PSObject.Properties) { [pscustomobject]@{ Field = $p.Name; Value = "$($p.Value)" } }
    foreach ($r in $detail.Runs) { [pscustomobject]@{ Field = "Agent run: $($r.AgentName)"; Value = "$($r.Status) $($r.StatusDetail), $($r.DurationMs) ms" } }
}

# An evidence pack made from the console: the same collection the command line runs.
function Invoke-ConsolePack {
    param([string]$Mode, [string]$SessionId, [int]$Days = 7, [string]$Folder)
    $withTranscript = [bool]$script:McpAccessToken
    $script:Sources = New-Object 'System.Collections.Generic.List[object]'
    $script:LastPack = ''
    $started = Get-Date
    $stamp = '{0:yyyyMMdd-HHmmss}' -f $started
    # The collection functions read these as the command line's parameters. Set here, they are the nearest ones those functions see.
    $Skip = @(); $NoOutputs = $false; $Zip = $false
    $AuditDays = $Days; $AgentName = ''; $IncludeToolRunsFromAudit = $false; $DownloadOutputs = $false; $RateCard = ''
    $MaxSessions = 500; $MaxSignInsPerAgent = 2000
    $null = $Skip, $NoOutputs, $Zip, $AuditDays, $AgentName, $IncludeToolRunsFromAudit, $DownloadOutputs, $RateCard, $MaxSessions, $MaxSignInsPerAgent
    if ($Mode -eq 'Session') {
        $script:PackDir = New-PackFolder -Requested $Folder -Name "session-$SessionId-$stamp"
        Invoke-SessionCollect -SessionId $SessionId -WithTranscript:$withTranscript
        Complete-Pack -Mode 'Session' -Parameters @{ SessionId = $SessionId; Source = 'console'; Transcript = $withTranscript } -Started $started -Note ''
    } else {
        $script:PackDir = New-PackFolder -Requested $Folder -Name "collect-$stamp"
        $null = Invoke-Collect
        Complete-Pack -Mode 'Collect' -Parameters @{ Days = $Days; Source = 'console' } -Started $started -Note ''
    }
    [pscustomobject]@{ Path = $script:LastPack; Sources = $script:Sources.ToArray() }
}

# Rows of a grid that match a search: any cell containing the text, in any case.
function Select-MatchingRows {
    param([object[]]$Rows, [string]$Text, [string]$Column, [string]$Value)
    # Nulls are dropped: an empty result passed as an argument arrives as $null, which would show as one blank grid row.
    $out = @($Rows | Where-Object { $null -ne $_ })
    if ($Column -and $Value -and $Value -ne 'All') { $out = @($out | Where-Object { "$($_.$Column)" -eq $Value }) }
    if ($Text) { $out = @($out | Where-Object { $r = $_; @($r.PSObject.Properties | Where-Object { "$($_.Value)" -like "*$Text*" }).Count -gt 0 }) }
    $out
}

# The views of the Activity and Changes pages: the query behind each, whether it takes an agent name, and the most days it reads.
function Get-QueryViews {
    param([string]$Page)
    $views = @(
        [pscustomobject]@{ Page = 'Activity'; Label = 'All tool calls per agent'; Query = 'perception-agent-tool-spans'; AgentParameter = $true; MaxDays = 30; Note = 'Every tool each agent called, its own MCP and sandbox tools included, from the Agent 365 observability records: calls, failures, duration and sessions. These records carry no tool arguments. Double-click a row, or select it and Calls..., for each call with its session.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'Failed tool calls'; Query = 'perception-agent-tool-failures'; AgentParameter = $true; MaxDays = 30; Note = 'Each failed tool call and what failed: the Defender data tool run behind it, with its failure reason and input (such as a hunting query with an unknown column, an invalid IP address or a file not found), or the Microsoft Graph requests made while it ran, with the object and status. The tool records hold only a generic error, so these are matched by agent, tool and time; when tools run in parallel a match can belong to another call.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'Risk indicators per agent'; Query = 'perception-agent-risk-indicators'; AgentParameter = $true; MaxDays = 30; Note = 'The risk indicators Defender keeps on each agent in the Agent 365 registry: severity, title, whether it is an exposure (a weakness, such as a compromised owner) or blast radius (how much harm misuse could do, such as a critical resource), the description, the evidence behind it and when it was last updated. Evidence can name people. Defender shows the same indicators on the agent''s page in the Agent 365 inventory.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'What each agent worked on'; Query = 'perception-agent-work-items'; Command = 'Invoke-WorkItemsQuery'; AgentParameter = $true; MaxDays = 30; Note = 'The incidents, alerts, threat intelligence articles and profiles, devices, files, IP addresses, users, groups, service principals, applications, roles, indicators and emails each agent read or named: from its Graph requests, its Defender data tool inputs, alert ids in its hunting queries, and email previews. Names come from Defender hunting, then from Microsoft Graph (NameSource). Work done only through an agent''s own tools, such as the Web App agents'' targets, is not recorded with its target.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'Objects each agent touched'; Query = 'perception-agent-objects-touched'; Command = 'Invoke-ObjectsTouchedQuery'; AgentParameter = $true; MaxDays = 30; Note = 'Every user, group, service principal, application, role and other object an agent read or changed through Microsoft Graph: its name and real type (ObjectKind), what was asked of it, and whether it worked. Names come from the Defender exposure graph, then from Microsoft Graph when you can read the directory (NameSource). FailureMeaning explains failures, such as an agent identity blueprint looked up as a service principal; "(not in the directory)" means the id does not exist. Azure resource and Key Vault reads are not recorded anywhere hunting can query.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'Tool calls with inputs'; Query = 'perception-agent-tool-calls'; AgentParameter = $true; MaxDays = 2; Note = 'Each call to a Defender data tool, such as an advanced hunting query, made as the agent user, with its input parameters, API, duration, tables read and failure. Agents that only use their own tools have none here; see All tool calls per agent. Inputs can hold queries and entity values. Limited to the last 2 days; use the Hunting page for longer.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'Defender data tools per agent'; Query = 'perception-agent-tool-activity'; AgentParameter = $false; MaxDays = 30; Note = 'Calls to Defender data tools made as the agent user, with failures, duration and APIs reached, per agent and tool.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'Actions beyond tools'; Query = 'perception-agent-actions-beyond-tools'; AgentParameter = $false; MaxDays = 30; Note = 'Mailbox access, incident tags, audit searches and other audited actions by agent users.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'Microsoft Graph requests'; Query = 'perception-agent-graph-requests'; AgentParameter = $true; MaxDays = 30; Note = 'Which Graph APIs, incidents, alerts and users each agent read, the permissions in its token, and failed requests.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'Sign-ins'; Query = 'perception-agent-signins'; AgentParameter = $false; MaxDays = 30; Note = 'What each agent user and agent identity signed in to, failures and source addresses.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'Perception API calls'; Query = 'perception-api-activity'; AgentParameter = $false; MaxDays = 30; Note = 'Who listed, created or cancelled sessions, read them or downloaded outputs through the Perception API in Microsoft Graph.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'MCP and API clients'; Query = 'perception-mcp-clients'; AgentParameter = $false; MaxDays = 30; Note = 'Clients outside the portals that signed in to the Security Copilot API, and the sessions their users started within an hour. A time correlation: no record names the client that started a session.' }
        [pscustomobject]@{ Page = 'Changes'; Label = 'Reads and changes per agent'; Query = 'perception-agent-reads-and-changes'; AgentParameter = $true; MaxDays = 30; Note = 'Whether each agent only read or also changed something, as far as the records show: Graph requests split into reads and changes, Defender data tool runs, and other audited actions by the agent user. Work done only through an agent''s own tools, such as the Web App Pen Test Agent''s requests to the application it tests, is not recorded; actions submitted or decided through the unified actions tools are counted in ActionDecisions.' }
        [pscustomobject]@{ Page = 'Changes'; Label = 'Action decisions and approvals'; Query = 'perception-agent-action-decisions'; AgentParameter = $true; MaxDays = 30; Note = 'Each action an agent reviewed, submitted or decided through the unified actions tools, and each Web App Pen Test plan the agent recorded as approved. For actions, DecidedBy is the person who signed in to the UnifiedActions application seconds before the decision, from the Entra sign-in logs; WentToAzure says whether the decision continued to Azure Resource Manager, which an approval that changes Azure does, and AzureChanges lists the changes UnifiedActions then wrote as that person. For pen test plans, which leave no sign-in, DecidedBy is the last person who invoked the session before the plan was recorded. Whether a decision was an approval or a rejection, and who gave it, are confirmed in the session transcript: open the session, load the transcript and choose Approvals.' }
        [pscustomobject]@{ Page = 'Changes'; Label = 'Changes made by agents'; Query = 'perception-agent-policy-changes'; AgentParameter = $false; MaxDays = 30; Note = 'Entra, Conditional Access, Global Secure Access, PIM and Intune changes by Perception agent identities or agent users. Needs the AuditLogs and IntuneAuditLogs tables.' }
        [pscustomobject]@{ Page = 'Changes'; Label = 'Conditional Access changes by agents'; Query = 'perception-agent-conditional-access-changes'; AgentParameter = $false; MaxDays = 30; Note = 'Conditional Access policies an agent created, changed or deleted, from the Microsoft Entra audit log: the actor, the policy, the operation and the state it set (on, off or report-only). An agent counts when Entra marks the actor as an agent, or the actor is a Perception agent identity or agent user. Changes by people and other applications are left out; run perception-agent-conditional-access-changes with agentsOnly = false on the Hunting page for every change. Needs the AuditLogs table.' }
        [pscustomobject]@{ Page = 'Changes'; Label = 'Agent setup and role changes'; Query = 'perception-agent-setup-and-role-changes'; AgentParameter = $false; MaxDays = 30; Note = 'Who enabled, edited or removed an agent or its trigger, and which roles the agent user received.' }
        [pscustomobject]@{ Page = 'Changes'; Label = 'Billing setup and budgets'; Query = 'perception-billing-changes'; AgentParameter = $false; MaxDays = 30; Note = 'Who set up or changed the Perception pay-as-you-go entitlement in Azure, and Azure budgets that may cover Perception spend.' }
    )
    @($views | Where-Object { -not $Page -or $_.Page -eq $Page })
}

# The parameters a view's query runs with: the period, capped for the view, and the agent when the query takes one.
function Get-ViewParameters {
    param([object]$View, [int]$Days, [string]$Agent)
    $p = @{ window = "$([Math]::Min($Days, $View.MaxDays))d" }
    if ($View.AgentParameter -and $Agent) { $p['agentName'] = $Agent }
    $p
}

# Rows for one agent, by whichever agent column the query returns.
function Select-AgentRows {
    param([object[]]$Rows, [string]$Agent)
    if (-not $Agent) { return @($Rows | Where-Object { $null -ne $_ }) }
    $first = @($Rows) | Select-Object -First 1
    if (-not $first) { return @() }
    $column = @('AgentName', 'Agent') | Where-Object { $first.PSObject.Properties[$_] } | Select-Object -First 1
    if (-not $column) { return @($Rows) }
    @($Rows | Where-Object { "$($_.$column)" -eq $Agent })
}

# The Agents page rows from the inventory query.
function ConvertTo-AgentListRow {
    param([object[]]$Rows)
    foreach ($r in @($Rows | Sort-Object AgentName)) {
        [pscustomobject][ordered]@{
            Agent          = $r.AgentName
            Coverage       = $r.Coverage
            RiskIndicators = ConvertTo-ListText $r.ActiveRiskIndicators
            Platform       = $r.Platform
            Lifecycle      = $r.LifecycleStatus
            AgentUser      = $r.AgentUserUpn
            Events         = ConvertTo-Number $r.Events
            AgentToolCalls = ConvertTo-Number $r.AgentToolCalls
            DataToolCalls  = ConvertTo-Number $r.ToolCalls
            LastActivity   = $r.LastActivity
            EntraAgentId   = $r.EntraAgentID
        }
    }
}

# ---------------------------------------------------------------------------------------------
# Console: background work. A query can take a minute; the window keeps working while it runs. Each piece of work runs on its own
# thread with this script's functions and the signed-in user's token, and a timer on the window hands its result back.
# ---------------------------------------------------------------------------------------------
$script:Work = New-Object 'System.Collections.Generic.List[object]'

function Get-GraphAccessToken {
    if ($script:TokenCache -and ((Get-Date) - $script:TokenCache.At).TotalMinutes -lt 20) { return $script:TokenCache.Token }
    $response = Invoke-MgGraphRequest -Method GET -Uri "$script:GraphV1/organization?`$select=id" -OutputType HttpResponseMessage -SkipHttpErrorCheck
    $token = "$($response.RequestMessage.Headers.Authorization.Parameter)"
    if (-not $token) { throw 'No access token could be read from the sign-in. Sign in again with -SignIn.' }
    $script:TokenCache = @{ Token = $token; At = Get-Date }
    $token
}

function Start-ConsoleWork {
    param([string]$Label, [string]$Command, [hashtable]$Arguments = @{}, [scriptblock]$OnDone, [object]$Context)
    $mcp = if ($script:McpToken -and $script:McpToken.ExpiresOn -gt (Get-Date).ToUniversalTime().AddMinutes(5)) { $script:McpToken.AccessToken } else { '' }
    $state = @{ MissingScopes = @($script:MissingScopes); ContextInfo = $script:ContextInfo; McpAccessToken = $mcp }
    $path = $script:ScriptPath
    $token = Get-GraphAccessToken
    $job = Start-ThreadJob -ScriptBlock {
        . $using:path
        $script:AccessToken = $using:token
        $shared = $using:state
        foreach ($k in $shared.Keys) { Set-Variable -Name $k -Value $shared[$k] -Scope Script }
        $splat = $using:Arguments
        & $using:Command @splat
    }
    $script:Work.Add([pscustomobject]@{ Label = $Label; Job = $job; OnDone = $OnDone; Context = $Context; Started = Get-Date })
    Write-ConsoleLog "$Label started ($Command)"
    Update-WorkStatus
}

function Update-ConsoleWork {
    foreach ($w in $script:Work.ToArray()) {
        if ($w.Job.State -notin 'Completed', 'Failed', 'Stopped') { continue }
        $out = $null; $err = ''
        try { $out = @(Receive-Job -Job $w.Job -ErrorAction Stop) } catch { $err = "$($_.Exception.Message)" }
        if (-not $err -and $w.Job.State -eq 'Failed') { $err = "$($w.Job.ChildJobs[0].JobStateInfo.Reason.Message)" }
        Remove-Job -Job $w.Job -Force
        [void]$script:Work.Remove($w)
        Write-ConsoleLog ('{0} finished in {1:N0}s, {2} items{3}' -f $w.Label, ((Get-Date) - $w.Started).TotalSeconds, @($out).Count, $(if ($err) { ", error: $err" }))
        try { & $w.OnDone $out $err $w.Context }
        catch {
            Write-ConsoleLog "Showing $($w.Label) failed: $($_.Exception.Message) at $($_.InvocationInfo.ScriptLineNumber)"
            Set-ConsoleStatus "Could not show $($w.Label): $($_.Exception.Message)"
        }
    }
    Update-WorkStatus
}

# The console's log: each piece of work started and finished, with its error, under %LOCALAPPDATA%\Perception-Audit-Console\logs.
# It holds no tenant data beyond labels, counts and error messages.
function Write-ConsoleLog {
    param([string]$Text)
    try {
        $folder = Join-Path $script:DataRoot 'logs'
        $null = New-Item -ItemType Directory -Force -Path $folder
        Add-Content -LiteralPath (Join-Path $folder ('console-{0:yyyyMMdd}.log' -f (Get-Date))) -Value ('{0:o} {1}' -f (Get-Date).ToUniversalTime(), $Text) -Encoding utf8
    } catch { Write-Verbose $_.Exception.Message }
}

function Update-WorkStatus {
    if (-not $script:Ui) { return }
    $running = @($script:Work | ForEach-Object { $_.Label })
    $script:Ui.WorkText.Text = if ($running) { 'Working: ' + ($running -join ', ') } else { 'Ready' }
}

# Run what a button or double-click asks for. WPF swallows an error raised in a handler, so it is logged, shown in the status
# bar, and explained in a message box instead.
function Invoke-ConsoleAction {
    param([string]$Name, [scriptblock]$Action)
    Write-ConsoleLog "Action: $Name"
    try { & $Action }
    catch {
        $where = if ($_.InvocationInfo) { " (line $($_.InvocationInfo.ScriptLineNumber))" } else { '' }
        Write-ConsoleLog "Action $Name failed: $($_.Exception.Message)$where"
        Set-ConsoleStatus "$Name failed: $($_.Exception.Message)"
        [Windows.MessageBox]::Show("$Name failed: $($_.Exception.Message)$where", 'Perception Audit Console', 'OK', 'Warning') | Out-Null
    }
}

function Set-ConsoleStatus {
    param([string]$Text)
    if ($script:Ui) { $script:Ui.StatusText.Text = $Text }
}

# ---------------------------------------------------------------------------------------------
# Console: window. Same layout and theme as Agent 365 Bulk Actions: navigation on the left, one page at a time on the right.
# ---------------------------------------------------------------------------------------------
$script:ConsoleStyles = @'
    <SolidColorBrush x:Key="Ink" Color="#1F2937"/>
    <SolidColorBrush x:Key="Muted" Color="#6B7280"/>
    <SolidColorBrush x:Key="Line" Color="#E5E7EB"/>
    <Style x:Key="Btn" TargetType="Button">
      <Setter Property="Foreground" Value="#1F2937"/><Setter Property="Background" Value="White"/><Setter Property="BorderBrush" Value="#D1D5DB"/>
      <Setter Property="BorderThickness" Value="1"/><Setter Property="Padding" Value="14,7"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Margin" Value="0,0,8,0"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="6" Padding="{TemplateBinding Padding}">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="Opacity" Value="0.88"/></Trigger>
              <Trigger Property="IsPressed" Value="True"><Setter TargetName="bd" Property="Opacity" Value="0.72"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter TargetName="bd" Property="Opacity" Value="0.4"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="BtnAccent" TargetType="Button" BasedOn="{StaticResource Btn}">
      <Setter Property="Background" Value="#0F6CBD"/><Setter Property="BorderBrush" Value="#0F6CBD"/><Setter Property="Foreground" Value="White"/>
    </Style>
    <Style x:Key="Nav" TargetType="RadioButton">
      <Setter Property="Cursor" Value="Hand"/><Setter Property="Margin" Value="8,2"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="RadioButton">
            <Border x:Name="bd" Background="Transparent" CornerRadius="6" Padding="14,9">
              <TextBlock x:Name="tx" Text="{TemplateBinding Content}" Foreground="#374151" FontWeight="SemiBold"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="Background" Value="#ECEEF1"/></Trigger>
              <Trigger Property="IsChecked" Value="True"><Setter TargetName="bd" Property="Background" Value="White"/><Setter TargetName="tx" Property="Foreground" Value="#0F6CBD"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="TextBox"><Setter Property="Padding" Value="8,6"/><Setter Property="BorderBrush" Value="#D1D5DB"/><Setter Property="VerticalContentAlignment" Value="Center"/></Style>
    <Style TargetType="ComboBox"><Setter Property="Padding" Value="8,5"/><Setter Property="VerticalContentAlignment" Value="Center"/></Style>
    <Style TargetType="DataGrid">
      <Setter Property="IsReadOnly" Value="True"/><Setter Property="AutoGenerateColumns" Value="True"/><Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/><Setter Property="HorizontalGridLinesBrush" Value="#EEF0F3"/><Setter Property="BorderBrush" Value="#E5E7EB"/>
      <Setter Property="Background" Value="White"/><Setter Property="RowHeight" Value="28"/><Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="SelectionMode" Value="Single"/><Setter Property="EnableRowVirtualization" Value="True"/>
    </Style>
'@

$script:MainXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Perception Audit Console" Width="1440" Height="860" MinWidth="1100" MinHeight="600" WindowStartupLocation="CenterScreen"
        Background="#F3F4F6" FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True" SnapsToDevicePixels="True">
  <Window.Resources>
STYLES
  </Window.Resources>
  <DockPanel>
    <Border DockPanel.Dock="Top" Background="White" BorderBrush="#E5E7EB" BorderThickness="0,0,0,1" Padding="20,12">
      <DockPanel>
        <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center">
          <TextBlock Text="Period" Foreground="#6B7280" VerticalAlignment="Center" Margin="0,0,8,0"/>
          <ComboBox x:Name="Period" Width="120" Margin="0,0,12,0" SelectedIndex="1">
            <ComboBoxItem Content="Last 1 day" Tag="1"/><ComboBoxItem Content="Last 7 days" Tag="7"/><ComboBoxItem Content="Last 14 days" Tag="14"/><ComboBoxItem Content="Last 30 days" Tag="30"/>
          </ComboBox>
          <Button x:Name="Refresh" Content="Refresh" Style="{StaticResource Btn}"/>
          <Button x:Name="PackPeriod" Content="Save evidence pack..." Style="{StaticResource BtnAccent}" Margin="0"/>
        </StackPanel>
        <DockPanel VerticalAlignment="Center" Margin="0,0,16,0">
          <TextBlock DockPanel.Dock="Left" Text="Perception Audit Console" FontSize="18" FontWeight="SemiBold" Foreground="#1F2937"/>
          <TextBlock x:Name="Account" Foreground="#6B7280" Margin="16,4,0,0" TextTrimming="CharacterEllipsis"/>
        </DockPanel>
      </DockPanel>
    </Border>
    <Border DockPanel.Dock="Bottom" Background="White" BorderBrush="#E5E7EB" BorderThickness="0,1,0,0" Padding="20,6">
      <DockPanel>
        <TextBlock x:Name="WorkText" DockPanel.Dock="Right" Foreground="#6B7280"/>
        <TextBlock x:Name="StatusText" Foreground="#6B7280" TextTrimming="CharacterEllipsis"/>
      </DockPanel>
    </Border>
    <Border DockPanel.Dock="Left" Width="200" Background="#F3F4F6" BorderBrush="#E5E7EB" BorderThickness="0,0,1,0" Padding="0,12">
      <StackPanel>
        <RadioButton x:Name="NavHome" Content="Home" GroupName="nav" Style="{StaticResource Nav}" IsChecked="True"/>
        <RadioButton x:Name="NavSessions" Content="Sessions" GroupName="nav" Style="{StaticResource Nav}"/>
        <RadioButton x:Name="NavAgents" Content="Agents" GroupName="nav" Style="{StaticResource Nav}"/>
        <RadioButton x:Name="NavPlaybooks" Content="Playbooks" GroupName="nav" Style="{StaticResource Nav}"/>
        <RadioButton x:Name="NavActivity" Content="Activity" GroupName="nav" Style="{StaticResource Nav}"/>
        <RadioButton x:Name="NavChanges" Content="Changes" GroupName="nav" Style="{StaticResource Nav}"/>
        <RadioButton x:Name="NavCoverage" Content="Coverage" GroupName="nav" Style="{StaticResource Nav}"/>
      </StackPanel>
    </Border>
    <Grid Margin="20,16,20,12">
      <DockPanel x:Name="PageHome">
        <TextBlock DockPanel.Dock="Top" Text="Home" FontSize="20" FontWeight="SemiBold" Foreground="#1F2937" Margin="0,0,0,4"/>
        <TextBlock DockPanel.Dock="Top" Foreground="#6B7280" Margin="0,0,0,12" TextWrapping="Wrap" Text="What Perception agents did in the period, from Agent 365 observability, tool runs, sign-ins and audit records. Select a card to open the page behind it."/>
        <WrapPanel x:Name="Cards" DockPanel.Dock="Top" Margin="0,0,0,12"/>
        <TextBlock DockPanel.Dock="Top" Text="Work per agent" FontSize="15" FontWeight="SemiBold" Foreground="#1F2937" Margin="0,4,0,8"/>
        <DataGrid x:Name="AgentWork"/>
      </DockPanel>
      <DockPanel x:Name="PageSessions" Visibility="Collapsed">
        <TextBlock DockPanel.Dock="Top" Text="Sessions" FontSize="20" FontWeight="SemiBold" Foreground="#1F2937" Margin="0,0,0,4"/>
        <TextBlock DockPanel.Dock="Top" Foreground="#6B7280" Margin="0,0,0,12" TextWrapping="Wrap" Text="Every session in the period, from the Agent 365 observability records. Double-click a session for its timeline, tools and evidence pack."/>
        <DockPanel DockPanel.Dock="Top" Margin="0,0,0,10">
          <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
            <Button x:Name="SessionPlaybooks" Content="Load playbooks" Style="{StaticResource Btn}"/>
            <Button x:Name="OpenSession" Content="Details..." Style="{StaticResource Btn}"/>
            <Button x:Name="OpenDefender" Content="Open in Defender" Style="{StaticResource Btn}"/>
            <Button x:Name="ExportSessions" Content="Export" Style="{StaticResource Btn}" Margin="0"/>
          </StackPanel>
          <StackPanel Orientation="Horizontal">
            <TextBox x:Name="SessionSearch" Width="280" Margin="0,0,10,0" ToolTip="Search every column"/>
            <ComboBox x:Name="SessionInitiation" Width="260" SelectedIndex="0">
              <ComboBoxItem Content="All"/><ComboBoxItem Content="Started by a user"/><ComboBoxItem Content="Automated or started by another agent"/>
            </ComboBox>
          </StackPanel>
        </DockPanel>
        <TextBlock x:Name="SessionCount" DockPanel.Dock="Top" Foreground="#6B7280" Margin="0,0,0,8"/>
        <DataGrid x:Name="SessionGrid"/>
      </DockPanel>
      <DockPanel x:Name="PageAgents" Visibility="Collapsed">
        <TextBlock DockPanel.Dock="Top" Text="Agents" FontSize="20" FontWeight="SemiBold" Foreground="#1F2937" Margin="0,0,0,4"/>
        <TextBlock DockPanel.Dock="Top" Foreground="#6B7280" Margin="0,0,0,12" TextWrapping="Wrap" Text="Each Perception agent from the Agent 365 registry, with its Entra agent identity, the agent user it acts as, its active risk indicators and its activity in the last 30 days. Select an agent for every field, or Its risks for what each risk indicator means and the evidence behind it. Platform is the registry's label: agents first released in Security Copilot still show Microsoft Security Copilot there, while their activity records say Perception."/>
        <DockPanel DockPanel.Dock="Top" Margin="0,0,0,10">
          <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
            <Button x:Name="AgentActivity" Content="Its activity" Style="{StaticResource Btn}"/>
            <Button x:Name="AgentSessions" Content="Its sessions" Style="{StaticResource Btn}"/>
            <Button x:Name="AgentRisks" Content="Its risks" Style="{StaticResource Btn}"/>
            <Button x:Name="AgentExport" Content="Export" Style="{StaticResource Btn}" Margin="0"/>
          </StackPanel>
          <StackPanel Orientation="Horizontal">
            <TextBox x:Name="AgentSearch" Width="280" ToolTip="Search every column"/>
          </StackPanel>
        </DockPanel>
        <TextBlock x:Name="AgentCount" DockPanel.Dock="Top" Foreground="#6B7280" Margin="0,0,0,8"/>
        <DataGrid x:Name="AgentDetail" DockPanel.Dock="Bottom" Height="240" Margin="0,10,0,0"/>
        <DataGrid x:Name="AgentGrid"/>
      </DockPanel>
      <DockPanel x:Name="PagePlaybooks" Visibility="Collapsed">
        <TextBlock DockPanel.Dock="Top" Text="Playbooks" FontSize="20" FontWeight="SemiBold" Foreground="#1F2937" Margin="0,0,0,4"/>
        <TextBlock DockPanel.Dock="Top" Foreground="#6B7280" Margin="0,0,0,12" TextWrapping="Wrap" Text="Every Perception playbook with the agents it runs and the inputs it takes, and how many sessions in the period ran it, started by a person or automatically. Read from the Perception MCP server with its read tools only, after a sign-in in the browser; no hunting or audit record names the playbook."/>
        <DockPanel DockPanel.Dock="Top" Margin="0,0,0,10">
          <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
            <Button x:Name="PlaybookLoad" Content="Load playbooks" Style="{StaticResource Btn}"/>
            <Button x:Name="PlaybookSessions" Content="Its sessions" Style="{StaticResource Btn}"/>
            <Button x:Name="PlaybookOpen" Content="Open in Defender" Style="{StaticResource Btn}"/>
            <Button x:Name="PlaybookExport" Content="Export" Style="{StaticResource Btn}" Margin="0"/>
          </StackPanel>
          <StackPanel Orientation="Horizontal">
            <TextBox x:Name="PlaybookSearch" Width="280" ToolTip="Search every column, for example an agent name"/>
          </StackPanel>
        </DockPanel>
        <TextBlock x:Name="PlaybookCount" DockPanel.Dock="Top" Foreground="#6B7280" Margin="0,0,0,8"/>
        <DataGrid x:Name="PlaybookGrid"/>
      </DockPanel>
      <DockPanel x:Name="PageActivity" Visibility="Collapsed">
        <TextBlock DockPanel.Dock="Top" Text="Activity" FontSize="20" FontWeight="SemiBold" Foreground="#1F2937" Margin="0,0,0,4"/>
        <TextBlock DockPanel.Dock="Top" Foreground="#6B7280" Margin="0,0,0,12" TextWrapping="Wrap" Text="What the agents did in the period, one view at a time: each tool call with its input, the work per tool, other audited actions, Microsoft Graph requests, sign-ins, calls to the Perception API, and clients that reach Perception from outside the portals."/>
        <DockPanel DockPanel.Dock="Top" Margin="0,0,0,10">
          <Button x:Name="ActivityExport" DockPanel.Dock="Right" Content="Export" Style="{StaticResource Btn}" Margin="0"/>
          <Button x:Name="ActivityCalls" DockPanel.Dock="Right" Content="Calls..." Style="{StaticResource Btn}" Visibility="Collapsed" ToolTip="Every call behind the selected row, with its session"/>
          <StackPanel Orientation="Horizontal">
            <ComboBox x:Name="ActivityView" Width="260" Margin="0,0,10,0"/>
            <ComboBox x:Name="ActivityAgent" Width="240" Margin="0,0,10,0"/>
            <TextBox x:Name="ActivitySearch" Width="240" ToolTip="Search every column"/>
          </StackPanel>
        </DockPanel>
        <TextBlock x:Name="ActivityCount" DockPanel.Dock="Top" Foreground="#6B7280" Margin="0,0,0,8"/>
        <TextBlock x:Name="ActivityNote" DockPanel.Dock="Bottom" Foreground="#6B7280" Margin="0,8,0,0" TextWrapping="Wrap"/>
        <Border x:Name="ActivityEmptyBox" DockPanel.Dock="Top" Visibility="Collapsed" Background="#FFF8E1" BorderBrush="#F2D27A" BorderThickness="1" CornerRadius="6" Padding="12,8" Margin="0,0,0,10">
          <TextBlock x:Name="ActivityEmpty" Foreground="#5B4A12" TextWrapping="Wrap"/>
        </Border>
        <DataGrid x:Name="ActivityGrid"/>
      </DockPanel>
      <DockPanel x:Name="PageChanges" Visibility="Collapsed">
        <TextBlock DockPanel.Dock="Top" Text="Changes" FontSize="20" FontWeight="SemiBold" Foreground="#1F2937" Margin="0,0,0,4"/>
        <TextBlock DockPanel.Dock="Top" Foreground="#6B7280" Margin="0,0,0,12" TextWrapping="Wrap" Text="What changed in the tenant because of Perception agents: Entra, Conditional Access, PIM and Intune changes they made, the actions they submitted or decided, who decided them and whether they changed Azure, the Conditional Access policies they created, changed or deleted, and who set up agents and gave them roles."/>
        <DockPanel DockPanel.Dock="Top" Margin="0,0,0,10">
          <Button x:Name="ChangesExport" DockPanel.Dock="Right" Content="Export" Style="{StaticResource Btn}" Margin="0"/>
          <StackPanel Orientation="Horizontal">
            <ComboBox x:Name="ChangesView" Width="260" Margin="0,0,10,0"/>
            <ComboBox x:Name="ChangesAgent" Width="240" Margin="0,0,10,0"/>
            <TextBox x:Name="ChangesSearch" Width="240" ToolTip="Search every column"/>
          </StackPanel>
        </DockPanel>
        <TextBlock x:Name="ChangesCount" DockPanel.Dock="Top" Foreground="#6B7280" Margin="0,0,0,8"/>
        <TextBlock x:Name="ChangesNote" DockPanel.Dock="Bottom" Foreground="#6B7280" Margin="0,8,0,0" TextWrapping="Wrap"/>
        <Border x:Name="ChangesEmptyBox" DockPanel.Dock="Top" Visibility="Collapsed" Background="#FFF8E1" BorderBrush="#F2D27A" BorderThickness="1" CornerRadius="6" Padding="12,8" Margin="0,0,0,10">
          <TextBlock x:Name="ChangesEmpty" Foreground="#5B4A12" TextWrapping="Wrap"/>
        </Border>
        <DataGrid x:Name="ChangesGrid"/>
      </DockPanel>
      <DockPanel x:Name="PageCoverage" Visibility="Collapsed">
        <TextBlock DockPanel.Dock="Top" Text="Coverage" FontSize="20" FontWeight="SemiBold" Foreground="#1F2937" Margin="0,0,0,4"/>
        <TextBlock DockPanel.Dock="Top" Foreground="#6B7280" Margin="0,0,0,12" TextWrapping="Wrap" Text="Which sources this sign-in can read, which records arrive, and what no API exposes."/>
        <StackPanel DockPanel.Dock="Bottom" Margin="0,12,0,0">
          <TextBlock Text="Not collected, because no API exposes it" FontSize="15" FontWeight="SemiBold" Foreground="#1F2937" Margin="0,0,0,6"/>
          <ItemsControl x:Name="NotCollected"/>
        </StackPanel>
        <DataGrid x:Name="CoverageGrid"/>
      </DockPanel>
    </Grid>
  </DockPanel>
</Window>
'@

$script:SessionXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Session" Width="1300" Height="800" MinWidth="900" MinHeight="500" WindowStartupLocation="CenterOwner"
        Background="#F3F4F6" FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True" SnapsToDevicePixels="True">
  <Window.Resources>
STYLES
  </Window.Resources>
  <DockPanel Margin="20,16">
    <DockPanel DockPanel.Dock="Top" Margin="0,0,0,12">
      <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Top">
        <Button x:Name="Defender" Content="Open in Defender" Style="{StaticResource Btn}"/>
        <Button x:Name="ExportTimeline" Content="Export timeline" Style="{StaticResource Btn}"/>
        <Button x:Name="Pack" Content="Save evidence pack..." Style="{StaticResource BtnAccent}" Margin="0"/>
      </StackPanel>
      <StackPanel>
        <TextBlock x:Name="Heading" FontSize="18" FontWeight="SemiBold" Foreground="#1F2937"/>
        <TextBlock x:Name="SubHeading" Foreground="#6B7280" Margin="0,4,0,0" TextWrapping="Wrap"/>
      </StackPanel>
    </DockPanel>
    <TextBlock x:Name="Note" DockPanel.Dock="Bottom" Foreground="#6B7280" Margin="0,8,0,0" TextWrapping="Wrap"/>
    <TabControl x:Name="Tabs" Background="White">
      <TabItem Header="Summary"><DataGrid x:Name="SummaryGrid" Margin="8"/></TabItem>
      <TabItem Header="Timeline">
        <DockPanel Margin="8">
          <StackPanel DockPanel.Dock="Top" Orientation="Horizontal" Margin="0,0,0,8">
            <TextBox x:Name="TimelineSearch" Width="280" Margin="0,0,10,0" ToolTip="Search every column"/>
            <ComboBox x:Name="TimelineSource" Width="260"/>
            <TextBlock x:Name="TimelineCount" Foreground="#6B7280" VerticalAlignment="Center" Margin="12,0,0,0"/>
          </StackPanel>
          <DataGrid x:Name="TimelineGrid"/>
        </DockPanel>
      </TabItem>
      <TabItem Header="Tools"><DataGrid x:Name="ToolsGrid" Margin="8"/></TabItem>
      <TabItem Header="Transcript">
        <DockPanel Margin="8">
          <DockPanel DockPanel.Dock="Top" Margin="0,0,0,8">
            <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
              <Button x:Name="LoadTranscript" Content="Load transcript" Style="{StaticResource BtnAccent}"/>
              <Button x:Name="ExportTranscript" Content="Export transcript" Style="{StaticResource Btn}" Margin="0"/>
            </StackPanel>
            <StackPanel Orientation="Horizontal">
              <TextBox x:Name="TranscriptSearch" Width="260" Margin="0,0,10,0" ToolTip="Search every column"/>
              <ComboBox x:Name="TranscriptType" Width="180" Margin="0,0,10,0"/>
              <CheckBox x:Name="HideUsage" Content="Hide usage markers" IsChecked="True" VerticalAlignment="Center"/>
              <TextBlock x:Name="TranscriptCount" Foreground="#6B7280" VerticalAlignment="Center" Margin="12,0,0,0"/>
            </StackPanel>
          </DockPanel>
          <TextBox x:Name="MessageText" DockPanel.Dock="Bottom" Height="170" Margin="0,8,0,0" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto" FontFamily="Consolas" FontSize="12"/>
          <DataGrid x:Name="TranscriptGrid"/>
        </DockPanel>
      </TabItem>
    </TabControl>
  </DockPanel>
</Window>
'@

$script:CallsXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Tool calls" Width="1200" Height="700" MinWidth="800" MinHeight="400" WindowStartupLocation="CenterOwner"
        Background="#F3F4F6" FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True" SnapsToDevicePixels="True">
  <Window.Resources>
STYLES
  </Window.Resources>
  <DockPanel Margin="20,16">
    <DockPanel DockPanel.Dock="Top" Margin="0,0,0,12">
      <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Top">
        <Button x:Name="OpenCallSession" Content="Open session" Style="{StaticResource BtnAccent}"/>
        <Button x:Name="ExportCalls" Content="Export" Style="{StaticResource Btn}" Margin="0"/>
      </StackPanel>
      <StackPanel>
        <TextBlock x:Name="Heading" FontSize="18" FontWeight="SemiBold" Foreground="#1F2937"/>
        <TextBlock x:Name="SubHeading" Foreground="#6B7280" Margin="0,4,0,0" TextWrapping="Wrap"/>
      </StackPanel>
    </DockPanel>
    <StackPanel DockPanel.Dock="Top" Orientation="Horizontal" Margin="0,0,0,8">
      <TextBox x:Name="CallSearch" Width="280" ToolTip="Search every column"/>
      <TextBlock x:Name="CallCount" Foreground="#6B7280" VerticalAlignment="Center" Margin="12,0,0,0"/>
    </StackPanel>
    <TextBlock x:Name="Note" DockPanel.Dock="Bottom" Foreground="#6B7280" Margin="0,8,0,0" TextWrapping="Wrap"/>
    <DataGrid x:Name="CallGrid"/>
  </DockPanel>
</Window>
'@

function New-ConsoleWindow {
    param([string]$Xaml)
    [Windows.Markup.XamlReader]::Parse($Xaml.Replace('STYLES', $script:ConsoleStyles))
}

# Every named element of a window, by name.
function Get-NamedElements {
    param([object]$Window, [string]$Xaml)
    $names = @{}
    foreach ($m in [regex]::Matches($Xaml, 'x:Name="([^"]+)"')) { $names[$m.Groups[1].Value] = $Window.FindName($m.Groups[1].Value) }
    $names
}

# Sorting by a column header. The grid's own sort compares cells as they are, so numbers held as text sort as text and a column
# mixing blanks and numbers cannot be compared at all. This sort reads numbers as numbers, keeps blanks last in both directions,
# and is kept, in the grid's Tag, when the rows change after a search, an agent or a refresh.
$script:RowComparerSource = @'
using System;
using System.Collections;
using System.Globalization;
using System.Management.Automation;
namespace PerceptionAudit {
    public class RowComparer : IComparer {
        private readonly string member;
        private readonly int direction;
        public RowComparer(string member, bool descending) { this.member = member; this.direction = descending ? -1 : 1; }
        private static object Read(object row, string name) {
            if (row == null) return null;
            PSObject ps = row as PSObject;
            if (ps != null) { PSPropertyInfo p = ps.Properties[name]; return p == null ? null : p.Value; }
            System.Reflection.PropertyInfo pi = row.GetType().GetProperty(name);
            return pi == null ? null : pi.GetValue(row, null);
        }
        private static bool IsNumber(object v, out double d) {
            d = 0;
            if (v is string) return double.TryParse((string)v, NumberStyles.Float, CultureInfo.InvariantCulture, out d);
            if (v is bool || v is char || v is DateTime || !(v is IConvertible)) return false;
            try { d = Convert.ToDouble(v, CultureInfo.InvariantCulture); return true; } catch (Exception) { return false; }
        }
        public int Compare(object x, object y) {
            object a = Read(x, member), b = Read(y, member);
            if (a is PSObject) a = ((PSObject)a).BaseObject;
            if (b is PSObject) b = ((PSObject)b).BaseObject;
            bool ea = a == null || (a is string && ((string)a).Length == 0);
            bool eb = b == null || (b is string && ((string)b).Length == 0);
            if (ea || eb) return ea == eb ? 0 : (ea ? 1 : -1);
            double da, db;
            if (IsNumber(a, out da) && IsNumber(b, out db)) return direction * da.CompareTo(db);
            if (a is DateTime && b is DateTime) return direction * ((DateTime)a).CompareTo((DateTime)b);
            return direction * string.Compare(Convert.ToString(a, CultureInfo.InvariantCulture), Convert.ToString(b, CultureInfo.InvariantCulture), StringComparison.OrdinalIgnoreCase);
        }
    }
}
'@

function Initialize-RowComparer {
    if (-not ('PerceptionAudit.RowComparer' -as [type])) { Add-Type -TypeDefinition $script:RowComparerSource -Language CSharp }
}

function Set-GridSort {
    param([object]$Grid, [string]$Member, [string]$Direction)
    if ($null -eq $Grid.ItemsSource) { return }
    $view = [Windows.Data.CollectionViewSource]::GetDefaultView($Grid.ItemsSource)
    if ($view -isnot [Windows.Data.ListCollectionView]) { return }
    Initialize-RowComparer
    $view.CustomSort = [PerceptionAudit.RowComparer]::new($Member, $Direction -eq 'Descending')
    foreach ($c in $Grid.Columns) {
        $c.SortDirection = if ($c.SortMemberPath -eq $Member) { [ComponentModel.ListSortDirection]$Direction } else { $null }
    }
}

function Enable-GridSorting {
    param([hashtable]$Elements)
    foreach ($grid in @($Elements.Values | Where-Object { $_ -is [Windows.Controls.DataGrid] })) {
        # A column the grid generates from a PowerShell row has a property of type object, which the grid treats as not sortable.
        $grid.Add_AutoGeneratingColumn({ param($s, $e) $e.Column.CanUserSort = $true })
        $grid.Add_Sorting({
            param($s, $e)
            $e.Handled = $true
            Invoke-ConsoleAction 'Sort' {
                $member = $e.Column.SortMemberPath
                $direction = if ($e.Column.SortDirection -eq [ComponentModel.ListSortDirection]::Ascending) { 'Descending' } else { 'Ascending' }
                $s.Tag = @{ Member = $member; Direction = $direction }
                Set-GridSort -Grid $s -Member $member -Direction $direction
            }
        })
        $grid.Add_AutoGeneratedColumns({
            param($s)
            $sort = $s.Tag
            if ($sort -is [hashtable] -and @($s.Columns | Where-Object SortMemberPath -eq $sort.Member).Count) { Set-GridSort -Grid $s -Member $sort.Member -Direction $sort.Direction }
        })
    }
}

# The rows of a grid in the order shown, so an export follows the sort.
function Get-GridRows {
    param([object]$Grid)
    if ($null -eq $Grid.ItemsSource) { return @() }
    @([Windows.Data.CollectionViewSource]::GetDefaultView($Grid.ItemsSource) | Where-Object { $null -ne $_ })
}

function Get-PeriodDays {
    [int]$script:Ui.Period.SelectedItem.Tag
}

function Open-Url {
    param([string]$Url)
    Start-Process $Url
}

function Save-GridRows {
    param([object[]]$Rows, [string]$Name)
    if (-not $Rows) { Set-ConsoleStatus 'Nothing to export.'; return }
    $dialog = New-Object Microsoft.Win32.SaveFileDialog
    $dialog.FileName = $Name
    $dialog.Filter = 'CSV (*.csv)|*.csv|JSON (*.json)|*.json'
    if ($dialog.ShowDialog()) { Export-Rows -Rows $Rows -Path $dialog.FileName; Set-ConsoleStatus "Exported $($Rows.Count) rows to $($dialog.FileName)" }
}

# A card opens its page, and on the Activity and Changes pages the view behind its number (Target "Page|View").
function Open-CardTarget {
    param([string]$Target)
    $page, $view = $Target -split '\|', 2
    if ($view -and $script:Ui["${page}View"]) { $script:Ui["${page}View"].SelectedItem = $view }
    $nav = $script:Ui["Nav$page"]
    if ($nav -and $nav.PSObject.Properties.Name -contains 'IsChecked' -and -not $nav.IsChecked) { $nav.IsChecked = $true } else { Select-ConsolePage $page }
    if ($page -eq 'Playbooks' -and -not @($script:PlaybookRows).Count) { Start-PlaybookLoad }
}

function Show-HomeCards {
    $panel = $script:Ui.Cards
    $panel.Children.Clear()
    foreach ($c in Get-HomeCards -Data $script:Data -Errors $script:DataErrors) {
        $border = New-Object Windows.Controls.Border -Property @{ Background = 'White'; BorderBrush = '#E5E7EB'; BorderThickness = 1; CornerRadius = 8; Padding = 14; Margin = '0,0,12,12'; Width = 250; Cursor = 'Hand'; Tag = $c.Target }
        $stack = New-Object Windows.Controls.StackPanel
        $stack.Children.Add((New-Object Windows.Controls.TextBlock -Property @{ Text = $c.Title; Foreground = '#6B7280'; FontWeight = 'SemiBold' })) | Out-Null
        $stack.Children.Add((New-Object Windows.Controls.TextBlock -Property @{ Text = $c.Value; FontSize = 26; FontWeight = 'SemiBold'; Foreground = '#1F2937'; Margin = '0,4,0,2' })) | Out-Null
        $stack.Children.Add((New-Object Windows.Controls.TextBlock -Property @{ Text = $c.Note; Foreground = '#6B7280'; TextWrapping = 'Wrap' })) | Out-Null
        $border.Child = $stack
        $border.Add_MouseLeftButtonUp({ param($s) Invoke-ConsoleAction "Open $($s.Tag)" { Open-CardTarget $s.Tag } })
        $panel.Children.Add($border) | Out-Null
    }
}

$script:ConsolePages = @('Home', 'Sessions', 'Agents', 'Playbooks', 'Activity', 'Changes', 'Coverage')

function Select-ConsolePage {
    param([string]$Name)
    foreach ($p in $script:ConsolePages) {
        $script:Ui["Page$p"].Visibility = if ($p -eq $Name) { 'Visible' } else { 'Collapsed' }
        if ($p -eq $Name -and -not $script:Ui["Nav$p"].IsChecked) { $script:Ui["Nav$p"].IsChecked = $true }
    }
    if ($Name -in 'Activity', 'Changes') { Show-QueryView $Name }
}

# Playbooks page and the playbook columns on the Sessions page, loaded on request because they need the MCP sign-in.
$script:PlaybookRows = @()
$script:McpSessionRows = @()

function Show-PlaybookList {
    $rows = @(Select-MatchingRows -Rows $script:PlaybookRows -Text $script:Ui.PlaybookSearch.Text)
    $script:Ui.PlaybookGrid.ItemsSource = $rows
    $script:Ui.PlaybookCount.Text = if (@($script:PlaybookRows).Count) { '{0:N0} of {1:N0} playbooks' -f $rows.Count, @($script:PlaybookRows).Count } else { 'Select Load playbooks to read them from the Perception MCP server.' }
}

function Start-PlaybookLoad {
    $script:PlaybookDays = Get-PeriodDays
    $load = {
        Set-ConsoleStatus 'Reading playbooks and session playbooks from the Perception MCP server...'
        Start-ConsoleWork -Label 'playbooks' -Command 'Get-PlaybookData' -Arguments @{ Days = $script:PlaybookDays } -OnDone {
            param($out, $err)
            if ($err) { $script:DataErrors['playbooks'] = $err; Show-HomeCards; Set-ConsoleStatus "Playbooks could not be read: $err"; return }
            $data = @($out)[-1]
            $script:PlaybookRows = @($data.Playbooks)
            $script:McpSessionRows = @($data.Sessions)
            $script:Data['playbooks'] = @($script:PlaybookRows); $script:DataErrors.Remove('playbooks'); Show-HomeCards
            if (@($script:SessionRows).Count) { $script:SessionRows = @(Merge-SessionPlaybook -Rows $script:SessionRows -McpSessions $script:McpSessionRows) }
            Show-PlaybookList; Show-SessionList
            Set-ConsoleStatus ('{0} playbooks; {1} sessions in the period named their playbook.' -f @($script:PlaybookRows).Count, @($script:McpSessionRows).Count)
        }
    }
    if ($script:McpToken -and $script:McpToken.ExpiresOn -gt (Get-Date).ToUniversalTime().AddMinutes(5)) { & $load; return }
    Set-ConsoleStatus 'Sign in for the Perception MCP server in the browser page that opens...'
    Start-ConsoleWork -Label 'playbooks sign-in' -Command 'Get-McpTokenInfo' -Arguments @{ Tenant = $script:ContextInfo.TenantId } -Context $load -OnDone {
        param($out, $err, $next)
        if ($err) { Set-ConsoleStatus "No playbooks: $err"; return }
        $script:McpToken = @($out)[-1]
        & $next
    }
}

function Open-PlaybookSessions {
    $row = $script:Ui.PlaybookGrid.SelectedItem
    if (-not $row) { Set-ConsoleStatus 'Select a playbook first.'; return }
    $script:Ui.SessionSearch.Text = $row.Playbook
    Select-ConsolePage 'Sessions'
}

function Show-SessionList {
    $kind = "$($script:Ui.SessionInitiation.SelectedItem.Content)"
    $rows = @(Select-MatchingRows -Rows $script:SessionRows -Text $script:Ui.SessionSearch.Text -Column 'Initiation' -Value $kind)
    $script:Ui.SessionGrid.ItemsSource = $rows
    $script:Ui.SessionCount.Text = '{0:N0} of {1:N0} sessions' -f $rows.Count, @($script:SessionRows).Count
}

# Activity and Changes pages: one view at a time, read when first shown and kept until Refresh or a new period or agent.
$script:ViewCache = @{}

function Get-AgentFilter {
    param([string]$Page)
    $value = "$($script:Ui["${Page}Agent"].SelectedItem)"
    if ($value -eq 'All agents') { '' } else { $value }
}

function Show-QueryView {
    param([string]$Page)
    $view = $script:Ui["${Page}View"].SelectedItem
    if (-not $view) { return }
    $view = @(Get-QueryViews $Page | Where-Object Label -eq "$view")[0]
    $agent = Get-AgentFilter $Page
    $days = Get-PeriodDays
    $params = Get-ViewParameters -View $view -Days $days -Agent $agent
    $key = '{0}|{1}|{2}' -f $view.Query, $params.window, $(if ($view.AgentParameter) { $agent } else { '' })
    $script:Ui["${Page}Note"].Text = '{0} Period: {1}.' -f $view.Note, $params.window
    if ($script:ViewCache.ContainsKey($key)) { Show-QueryViewRows $Page; return }
    $script:ViewCache[$key] = $null
    $script:Ui["${Page}Grid"].ItemsSource = $null
    $script:Ui["${Page}Count"].Text = 'Loading...'
    $label = if ($agent) { "$($view.Label) for $agent" } else { $view.Label }
    $command = if ($view.PSObject.Properties.Name -contains 'Command' -and $view.Command) { $view.Command } else { 'Invoke-NamedQuery' }
    Start-ConsoleWork -Label $label -Command $command -Arguments @{ Name = $view.Query; Parameters = $params } -Context @{ Page = $Page; Key = $key; Query = $view.Query } -OnDone {
        param($out, $err, $ctx)
        # Assigned in each branch: an if-expression would turn an empty result into $null, which means still loading.
        if ($err) { $script:ViewCache[$ctx.Key] = @([pscustomobject]@{ Error = (Get-HuntingFailureText -Name $ctx.Query -Message $err) }) }
        else { $script:ViewCache[$ctx.Key] = @($out) }
        Show-QueryViewRows $ctx.Page
        $unnamed = @($out | Where-Object { $null -ne $_ -and (($_.PSObject.Properties.Name -contains 'ItemType' -and $_.ItemType -eq 'Alert' -and -not "$($_.ItemName)") -or ($_.PSObject.Properties.Name -contains 'ObjectType' -and $_.ObjectType -in 'alerts_v2', 'incidents' -and -not "$($_.ObjectName)")) })
        $namer = @{ 'perception-agent-work-items' = 'Add-AlertName'; 'perception-agent-objects-touched' = 'Add-ObjectAlertName' }[$ctx.Query]
        if (-not $err -and $namer -and $unnamed.Count) {
            Set-ConsoleStatus ("Naming {0:N0} alerts and incidents from Microsoft Graph in the background; the grid fills in when done." -f $unnamed.Count)
            Start-ConsoleWork -Label "alert and incident names ($($unnamed.Count))" -Command $namer -Arguments @{ Rows = @($out) } -Context $ctx -OnDone {
                param($named, $nameErr, $c)
                if (-not $nameErr -and $named) { $script:ViewCache[$c.Key] = @($named); Show-QueryViewRows $c.Page; Set-ConsoleStatus 'Alert and incident names filled in.' }
            }
        }
    }
}

# Why a view shows nothing, and which agents do have rows in it when that is known. Empty when there are rows to show.
function Get-EmptyViewText {
    param([object[]]$Rows, [object[]]$Shown, [string]$Agent, [string]$Search, [object[]]$AllRows, [string]$Period)
    if (@($Shown).Count -gt 0) { return '' }
    $days = $Period -replace 'd$', ''
    if ($Search -and @($Rows).Count -gt 0) { return "No rows match the search '$Search'." }
    if (-not $Agent) { return "No rows for this view in the last $days days." }
    $text = "$Agent has no rows in this view in the last $days days: it has no recorded activity of this kind."
    $source = @($AllRows | Where-Object { $null -ne $_ })
    if (-not $source.Count) { $source = @($Rows | Where-Object { $null -ne $_ }) }
    $first = $source | Select-Object -First 1
    $column = if ($first) { @('AgentName', 'Agent') | Where-Object { $first.PSObject.Properties[$_] } | Select-Object -First 1 }
    if ($column) {
        $with = @($source | Group-Object { "$($_.$column)" } | Where-Object { $_.Name -and $_.Name -notlike 'Unresolved agent user*' } | Sort-Object Count -Descending -Stable | ForEach-Object { '{0} ({1:N0})' -f $_.Name, $_.Count })
        if ($with.Count) { $text += ' Agents with rows: ' + ($with -join ', ') + '.' }
    }
    $text
}

# Show the cached rows of the page's current view, with the agent and text filters applied.
function Show-QueryViewRows {
    param([string]$Page)
    $view = @(Get-QueryViews $Page | Where-Object Label -eq "$($script:Ui["${Page}View"].SelectedItem)")[0]
    if (-not $view) { return }
    $agent = Get-AgentFilter $Page
    $params = Get-ViewParameters -View $view -Days (Get-PeriodDays) -Agent $agent
    $key = '{0}|{1}|{2}' -f $view.Query, $params.window, $(if ($view.AgentParameter) { $agent } else { '' })
    $rows = $script:ViewCache[$key]
    if ($null -eq $rows) { return }
    $shown = @(Select-MatchingRows -Rows @(Select-AgentRows -Rows $rows -Agent $agent) -Text $script:Ui["${Page}Search"].Text)
    $script:Ui["${Page}Grid"].ItemsSource = $shown
    $script:Ui["${Page}Count"].Text = if (@($rows).Count -eq 0 -or $shown.Count -eq 0) { '0 rows' } else { '{0:N0} of {1:N0} rows' -f $shown.Count, @($rows).Count }
    $empty = Get-EmptyViewText -Rows $rows -Shown $shown -Agent $agent -Search $script:Ui["${Page}Search"].Text -AllRows $script:ViewCache[('{0}|{1}|' -f $view.Query, $params.window)] -Period $params.window
    if ($script:Ui["${Page}Empty"]) {
        $script:Ui["${Page}Empty"].Text = $empty
        $script:Ui["${Page}EmptyBox"].Visibility = if ($empty) { 'Visible' } else { 'Collapsed' }
    }
}

function Initialize-QueryPage {
    param([string]$Page)
    $script:Ui["${Page}View"].ItemsSource = @(Get-QueryViews $Page | ForEach-Object { $_.Label })
    $script:Ui["${Page}View"].SelectedIndex = 0
    $script:Ui["${Page}Agent"].ItemsSource = @('All agents')
    $script:Ui["${Page}Agent"].SelectedIndex = 0
}

# The agent filters list the agents the inventory found, once it has arrived.
function Update-AgentFilters {
    $names = @('All agents') + @($script:AgentRows | ForEach-Object { $_.Agent } | Where-Object { $_ -and $_ -ne 'Unresolved agent user' } | Sort-Object -Unique)
    foreach ($page in 'Activity', 'Changes') {
        $box = $script:Ui["${page}Agent"]
        $current = "$($box.SelectedItem)"
        $box.ItemsSource = $names
        $box.SelectedItem = if ($names -contains $current) { $current } else { 'All agents' }
    }
}

function Show-AgentList {
    $rows = @(Select-MatchingRows -Rows $script:AgentRows -Text $script:Ui.AgentSearch.Text)
    $script:Ui.AgentGrid.ItemsSource = $rows
    $script:Ui.AgentCount.Text = '{0:N0} agents' -f $rows.Count
}

function Show-AgentDetail {
    $row = $script:Ui.AgentGrid.SelectedItem
    if (-not $row) { $script:Ui.AgentDetail.ItemsSource = $null; return }
    $raw = @($script:Data['inventory'] | Where-Object { $_.AgentName -eq $row.Agent -and "$($_.EntraAgentID)" -eq "$($row.EntraAgentId)" }) | Select-Object -First 1
    if (-not $raw) { $raw = $row }
    $fields = @($raw.PSObject.Properties | ForEach-Object { [pscustomobject]@{ Field = $_.Name; Value = ConvertTo-ListText $_.Value } })
    if (@($script:PlaybookRows).Count) {
        $plays = @($script:PlaybookRows | Where-Object { ", $($_.Agents)," -like "*, $($row.Agent),*" } | ForEach-Object { $_.Playbook })
        $fields = @([pscustomobject]@{ Field = 'Playbooks'; Value = $(if ($plays) { $plays -join ', ' } else { 'None of the listed playbooks' }) }) + $fields
    }
    $script:Ui.AgentDetail.ItemsSource = $fields
}

function Open-AgentActivity {
    $row = $script:Ui.AgentGrid.SelectedItem
    if (-not $row) { Set-ConsoleStatus 'Select an agent first.'; return }
    Update-AgentFilters
    $script:Ui.ActivityAgent.SelectedItem = $row.Agent
    Select-ConsolePage 'Activity'
}

# The risk indicators of the selected agent, with their descriptions and evidence.
function Open-AgentRisks {
    $row = $script:Ui.AgentGrid.SelectedItem
    if (-not $row) { Set-ConsoleStatus 'Select an agent first.'; return }
    Update-AgentFilters
    $script:Ui.ActivityView.SelectedItem = 'Risk indicators per agent'
    $script:Ui.ActivityAgent.SelectedItem = $row.Agent
    Select-ConsolePage 'Activity'
}

function Open-AgentSessions {
    $row = $script:Ui.AgentGrid.SelectedItem
    if (-not $row) { Set-ConsoleStatus 'Select an agent first.'; return }
    $script:Ui.SessionSearch.Text = $row.Agent
    Select-ConsolePage 'Sessions'
}

# Read the period's data again: each query runs on its own, and the cards and grids fill in as each one returns.
function Start-ConsoleRefresh {
    $days = Get-PeriodDays
    $script:Data = @{}; $script:DataErrors = @{}
    if (@($script:PlaybookRows).Count) { $script:Data['playbooks'] = @($script:PlaybookRows) }
    $script:SessionRows = @()
    Show-HomeCards
    Show-SessionList
    $script:Ui.AgentWork.ItemsSource = $null
    $script:ViewCache = @{}
    # Playbook counts follow the period: read them again when they were loaded and the MCP sign-in is still valid.
    if (@($script:PlaybookRows).Count -and $script:PlaybookDays -ne $days -and $script:McpToken -and $script:McpToken.ExpiresOn -gt (Get-Date).ToUniversalTime().AddMinutes(5)) { $script:McpSessionRows = @(); Start-PlaybookLoad }
    foreach ($page in 'Activity', 'Changes') { if ($script:Ui["Page$page"].Visibility -eq 'Visible') { Show-QueryView $page } }
    $onData = {
        param($out, $err, $ctx)
        if ($err) { $script:DataErrors[$ctx] = $err } else { $script:Data[$ctx] = @($out) }
        if ($ctx -eq 'sessions' -and -not $err) {
            $script:SessionRows = @(ConvertTo-SessionListRow @($out))
            if (@($script:McpSessionRows).Count) { $script:SessionRows = @(Merge-SessionPlaybook -Rows $script:SessionRows -McpSessions $script:McpSessionRows) }
            Show-SessionList
        }
        if ($ctx -eq 'inventory' -and -not $err) { $script:AgentRows = @(ConvertTo-AgentListRow @($out)); Show-AgentList; Update-AgentFilters }
        if ($ctx -eq 'consumption' -and -not $err) { $script:Ui.AgentWork.ItemsSource = @(Get-AgentWorkRows @($out) | Sort-Object ModelCalls -Descending) }
        Show-HomeCards
    }
    $queries = [ordered]@{ sessions = 'perception-sessions'; consumption = 'perception-consumption'; inventory = 'perception-agent-inventory'; mcpClients = 'perception-mcp-clients'; policyChanges = 'perception-agent-policy-changes' }
    foreach ($k in $queries.Keys) {
        Start-ConsoleWork -Label $k -Command 'Invoke-NamedQuery' -Arguments @{ Name = $queries[$k]; Parameters = @{ window = "${days}d" } } -OnDone $onData -Context $k
    }
    Set-ConsoleStatus ("Reading the last {0} days. Times are UTC." -f $days)
}

function Start-CoverageCheck {
    $script:CoverageRows = @(Get-PermissionRows -Granted $script:GrantedScopes)
    $script:Ui.CoverageGrid.ItemsSource = $script:CoverageRows
    Start-ConsoleWork -Label 'coverage' -Command 'Get-CoverageProbeRows' -OnDone {
        param($out, $err)
        if ($err) { Set-ConsoleStatus "Coverage check failed: $err"; return }
        $script:CoverageRows = @($script:CoverageRows) + @($out)
        $script:Ui.CoverageGrid.ItemsSource = $script:CoverageRows
    }
}

function Start-PackWork {
    param([string]$Mode, [string]$SessionId)
    $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
    $dialog.Description = 'Where to save the evidence pack. It holds tenant data.'
    if ($dialog.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return }
    $days = Get-PeriodDays
    $name = if ($Mode -eq 'Session') { "session-$SessionId" } else { "collect-$days-days" }
    $folder = Join-Path $dialog.SelectedPath ("{0}-{1:yyyyMMdd-HHmmss}" -f $name, (Get-Date))
    Start-ConsoleWork -Label "evidence pack ($name)" -Command 'Invoke-ConsolePack' -Arguments @{ Mode = $Mode; SessionId = $SessionId; Days = $days; Folder = $folder } -Context $folder -OnDone {
        param($out, $err, $ctx)
        if ($err) { [Windows.MessageBox]::Show("The evidence pack could not be completed: $err", 'Perception Audit Console', 'OK', 'Warning') | Out-Null; return }
        $result = @($out)[-1]
        $failed = @($result.Sources | Where-Object { $_.Status -in 'failed', 'skipped', 'partial' })
        $text = "Saved to $($result.Path)`n`n{0} sources, {1} not complete. The manifest lists each with the reason.`n`nOpen the folder?" -f @($result.Sources).Count, $failed.Count
        if ([Windows.MessageBox]::Show($text, 'Evidence pack', 'YesNo', 'Information') -eq 'Yes') { Start-Process explorer.exe $result.Path }
    }
}

# Load a session's transcript: sign in for the MCP server first when no token is held, then read the transcript in the background.
function Start-TranscriptLoad {
    param([hashtable]$Window)
    Write-ConsoleLog "Transcript requested; token held: $([bool]($script:McpToken -and $script:McpToken.ExpiresOn -gt (Get-Date).ToUniversalTime().AddMinutes(5)))"
    $Window.LoadTranscript.IsEnabled = $false
    $load = {
        param($x)
        $x.TranscriptCount.Text = 'Reading the transcript...'
        Start-ConsoleWork -Label 'transcript' -Command 'Get-SessionTranscript' -Arguments @{ SessionId = $x.SessionId } -Context $x -OnDone {
            param($out, $err, $y)
            $y.LoadTranscript.IsEnabled = $true
            if ($err) { $y.TranscriptCount.Text = "The transcript could not be read: $err"; return }
            $y.Transcript = @($out)
            $y.Approvals = @(Get-TranscriptApproval -Rows $y.Transcript)
            $y.TranscriptType.ItemsSource = @('All') + @(if ($y.Approvals.Count) { 'Approvals' }) + @($y.Transcript | Select-Object -ExpandProperty Type -Unique | Sort-Object)
            $y.TranscriptType.SelectedIndex = 0
            $y.LoadTranscript.Content = 'Reload transcript'
        }
    }
    if ($script:McpToken -and $script:McpToken.ExpiresOn -gt (Get-Date).ToUniversalTime().AddMinutes(5)) { & $load $Window; return }
    $Window.TranscriptCount.Text = 'Sign in for the Perception MCP server in the browser page that opens...'
    $Window['Load'] = $load
    Start-ConsoleWork -Label 'transcript sign-in' -Command 'Get-McpTokenInfo' -Arguments @{ Tenant = $script:ContextInfo.TenantId } -Context $Window -OnDone {
        param($out, $err, $x)
        if ($err) { $x.LoadTranscript.IsEnabled = $true; $x.TranscriptCount.Text = "No transcript: $err"; return }
        $script:McpToken = @($out)[-1]
        & $x.Load $x
    }
}

# The calls behind one row of All tool calls per agent. The row names the agent by its Entra agent id where it has one, because
# two agents can share a name, and by name otherwise.
function Get-ToolCallParameters {
    param([object]$Row, [string]$Window)
    @{
        window       = $Window
        toolName     = "$($Row.Tool)"
        entraAgentId = "$($Row.EntraAgentID)"
        agentName    = if ("$($Row.EntraAgentID)") { '' } else { "$($Row.AgentName)" }
    }
}

# The session row the session window shows: the one in the Sessions list when the period has it, or one built from the call.
function Get-CallSessionRow {
    param([object]$Call)
    $found = @($script:SessionRows | Where-Object { $_ -and $_.SessionId -eq $Call.SessionId }) | Select-Object -First 1
    if ($found) { return $found }
    [pscustomobject][ordered]@{ Started = $Call.Started; Minutes = ''; StartedBy = ''; Agents = $Call.AgentName; SessionId = $Call.SessionId }
}

function Test-ToolCallView {
    "$($script:Ui.ActivityView.SelectedItem)" -eq 'All tool calls per agent'
}

function Show-ToolCallWindow {
    param([object]$Row)
    if (-not (Test-ToolCallView) -or -not $Row -or -not ($Row.PSObject.Properties.Name -contains 'Tool')) { Set-ConsoleStatus 'Select a row in All tool calls per agent first.'; return }
    $window = (Get-ViewParameters -View (@(Get-QueryViews 'Activity' | Where-Object Query -eq 'perception-agent-tool-spans')[0]) -Days (Get-PeriodDays) -Agent '').window
    Write-ConsoleLog "Opening tool calls for $($Row.Tool)"
    $win = New-ConsoleWindow $script:CallsXaml
    $d = Get-NamedElements -Window $win -Xaml $script:CallsXaml
    $d['Window'] = $win; $d['Calls'] = @()
    Enable-GridSorting $d
    $win.Tag = $d
    $win.Owner = $script:Ui.Window
    $win.Title = "$($Row.AgentName): $($Row.Tool)"
    $d.Heading.Text = "$($Row.AgentName): $($Row.Tool)"
    $d.SubHeading.Text = '{0} calls in {1} sessions in the last {2}, {3} failed. Select a call and Open session for its timeline and transcript; the transcript holds the tool arguments.' -f $Row.Calls, $Row.Sessions, ($window -replace 'd$', ' days'), $Row.Failed
    $d.Note.Text = 'From the Agent 365 observability records (ExecuteToolBySDK). Times are UTC. These records carry no tool arguments or results.'
    $d.CallCount.Text = 'Loading...'
    $filter = {
        param($s)
        $x = [Windows.Window]::GetWindow($s).Tag
        $rows = @(Select-MatchingRows -Rows $x.Calls -Text $x.CallSearch.Text)
        $x.CallGrid.ItemsSource = $rows
        $x.CallCount.Text = '{0:N0} of {1:N0} calls' -f $rows.Count, @($x.Calls).Count
    }
    $d.CallSearch.Add_TextChanged($filter)
    $open = {
        param($s)
        Invoke-ConsoleAction 'Open session' {
            $x = [Windows.Window]::GetWindow($s).Tag
            $call = $x.CallGrid.SelectedItem
            if (-not $call -or -not "$($call.SessionId)") { Set-ConsoleStatus 'Select a call with a session first.'; return }
            Show-SessionWindow (Get-CallSessionRow $call)
        }
    }
    $d.OpenCallSession.Add_Click($open)
    $d.CallGrid.Add_MouseDoubleClick($open)
    $d.ExportCalls.Add_Click({ param($s) Invoke-ConsoleAction 'Export calls' { $x = [Windows.Window]::GetWindow($s).Tag; Save-GridRows -Rows (Get-GridRows $x.CallGrid) -Name ('tool-calls-{0}.csv' -f ("$($x.Window.Title)" -replace '\W+', '-').ToLowerInvariant()) } })
    $win.Show()
    Start-ConsoleWork -Label "Tool calls for $($Row.Tool)" -Command 'Invoke-NamedQuery' -Arguments @{ Name = 'perception-agent-tool-call-list'; Parameters = (Get-ToolCallParameters -Row $Row -Window $window) } -Context $d -OnDone {
        param($out, $err, $x)
        if ($err) { $x.CallCount.Text = Get-HuntingFailureText -Name 'perception-agent-tool-call-list' -Message $err; return }
        $x.Calls = @($out | Where-Object { $null -ne $_ })
        $x.CallGrid.ItemsSource = $x.Calls
        $x.CallCount.Text = '{0:N0} calls' -f @($x.Calls).Count
    }
}

function Show-SessionWindow {
    param([object]$Row)
    if (-not $Row) { Set-ConsoleStatus 'Select a session first.'; return }
    Write-ConsoleLog "Opening session $($Row.SessionId)"
    $win = New-ConsoleWindow $script:SessionXaml
    $d = Get-NamedElements -Window $win -Xaml $script:SessionXaml
    $d['Window'] = $win; $d['SessionId'] = $Row.SessionId; $d['Timeline'] = @()
    Enable-GridSorting $d
    $win.Tag = $d
    $win.Owner = $script:Ui.Window
    $win.Title = "Session $($Row.SessionId)"
    $d.Heading.Text = "Session $($Row.SessionId)"
    $d.SubHeading.Text = "Started $($Row.Started) UTC, $($Row.Minutes) minutes. $(if ($Row.StartedBy) { "Started by $($Row.StartedBy)." } else { 'Started by an agent or automation.' }) Agents: $($Row.Agents)."
    $d.Note.Text = 'Times are UTC. Only the Agent 365 records carry the session id; tool runs, Graph requests and sign-ins are tied to the session by agent and time, so a concurrent session of the same agent also appears.'
    $d.SummaryGrid.ItemsSource = @($Row.PSObject.Properties | ForEach-Object { [pscustomobject]@{ Field = $_.Name; Value = "$($_.Value)" } })
    $d.Defender.Add_Click({ param($s) Invoke-ConsoleAction 'Open in Defender' { $x = [Windows.Window]::GetWindow($s).Tag; Open-Url "https://security.microsoft.com/perception/session/$($x.SessionId)" } })
    $d.Pack.Add_Click({ param($s) Invoke-ConsoleAction 'Save evidence pack' { $x = [Windows.Window]::GetWindow($s).Tag; Start-PackWork -Mode 'Session' -SessionId $x.SessionId } })
    $d.ExportTimeline.Add_Click({ param($s) Invoke-ConsoleAction 'Export timeline' { $x = [Windows.Window]::GetWindow($s).Tag; Save-GridRows -Rows $x.Timeline -Name "timeline-$($x.SessionId).csv" } })
    $filter = {
        param($s)
        $x = [Windows.Window]::GetWindow($s).Tag
        $rows = @(Select-MatchingRows -Rows $x.Timeline -Text $x.TimelineSearch.Text -Column 'Source' -Value "$($x.TimelineSource.SelectedItem)")
        $x.TimelineGrid.ItemsSource = $rows
        $x.TimelineCount.Text = '{0:N0} of {1:N0} events' -f $rows.Count, @($x.Timeline).Count
    }
    $d.TimelineSearch.Add_TextChanged($filter)
    $d.TimelineSource.Add_SelectionChanged($filter)
    $d['Transcript'] = @()
    $d['Approvals'] = @()
    $d.TranscriptCount.Text = 'The transcript holds every agent message, tool request with its arguments, and tool output. Loading it opens a browser sign-in for the Perception MCP server.'
    $transcriptFilter = {
        param($s)
        $x = [Windows.Window]::GetWindow($s).Tag
        if ("$($x.TranscriptType.SelectedItem)" -eq 'Approvals') {
            $rows = @(Select-MatchingRows -Rows $x.Approvals -Text $x.TranscriptSearch.Text)
            $x.TranscriptGrid.ItemsSource = $rows
            $x.TranscriptCount.Text = '{0:N0} approval requests. Decision and DecidedBy (a user id) come from the reply in the transcript; select a row for the full request.' -f $rows.Count
            return
        }
        $rows = @(Select-MatchingRows -Rows $x.Transcript -Text $x.TranscriptSearch.Text -Column 'Type' -Value "$($x.TranscriptType.SelectedItem)")
        if ($x.HideUsage.IsChecked) { $rows = @($rows | Where-Object { -not ($_.Type -eq 'agentMessage' -and $_.Content -eq 'Usage') }) }
        $x.TranscriptGrid.ItemsSource = $rows
        if (@($x.Transcript).Count) { $x.TranscriptCount.Text = '{0:N0} of {1:N0} messages' -f $rows.Count, @($x.Transcript).Count }
    }
    $d.TranscriptSearch.Add_TextChanged($transcriptFilter)
    $d.TranscriptType.Add_SelectionChanged($transcriptFilter)
    $d.HideUsage.Add_Click($transcriptFilter)
    $d.TranscriptGrid.Add_SelectionChanged({ param($s) $x = [Windows.Window]::GetWindow($s).Tag; $r = $x.TranscriptGrid.SelectedItem; $x.MessageText.Text = if ($r) { "$($r.Content)" } else { '' } })
    $d.ExportTranscript.Add_Click({ param($s) Invoke-ConsoleAction 'Export transcript' { $x = [Windows.Window]::GetWindow($s).Tag; Save-GridRows -Rows $x.Transcript -Name "transcript-$($x.SessionId).csv" } })
    $d.LoadTranscript.Add_Click({ param($s) Invoke-ConsoleAction 'Load transcript' { Start-TranscriptLoad ([Windows.Window]::GetWindow($s).Tag) } })
    $win.Show()

    $days = [Math]::Min(30, [Math]::Max(1, [int][Math]::Ceiling(((Get-Date).ToUniversalTime() - ([datetime]"$($Row.Started)").ToUniversalTime()).TotalDays) + 1))
    $d.TimelineCount.Text = 'Loading the timeline...'
    Start-ConsoleWork -Label 'timeline' -Command 'Invoke-NamedQuery' -Arguments @{ Name = 'perception-session-trail'; Parameters = @{ sessionId = $Row.SessionId; window = "${days}d" } } -Context $d -OnDone {
        param($out, $err, $x)
        if ($err) { $x.TimelineCount.Text = "The timeline could not be read: $err"; return }
        $x.Timeline = @($out)
        $sources = @('All') + @($x.Timeline | Select-Object -ExpandProperty Source -Unique | Sort-Object)
        $x.TimelineSource.ItemsSource = $sources
        $x.TimelineSource.SelectedIndex = 0
        $x.TimelineGrid.ItemsSource = $x.Timeline
        $x.TimelineCount.Text = '{0:N0} events' -f $x.Timeline.Count
    }
    Start-ConsoleWork -Label 'tools' -Command 'Invoke-NamedQuery' -Arguments @{ Name = 'perception-session-tools'; Parameters = @{ sessionId = $Row.SessionId; window = "${days}d" } } -Context $d -OnDone {
        param($out, $err, $x)
        if ($err) { $x.ToolsGrid.ItemsSource = @([pscustomobject]@{ Error = $err }) } else { $x.ToolsGrid.ItemsSource = @($out) }
    }
    Start-ConsoleWork -Label 'session record' -Command 'Get-SessionRecordRows' -Arguments @{ SessionId = $Row.SessionId } -Context $d -OnDone {
        param($out, $err, $x)
        $extra = @(); if ($err) { $extra = @([pscustomobject]@{ Field = 'Session record'; Value = "Not available: $err" }) } else { $extra = @($out | Where-Object { $null -ne $_ }) }
        $x.SummaryGrid.ItemsSource = @($x.SummaryGrid.ItemsSource) + $extra
    }
}

function Show-Console {
    param([object]$Context)
    if (-not $IsWindows) { throw 'The console needs Windows. Use -Collect or -Session on other systems.' }
    if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') { throw 'The console needs a single-threaded apartment: start it with Start-Console.cmd, or pwsh -STA -File .\Perception-Audit-Console.ps1 -Gui.' }
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms
    $script:ContextInfo = [pscustomobject]@{ Account = [string]$Context.Account; TenantId = [string]$Context.TenantId }
    $script:GrantedScopes = @($Context.Scopes)
    $script:Data = @{}; $script:DataErrors = @{}; $script:SessionRows = @()
    $null = Get-GraphAccessToken

    $win = New-ConsoleWindow $script:MainXaml
    $script:Ui = Get-NamedElements -Window $win -Xaml $script:MainXaml
    $script:Ui['Window'] = $win
    Enable-GridSorting $script:Ui
    $script:Ui.Account.Text = "$($Context.Account), tenant $($Context.TenantId)"
    $script:Ui.Account.ToolTip = $script:Ui.Account.Text
    $script:Ui.NotCollected.ItemsSource = @($script:NotCollected | ForEach-Object { "- $_" })

    $script:Ui.NavHome.Add_Checked({ Select-ConsolePage 'Home' })
    $script:Ui.NavSessions.Add_Checked({ Select-ConsolePage 'Sessions' })
    $script:Ui.NavCoverage.Add_Checked({ Select-ConsolePage 'Coverage' })
    $script:Ui.NavAgents.Add_Checked({ Invoke-ConsoleAction 'Open Agents' { Select-ConsolePage 'Agents' } })
    $script:Ui.NavActivity.Add_Checked({ Invoke-ConsoleAction 'Open Activity' { Select-ConsolePage 'Activity' } })
    $script:Ui.NavChanges.Add_Checked({ Invoke-ConsoleAction 'Open Changes' { Select-ConsolePage 'Changes' } })
    $script:AgentRows = @()
    foreach ($page in 'Activity', 'Changes') {
        Initialize-QueryPage $page
        $script:Ui["${page}View"].Add_SelectionChanged({ param($s) if ($script:Ui.Window.IsLoaded) { Invoke-ConsoleAction 'Change view' { Show-QueryView ($s.Name -replace 'View$', '') } } })
        $script:Ui["${page}Agent"].Add_SelectionChanged({ param($s) if ($script:Ui.Window.IsLoaded) { Invoke-ConsoleAction 'Change agent' { Show-QueryView ($s.Name -replace 'Agent$', '') } } })
        $script:Ui["${page}Search"].Add_TextChanged({ param($s) Invoke-ConsoleAction 'Search' { Show-QueryViewRows ($s.Name -replace 'Search$', '') } })
        $script:Ui["${page}Export"].Add_Click({ param($s) $pg = $s.Name -replace 'Export$', ''; Invoke-ConsoleAction 'Export' { Save-GridRows -Rows (Get-GridRows $script:Ui["${pg}Grid"]) -Name ("{0}.csv" -f ("$($script:Ui["${pg}View"].SelectedItem)" -replace '\W+', '-').ToLowerInvariant()) } })
    }
    $script:Ui.ActivityCalls.Add_Click({ Invoke-ConsoleAction 'Tool calls' { Show-ToolCallWindow $script:Ui.ActivityGrid.SelectedItem } })
    $script:Ui.ActivityGrid.Add_MouseDoubleClick({ if (Test-ToolCallView) { Invoke-ConsoleAction 'Tool calls' { Show-ToolCallWindow $script:Ui.ActivityGrid.SelectedItem } } })
    $script:Ui.ActivityView.Add_SelectionChanged({ $script:Ui.ActivityCalls.Visibility = if (Test-ToolCallView) { 'Visible' } else { 'Collapsed' } })
    $script:Ui.ActivityCalls.Visibility = if (Test-ToolCallView) { 'Visible' } else { 'Collapsed' }
    $script:Ui.AgentSearch.Add_TextChanged({ Invoke-ConsoleAction 'Search agents' { Show-AgentList } })
    $script:Ui.AgentGrid.Add_SelectionChanged({ Invoke-ConsoleAction 'Select agent' { Show-AgentDetail } })
    $script:Ui.AgentActivity.Add_Click({ Invoke-ConsoleAction 'Agent activity' { Open-AgentActivity } })
    $script:Ui.AgentSessions.Add_Click({ Invoke-ConsoleAction 'Agent sessions' { Open-AgentSessions } })
    $script:Ui.AgentRisks.Add_Click({ Invoke-ConsoleAction 'Agent risks' { Open-AgentRisks } })
    $script:Ui.AgentExport.Add_Click({ Invoke-ConsoleAction 'Export agents' { Save-GridRows -Rows (Get-GridRows $script:Ui.AgentGrid) -Name 'perception-agents.csv' } })
    $script:Ui.Refresh.Add_Click({ Invoke-ConsoleAction 'Refresh' { Start-ConsoleRefresh; Start-CoverageCheck } })
    $script:Ui.Period.Add_SelectionChanged({ if ($script:Ui.Window.IsLoaded) { Start-ConsoleRefresh } })
    $script:Ui.PackPeriod.Add_Click({ Invoke-ConsoleAction 'Save evidence pack' { Start-PackWork -Mode 'Collect' } })
    $script:Ui.SessionSearch.Add_TextChanged({ Invoke-ConsoleAction 'Search sessions' { Show-SessionList } })
    $script:Ui.SessionInitiation.Add_SelectionChanged({ if ($script:Ui.Window.IsLoaded) { Show-SessionList } })
    $script:Ui.SessionGrid.Add_MouseDoubleClick({ Invoke-ConsoleAction 'Open session' { Show-SessionWindow $script:Ui.SessionGrid.SelectedItem } })
    $script:Ui.OpenSession.Add_Click({ Invoke-ConsoleAction 'Open session' { Show-SessionWindow $script:Ui.SessionGrid.SelectedItem } })
    $script:Ui.OpenDefender.Add_Click({ Invoke-ConsoleAction 'Open in Defender' { $r = $script:Ui.SessionGrid.SelectedItem; if ($r) { Open-Url "https://security.microsoft.com/perception/session/$($r.SessionId)" } } })
    $script:Ui.NavPlaybooks.Add_Checked({ Invoke-ConsoleAction 'Open Playbooks' { Select-ConsolePage 'Playbooks'; Show-PlaybookList } })
    $script:Ui.PlaybookLoad.Add_Click({ Invoke-ConsoleAction 'Load playbooks' { Start-PlaybookLoad } })
    $script:Ui.SessionPlaybooks.Add_Click({ Invoke-ConsoleAction 'Load playbooks' { Start-PlaybookLoad } })
    $script:Ui.PlaybookSearch.Add_TextChanged({ Invoke-ConsoleAction 'Search playbooks' { Show-PlaybookList } })
    $script:Ui.PlaybookSessions.Add_Click({ Invoke-ConsoleAction 'Playbook sessions' { Open-PlaybookSessions } })
    $script:Ui.PlaybookOpen.Add_Click({ Invoke-ConsoleAction 'Open playbook in Defender' { $r = $script:Ui.PlaybookGrid.SelectedItem; if ($r -and $r.PortalLink) { Open-Url $r.PortalLink } } })
    $script:Ui.PlaybookExport.Add_Click({ Invoke-ConsoleAction 'Export playbooks' { Save-GridRows -Rows (Get-GridRows $script:Ui.PlaybookGrid) -Name 'perception-playbooks.csv' } })
    $script:Ui.ExportSessions.Add_Click({ Invoke-ConsoleAction 'Export sessions' { Save-GridRows -Rows (Get-GridRows $script:Ui.SessionGrid) -Name 'perception-sessions.csv' } })

    $timer = New-Object Windows.Threading.DispatcherTimer
    $timer.Interval = [TimeSpan]::FromMilliseconds(400)
    $timer.Add_Tick({ Update-ConsoleWork })
    $timer.Start()
    $win.Add_Loaded({ Start-ConsoleRefresh; Start-CoverageCheck })
    $win.Add_Closed({ foreach ($w in $script:Work.ToArray()) { Stop-Job -Job $w.Job -ErrorAction SilentlyContinue; Remove-Job -Job $w.Job -Force -ErrorAction SilentlyContinue } })
    if ($script:UpdateAvailable) { Set-ConsoleStatus "This copy is not the latest version. Get the latest: $script:LatestPage" }
    $null = $win.ShowDialog()
    $timer.Stop()
}

if ($script:LoadOnly) { return }

# ---------------------------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------------------------
if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Write-Host 'Installing Microsoft.Graph.Authentication 2.39.0 (CurrentUser)...' -ForegroundColor Yellow
    Install-Module Microsoft.Graph.Authentication -RequiredVersion 2.39.0 -Repository PSGallery -Scope CurrentUser
}
Import-Module Microsoft.Graph.Authentication -ErrorAction Stop

if (-not $ClientId -and $env:PERCEPTION_AUDIT_CLIENT_ID) { $ClientId = $env:PERCEPTION_AUDIT_CLIENT_ID }
if (-not $TenantId -and $env:PERCEPTION_AUDIT_TENANT_ID) { $TenantId = $env:PERCEPTION_AUDIT_TENANT_ID }
if ($PSCmdlet.ParameterSetName -eq 'Collect' -and -not $AuditDays) { $AuditDays = $Days }
if ($RateCard) { $null = Read-RateCard $RateCard }
$Skip = Resolve-SkipList $Skip

$script:UpdateAvailable = Test-UpdateAvailable
if ($script:UpdateAvailable) { Write-Host "This copy is not the latest version of the tool. Get the latest: $script:LatestPage" -ForegroundColor Yellow }

$mode = $PSCmdlet.ParameterSetName
$scopes = Get-RequiredScope -Mode $mode -Skip $Skip -IncludeAudit:($mode -eq 'Collect')
$connect = New-ConnectSettings -Scopes $scopes -Tenant $TenantId -Client $ClientId -SignIn:($mode -eq 'SignIn')
try { Connect-GraphSession -Connect $connect -DeviceCode:$DeviceCode -Fresh:($mode -eq 'SignIn') }
catch {
    $optional = @($scopes | Where-Object { $script:OptionalScopes -contains $_ })
    if (-not (Test-ConsentRefusal $_.Exception.Message) -or -not $optional -or $ClientId) { throw }
    Write-Host ("Sign-in needs administrator approval for a permission. Signing in again without {0}; the sources that need it are skipped." -f ($optional -join ', ')) -ForegroundColor Yellow
    $scopes = @($scopes | Where-Object { $optional -notcontains $_ })
    $connect = New-ConnectSettings -Scopes $scopes -Tenant $TenantId -Client $ClientId -SignIn:($mode -eq 'SignIn')
    Connect-GraphSession -Connect $connect -DeviceCode:$DeviceCode -Fresh:($mode -eq 'SignIn')
}
$context = Get-MgContext
if ($mode -eq 'Gui') {
    $script:MissingScopes = Get-MissingScope -Requested (Get-RequiredScope -Mode 'SignIn') -Granted @($context.Scopes)
    Show-Console -Context $context
    return
}
$script:MissingScopes = Get-MissingScope -Requested (Get-RequiredScope -Mode $mode -Skip $Skip -IncludeAudit:($mode -eq 'Collect')) -Granted @($context.Scopes)
Write-Host "Signed in as $($context.Account) to tenant $($context.TenantId)" -ForegroundColor DarkGray
if ($script:MissingScopes) { Write-Host ("Not consented, so the sources that need them are skipped: {0}" -f ($script:MissingScopes -join ', ')) -ForegroundColor Yellow }
if (-not $TenantId) { Write-Host 'No -TenantId was given, so this is the tenant of the saved sign-in. Pass -TenantId to collect from another tenant.' -ForegroundColor DarkGray }
if ($mode -eq 'SignIn') { Write-Host 'Signed in. Later runs reuse this sign-in.' -ForegroundColor Green; return }

$runStarted = Get-Date
$stamp = '{0:yyyyMMdd-HHmmss}' -f $runStarted
if ($mode -eq 'Session') {
    $script:PackDir = New-PackFolder -Requested $OutDir -Name "session-$Session-$stamp"
    Write-Host "Collecting session $Session" -ForegroundColor Cyan
    if ($Transcript) {
        Write-Host 'Signing in for the session transcript: a browser page opens.' -ForegroundColor DarkGray
        try { $null = Get-PerceptionMcpToken -Tenant $context.TenantId -Client $(if ($ClientId) { $ClientId } else { $script:GraphCliClientId }) -LoginHint $context.Account }
        catch { Write-Warning "The transcript is skipped: $($_.Exception.Message)" }
    }
    Invoke-SessionCollect -SessionId $Session -WithTranscript:($Transcript -and $script:McpToken)
    Complete-Pack -Mode 'Session' -Parameters @{ SessionId = $Session; Skip = @($Skip); Transcript = [bool]$Transcript; DownloadOutputs = (-not $NoOutputs -and $Skip -notcontains 'Sessions') } -Started $runStarted -Note 'Session chat, task steps, and approvals are in the Perception portal only.'
} else {
    $script:PackDir = New-PackFolder -Requested $OutDir -Name "collect-$stamp"
    Write-Host ("Collecting {0} days of Perception evidence{1}" -f $Days, $(if ($AgentName) { " for $AgentName" })) -ForegroundColor Cyan
    $agentCount = Invoke-Collect
    Complete-Pack -Mode 'Collect' -Parameters @{ Days = $Days; AuditDays = $AuditDays; AgentName = $AgentName; Skip = @($Skip); DownloadOutputs = [bool]$DownloadOutputs; IncludeToolRunsFromAudit = [bool]$IncludeToolRunsFromAudit; RateCard = $(if ($RateCard) { Split-Path -Leaf $RateCard } else { '' }) } -Started $runStarted -Note "Agents: $agentCount."
}
