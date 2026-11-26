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

.PARAMETER SignIn
  Sign in once with every permission the tool uses. Later runs reuse the saved sign-in.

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
  dashboards, and changes to playbook automation rules and budgets. See the README.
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
$script:LatestPage = 'https://github.com/AkramMSFT/Perception-Audit-Console#quick-start'
$script:LatestTree = 'https://api.github.com/repos/AkramMSFT/Perception-Audit-Console/git/trees/main'
$script:UpdateCheckFile = Join-Path $script:DataRoot 'update-check.json'

# The Perception queries in the order they run. The inventory comes first: the identity, sign-in and directory sources need its agent ids.
$script:CollectQueries = @(
    'perception-agent-inventory', 'perception-agent-tool-activity', 'perception-agent-tool-calls',
    'perception-agent-actions-beyond-tools', 'perception-agent-signins', 'perception-agent-setup-and-role-changes',
    'perception-agent-graph-requests', 'perception-agent-conditional-access-changes', 'perception-agent-policy-changes',
    'perception-api-activity', 'perception-mcp-clients', 'perception-sessions', 'perception-session-tools', 'perception-consumption'
)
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
    'Session chat, task steps, and approvals: in the Perception portal only. The Perception MCP server is planned as the source of session messages.',
    'Prompt and response text: not in any audit record.',
    'Insights dashboards (Agent activity, AI estate and risk, Cost and usage): portal only.',
    'Changes to playbook automation rules and budgets, and calls to the Perception MCP server tools: no audit record found.'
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

# A Graph call, retried on throttling (429) and transient 5xx with the service's delay.
function Invoke-Graph {
    param([string]$Method = 'GET', [string]$Uri, [object]$Body)
    $call = @{ Method = $Method; Uri = $Uri; OutputType = 'PSObject' }
    if ($null -ne $Body) { $call['Body'] = ($Body | ConvertTo-Json -Depth 8); $call['ContentType'] = 'application/json' }
    for ($attempt = 1; ; $attempt++) {
        try { return Invoke-MgGraphRequest @call }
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
        $flat[$p.Name] = if ($null -eq $v) { '' } elseif ($v -is [datetime] -or $v -is [datetimeoffset]) { ConvertTo-UtcText $v } elseif ($v -is [string] -or $v -is [ValueType]) { $v } else { $v | ConvertTo-Json -Compress -Depth 12 }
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
    Write-Host ('{0,-40} {1,-8} {2,7} rows  {3}' -f $Source, $state, $list.Count, $ErrorText) -ForegroundColor $colour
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
    $response = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType HttpResponseMessage
    $type = "$($response.Content.Headers.ContentType.MediaType)"
    $bytes = [byte[]]$response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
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
        InitiatedByAgent     = $by.agent.displayName
        Agents               = (@($Runs | ForEach-Object { $_.agent.displayName } | Select-Object -Unique) -join '; ')
        Inputs               = (@($Inputs | ForEach-Object { if ($_.displayName) { "$($_.kind)=$($_.value) ($($_.displayName))" } else { "$($_.kind)=$($_.value)" } }) -join '; ')
        Outputs              = $OutputCount
        Tags                 = (@($SessionRecord.tags) -join '; ')
    }
}

function ConvertTo-AgentRunRow {
    param([string]$SessionId, [object]$Run)
    [pscustomobject]@{
        SessionId          = $SessionId
        RunId              = $Run.id
        AgentName          = $Run.agent.displayName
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
            $sessions = @(Get-GraphAll "$script:GraphBeta/security/agenticSecurity/sessions?`$top=100" | Where-Object { $_.createdDateTime -and ([datetime]$_.createdDateTime).ToUniversalTime() -ge $now.AddDays(-$Days) } |
                Sort-Object { [datetime]$_.createdDateTime } -Descending | Select-Object -First $MaxSessions)
            $listed = $true
            foreach ($s in $sessions) {
                $detail = Get-SessionDetail -SessionRecord $s -Download:$DownloadOutputs -Folder (Join-Path $script:PackDir 'session-outputs')
                if ($AgentName -and -not ($detail.RawRuns | Where-Object { $_.agent.displayName -eq $AgentName -or $agentAppIds -contains "$($_.agent.applicationId)" })) { continue }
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
            $upns = @($agents | Where-Object { $_.AgentUserUpn } | ForEach-Object { $_.AgentUserUpn })
            try {
                if (-not $upns) { throw 'No agent user UPNs found to filter tool runs.' }
                $result = Invoke-AuditSearch -Start $start -End $now -Operations @('SentinelAIToolRunCompleted') -UserPrincipalNames $upns
                Write-Source -Source 'Audit: tool runs' -File 'audit-tool-runs.csv' -Rows $result.Rows -Started $started -Request $request -ErrorText $result.Note -Status $(if ($result.Note) { 'partial' })
            } catch { Write-Source -Source 'Audit: tool runs' -File '' -Rows @() -Started $started -Request $request -ErrorText $_.Exception.Message }
        }
    }
    @($agents).Count
}

function Invoke-SessionCollect {
    param([string]$SessionId)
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
        foreach ($name in 'perception-sessions', 'perception-session-trail', 'perception-session-tools', 'perception-agent-policy-changes') {
            Write-Source -Source "Hunting: $name" -File '' -Rows @() -Started (Get-Date) -Request "runHuntingQuery $name.kql" -ErrorText 'The session started more than 30 days ago, beyond what Advanced Hunting keeps.' -Status 'skipped'
        }
        return
    }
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
    $context = try { Get-MgContext } catch { $null }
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
    Write-Host "Evidence pack: $result" -ForegroundColor Cyan
    Write-Host 'The pack holds tenant data. Keep it where your evidence handling rules allow.' -ForegroundColor DarkGray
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

if (Test-UpdateAvailable) { Write-Host "This copy is not the latest version of the tool. Get the latest: $script:LatestPage" -ForegroundColor Yellow }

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
    Invoke-SessionCollect -SessionId $Session
    Complete-Pack -Mode 'Session' -Parameters @{ SessionId = $Session; Skip = @($Skip); DownloadOutputs = (-not $NoOutputs -and $Skip -notcontains 'Sessions') } -Started $runStarted -Note 'Session chat, task steps, and approvals are in the Perception portal only.'
} else {
    $script:PackDir = New-PackFolder -Requested $OutDir -Name "collect-$stamp"
    Write-Host ("Collecting {0} days of Perception evidence{1}" -f $Days, $(if ($AgentName) { " for $AgentName" })) -ForegroundColor Cyan
    $agentCount = Invoke-Collect
    Complete-Pack -Mode 'Collect' -Parameters @{ Days = $Days; AuditDays = $AuditDays; AgentName = $AgentName; Skip = @($Skip); DownloadOutputs = [bool]$DownloadOutputs; IncludeToolRunsFromAudit = [bool]$IncludeToolRunsFromAudit; RateCard = $(if ($RateCard) { Split-Path -Leaf $RateCard } else { '' }) } -Started $runStarted -Note "Agents: $agentCount."
}
