BeforeAll {
    # Stand-ins so the tests run without the Microsoft Graph module or a tenant.
    function Get-MgContext { [pscustomobject]@{ Account = 'tester@contoso.com'; TenantId = '00000000-0000-0000-0000-000000000000' } }
    function Invoke-MgGraphRequest { throw 'Tests must mock Graph calls.' }

    . (Join-Path $PSScriptRoot '..\Perception-Audit-Console.ps1')
}

Describe 'Bundled queries' {
    It 'has every query the collector and the session mode run' {
        foreach ($name in @($script:CollectQueries) + 'perception-session-trail') {
            Join-Path $script:QueryDir "$name.kql" | Should -Exist
        }
    }
    It 'gives every collected query a window parameter the collector can set' {
        foreach ($name in $script:CollectQueries) {
            (Get-QueryText $name) | Should -Match '(?m)^let window = \d+d;'
        }
    }
    It 'gives the session queries a sessionId parameter' {
        foreach ($name in 'perception-sessions', 'perception-session-tools', 'perception-session-trail') {
            (Get-QueryText $name) | Should -Match '(?m)^let sessionId = '
        }
    }
    It 'fails clearly on a query that is not bundled' {
        { Get-QueryText 'no-such-query' } | Should -Throw '*not in*'
    }
}

Describe 'Set-KqlParameter' {
    BeforeAll { $text = "let window = 7d;`nlet agentName = `"`";`nlet perceptionOnly = true;`nCloudAppEvents" }
    It 'writes a timespan as is' {
        (Set-KqlParameter -Text $text -Name 'window' -Value '30d') | Should -Match '(?m)^let window = 30d;$'
    }
    It 'quotes a string and escapes quotes and backslashes' {
        $r = Set-KqlParameter -Text $text -Name 'agentName' -Value 'A "quoted" \ name'
        $r | Should -Match ([regex]::Escape('let agentName = "A \"quoted\" \\ name";'))
    }
    It 'writes a boolean as a KQL boolean' {
        (Set-KqlParameter -Text $text -Name 'perceptionOnly' -Value $false) | Should -Match '(?m)^let perceptionOnly = false;$'
    }
    It 'leaves the text alone when the query has no such parameter' {
        (Set-KqlParameter -Text $text -Name 'sessionId' -Value 'x') | Should -BeExactly $text
    }
    It 'cannot be used to add a statement' {
        $r = Set-KqlParameter -Text $text -Name 'agentName' -Value '"; print 1; let x = "'
        ($r -split "`n" | Where-Object { $_ -match '^let agentName' }) | Should -Be 'let agentName = "\"; print 1; let x = \"";'
    }
}

Describe 'Get-RequiredScope' {
    It 'asks only for hunting and sessions for one session' {
        Get-RequiredScope -Mode 'Session' | Should -Be @('ThreatHunting.Read.All', 'Perception.Read.All')
    }
    It 'asks only for hunting for one session when sessions are skipped' {
        Get-RequiredScope -Mode 'Session' -Skip 'Sessions' | Should -Be @('ThreatHunting.Read.All')
    }
    It 'leaves out what a skipped source needs' {
        $s = Get-RequiredScope -Mode 'Collect' -Skip 'Sessions', 'Identities', 'SignIns', 'DirectoryAudits', 'Audit' -IncludeAudit
        $s | Should -Be @('ThreatHunting.Read.All')
    }
    It 'asks for every read permission at sign-in, and never a write permission' {
        $s = Get-RequiredScope -Mode 'SignIn'
        $s | Should -Contain 'AuditLogsQuery.Read.All'
        $s | Where-Object { $_ -notmatch '\.Read\.All$' } | Should -BeNullOrEmpty
    }
}

Describe 'Resolve-SkipList' {
    It 'splits a comma list passed as one word, and keeps the known spelling' {
        Resolve-SkipList 'sessions,Audit' | Should -Be @('Sessions', 'Audit')
        Resolve-SkipList 'Hunting', 'SignIns; Audit' | Should -Be @('Hunting', 'SignIns', 'Audit')
    }
    It 'refuses an unknown source' {
        { Resolve-SkipList 'Sessions,Nope' } | Should -Throw '*Got: Nope*'
    }
    It 'returns nothing for nothing' {
        @(Resolve-SkipList @()) | Should -BeNullOrEmpty
    }
}

Describe 'Sign-in helpers' {
    It 'explains a missing consent' {
        (Get-SignInHelp 'AADSTS65001: The user or administrator has not consented') | Should -Match 'consent'
    }
    It 'rejects a client id that is not a GUID, and one without a tenant' {
        { New-ConnectSettings -Scopes 'x' -Client 'not-a-guid' -Tenant 't' } | Should -Throw '*GUID*'
        { New-ConnectSettings -Scopes 'x' -Client '11111111-1111-1111-1111-111111111111' } | Should -Throw '*TenantId*'
    }
    It 'passes scopes, tenant and client to the sign-in' {
        $c = New-ConnectSettings -Scopes 'A', 'A', 'B' -Tenant 'contoso.com' -Client '11111111-1111-1111-1111-111111111111'
        $c.Scopes | Should -Be @('A', 'B')
        $c.TenantId | Should -Be 'contoso.com'
    }
}

Describe 'Invoke-KeepingSavedSignIn' {
    BeforeEach {
        $script:keepPath = $script:SavedSignInPath
        $script:SavedSignInPath = Join-Path $TestDrive 'mg.authrecord.json'
        'saved' | Set-Content -LiteralPath $script:SavedSignInPath -NoNewline
    }
    AfterEach { $script:SavedSignInPath = $script:keepPath }
    It 'puts the saved sign-in back when the attempt fails' {
        { Invoke-KeepingSavedSignIn { Remove-Item -LiteralPath $script:SavedSignInPath; throw 'declined' } } | Should -Throw 'declined'
        Get-Content -Raw -LiteralPath $script:SavedSignInPath | Should -Be 'saved'
    }
    It 'puts it back when the attempt is stopped without an error' {
        foreach ($i in 1) { Invoke-KeepingSavedSignIn { Remove-Item -LiteralPath $script:SavedSignInPath; break } }
        Get-Content -Raw -LiteralPath $script:SavedSignInPath | Should -Be 'saved'
    }
    It 'keeps a new sign-in that succeeded' {
        Invoke-KeepingSavedSignIn { 'new' | Set-Content -LiteralPath $script:SavedSignInPath -NoNewline }
        Get-Content -Raw -LiteralPath $script:SavedSignInPath | Should -Be 'new'
    }
}

Describe 'Invoke-Graph' {
    It 'retries on throttling and returns the answer' {
        $script:calls = 0
        Mock Wait-Responsive { }
        Mock Invoke-MgGraphRequest {
            $script:calls++
            if ($script:calls -lt 3) {
                $ex = [Exception]::new('Too Many Requests')
                Add-Member -InputObject $ex -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = 429; Headers = $null })
                throw $ex
            }
            [pscustomobject]@{ value = @(1) }
        }
        (Invoke-Graph -Uri 'https://graph.microsoft.com/v1.0/x').value | Should -Be @(1)
        $script:calls | Should -Be 3
        Should -Invoke Wait-Responsive -Times 2
    }
    It 'does not retry a refusal' {
        $script:calls = 0
        Mock Invoke-MgGraphRequest {
            $script:calls++
            $ex = [Exception]::new('Forbidden')
            Add-Member -InputObject $ex -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = 403; Headers = $null })
            throw $ex
        }
        { Invoke-Graph -Uri 'https://graph.microsoft.com/v1.0/x' } | Should -Throw '*Forbidden*'
        $script:calls | Should -Be 1
    }
    It 'follows every page' {
        Mock Invoke-Graph {
            if ($Uri -eq 'p1') { [pscustomobject]@{ value = @('a', 'b'); '@odata.nextLink' = 'p2' } }
            else { [pscustomobject]@{ value = @('c') } }
        }
        @(Get-GraphAll -Uri 'p1') | Should -Be @('a', 'b', 'c')
        @(Get-GraphAll -Uri 'p1' -Max 2) | Should -Be @('a', 'b')
    }
}

Describe 'Rows and files' {
    It 'protects cells that Excel would run as a formula, and keeps numbers' {
        Protect-CsvCell '=HYPERLINK("x")' | Should -Be "'=HYPERLINK(`"x`")"
        Protect-CsvCell '@SUM(1)' | Should -Be "'@SUM(1)"
        Protect-CsvCell '-12.5' | Should -Be '-12.5'
        Protect-CsvCell 'Agent' | Should -Be 'Agent'
        Protect-CsvCell 5 | Should -Be 5
    }
    It 'flattens objects and lists to JSON' {
        $r = ConvertTo-FlatRow ([pscustomobject]@{ A = 'x'; B = @(1, 2); C = $null; D = [pscustomobject]@{ k = 'v' } })
        $r.A | Should -Be 'x'
        $r.B | Should -Be '[1,2]'
        $r.C | Should -Be ''
        $r.D | Should -Be '{"k":"v"}'
    }
    It 'keeps a one-item list a list, so it shows without quotes' {
        $r = ConvertTo-FlatRow ([pscustomobject]@{ Agents = @('Recon Agent') })
        $r.Agents | Should -Be '["Recon Agent"]'
        ConvertTo-ListText $r.Agents | Should -Be 'Recon Agent'
    }
    It 'writes times as ISO 8601 UTC, reading a time with no zone as UTC' {
        ConvertTo-UtcText ([datetime]::SpecifyKind([datetime]'2026-11-26 05:41:48', 'Unspecified')) | Should -Be '2026-11-26T05:41:48.000Z'
        ConvertTo-UtcText ([datetimeoffset]'2026-11-26T09:41:48+04:00') | Should -Be '2026-11-26T05:41:48.000Z'
        (ConvertTo-FlatRow ([pscustomobject]@{ At = [datetime]::SpecifyKind([datetime]'2026-11-26 05:41:48', 'Utc') })).At | Should -Be '2026-11-26T05:41:48.000Z'
        (ConvertTo-CsvRows @([pscustomobject]@{ At = [datetime]::SpecifyKind([datetime]'2026-11-26 05:41:48', 'Utc') })).At | Should -Be '2026-11-26T05:41:48.000Z'
    }
    It 'drops the type notes Graph adds beside numbers' {
        $r = ConvertTo-FlatRow ([pscustomobject]@{ Calls = 5; 'Calls@odata.type' = '#Int64' })
        $r.PSObject.Properties.Name | Should -Be @('Calls')
    }
    It 'always asks the hunting API for 30 days, whatever the window' {
        Mock Invoke-Graph { [pscustomobject]@{ results = @() } }
        $null = Invoke-HuntingQuery -Text 'x'
        Should -Invoke Invoke-Graph -ParameterFilter { $Body.Timespan -eq 'P30D' }
    }
    It 'names output files from their content' {
        Get-OutputExtension -Bytes ([Text.Encoding]::ASCII.GetBytes('%PDF-1.7')) -Type 'application/octet-stream' | Should -Be '.pdf'
        Get-OutputExtension -Bytes ([Text.Encoding]::UTF8.GetBytes('{"a":1}')) -Type '' | Should -Be '.json'
        Get-OutputExtension -Bytes ([Text.Encoding]::UTF8.GetBytes("# Report`n| a | b |")) -Type '' | Should -Be '.md'
        Get-OutputExtension -Bytes ([Text.Encoding]::UTF8.GetBytes('plain words')) -Type '' | Should -Be '.txt'
        Get-OutputExtension -Bytes ([byte[]](1, 0, 2, 3)) -Type '' | Should -Be '.bin'
        Get-OutputExtension -Bytes ([byte[]](65)) -Type 'text/markdown' | Should -Be '.md'
    }
    It 'records each source and writes a manifest whose hashes match the files' {
        $script:Sources = New-Object 'System.Collections.Generic.List[object]'
        $script:PackDir = Join-Path $TestDrive 'pack'
        $null = New-Item -ItemType Directory -Path $script:PackDir
        Write-Source -Source 'Test: ok' -File 'rows.csv' -Rows @([pscustomobject]@{ Name = '=bad' }) -Started (Get-Date) -Request 'GET x' 6> $null
        Write-Source -Source 'Test: failed' -File 'none.csv' -Rows @() -Started (Get-Date) -Request 'GET y' -ErrorText 'no access' 6> $null
        $script:Sources.Status | Should -Be @('ok', 'failed')
        $script:Sources[1].File | Should -Be ''
        (Import-Csv (Join-Path $script:PackDir 'rows.csv')).Name | Should -Be "'=bad"
        $files = @(Get-PackFiles $script:PackDir)
        $files.Path | Should -Be @('rows.csv')
        $files[0].Sha256 | Should -Be (Get-FileHash (Join-Path $script:PackDir 'rows.csv') -Algorithm SHA256).Hash.ToLowerInvariant()
        $m = New-Manifest -Mode 'Collect' -Parameters @{ Days = 7 } -Started (Get-Date) -Context (Get-MgContext) -Sources $script:Sources.ToArray() -Files $files
        $m.sources.Count | Should -Be 2
        $m.notCollected | Should -Not -BeNullOrEmpty
    }
}

Describe 'Session window' {
    BeforeAll { $now = [datetime]'2026-11-26T12:00:00Z' }
    It 'spans the session and its runs with a margin' {
        $s = [pscustomobject]@{ createdDateTime = '2026-11-25T10:00:00Z'; lastModifiedDateTime = '2026-11-25T10:30:00Z'; status = 'succeeded' }
        $runs = @([pscustomobject]@{ createdDateTime = '2026-11-25T09:58:00Z'; completedDateTime = '2026-11-25T10:40:00Z' })
        $w = Get-SessionWindow -SessionRecord $s -Runs $runs -Now $now.ToUniversalTime()
        $w.Start | Should -Be ([datetime]'2026-11-25T09:53:00Z').ToUniversalTime()
        $w.End | Should -Be ([datetime]'2026-11-25T10:45:00Z').ToUniversalTime()
        $w.Days | Should -Be 3
        $w.OlderThanHunting | Should -BeFalse
    }
    It 'runs to now while the session is running' {
        $s = [pscustomobject]@{ createdDateTime = '2026-11-26T11:00:00Z'; lastModifiedDateTime = '2026-11-26T11:10:00Z'; status = 'running' }
        (Get-SessionWindow -SessionRecord $s -Runs @() -Now $now.ToUniversalTime()).End | Should -Be $now.ToUniversalTime().AddMinutes(5)
    }
    It 'says when the session is older than Advanced Hunting keeps' {
        $s = [pscustomobject]@{ createdDateTime = '2026-10-01T00:00:00Z'; status = 'succeeded' }
        (Get-SessionWindow -SessionRecord $s -Runs @() -Now $now.ToUniversalTime()).OlderThanHunting | Should -BeTrue
    }
    It 'tests a time against the window' {
        Test-InWindow -Value '2026-11-25T10:00:00Z' -Start ([datetime]'2026-11-25T09:00:00Z') -End ([datetime]'2026-11-25T11:00:00Z') | Should -BeTrue
        Test-InWindow -Value '' -Start ([datetime]'2026-11-25T09:00:00Z') -End ([datetime]'2026-11-25T11:00:00Z') | Should -BeFalse
    }
}

Describe 'Hunting failures' {
    It 'explains a missing workspace table' {
        Get-HuntingFailureText -Name 'perception-agent-policy-changes' -Message "Failed to resolve table expression named 'IntuneAuditLogs'" | Should -Match 'IntuneAuditLogs is not available'
    }
    It 'keeps any other message' {
        Get-HuntingFailureText -Name 'perception-sessions' -Message 'Quota exceeded' | Should -Be 'Quota exceeded'
    }
}

Describe 'Consumption' {
    It 'reads a rate card and refuses an unknown outcome or a negative price' {
        $card = Join-Path $TestDrive 'card.json'
        '{"currency":"USD","Investigations":4.5}' | Set-Content $card
        $r = Read-RateCard $card
        $r.Currency | Should -Be 'USD'
        $r.Rates['Investigations'] | Should -Be 4.5
        '{"Lunch":1}' | Set-Content $card
        { Read-RateCard $card } | Should -Throw '*not an agent outcome*'
        '{"Investigations":-1}' | Set-Content $card
        { Read-RateCard $card } | Should -Throw '*zero or more*'
    }
    It 'counts succeeded runs of outcome agents per day and prices them' {
        $runs = @(
            [pscustomobject]@{ AgentName = 'Attack Investigation Agent'; Status = 'succeeded'; CompletedDateTime = '2026-11-25T10:00:00Z'; CreatedDateTime = '2026-11-25T09:00:00Z' }
            [pscustomobject]@{ AgentName = 'Attack Investigation Agent'; Status = 'failed'; CompletedDateTime = '2026-11-25T11:00:00Z'; CreatedDateTime = '2026-11-25T10:30:00Z' }
            [pscustomobject]@{ AgentName = 'Attack Investigation Agent'; Status = 'succeeded'; CompletedDateTime = '2026-11-25T12:00:00Z'; CreatedDateTime = '2026-11-25T11:30:00Z' }
            [pscustomobject]@{ AgentName = 'Main Agent'; Status = 'succeeded'; CompletedDateTime = '2026-11-25T12:00:00Z'; CreatedDateTime = '2026-11-25T11:30:00Z' }
        )
        $card = [pscustomobject]@{ Currency = 'USD'; Rates = @{ 'Investigations' = 2.25 } }
        $rows = @(Get-OutcomeRows -Runs $runs -Card $card)
        $rows.Count | Should -Be 1
        $rows[0].Outcome | Should -Be 'Investigations'
        $rows[0].CompletedOutcomes | Should -Be 2
        $rows[0].OtherRuns | Should -Be 1
        $rows[0].EstimatedCost | Should -Be 4.5
    }
    It 'leaves cost out when no rate card is given' {
        $runs = @([pscustomobject]@{ AgentName = 'Recon Agent'; Status = 'succeeded'; CompletedDateTime = '2026-11-25T10:00:00Z' })
        $row = @(Get-OutcomeRows -Runs $runs -Card $null)[0]
        $row.Outcome | Should -Be 'Reconnaissance runs'
        $row.PSObject.Properties.Name | Should -Not -Contain 'EstimatedCost'
    }
    It 'counts the outcome of a run that carries the internal agent name' {
        $run = ConvertTo-AgentRunRow -SessionId 's1' -Run ([pscustomobject]@{ id = 'r1'; status = 'succeeded'; completedDateTime = '2026-12-09T12:19:57Z'; agent = [pscustomobject]@{ displayName = 'Global.Microsoft.Defender.TriageAgent' } })
        $run.AgentName | Should -Be 'Triage Agent'
        (@(Get-OutcomeRows -Runs @($run) -Card $null)[0]).Outcome | Should -Be 'Alerts triaged'
    }
}

Describe 'Tool calls behind a row' {
    It 'asks for the calls by Entra agent id and tool, and by name only when there is no id' {
        $p = Get-ToolCallParameters -Row ([pscustomobject]@{ AgentName = 'Triage Agent'; Tool = 'report_intent'; EntraAgentID = 'abc' }) -Window '30d'
        $p.entraAgentId | Should -Be 'abc'; $p.toolName | Should -Be 'report_intent'; $p.agentName | Should -Be ''; $p.window | Should -Be '30d'
        (Get-ToolCallParameters -Row ([pscustomobject]@{ AgentName = 'Recon Agent'; Tool = 'x'; EntraAgentID = '' }) -Window '7d').agentName | Should -Be 'Recon Agent'
    }
    It 'opens the session from the Sessions list, or one built from the call' {
        $script:SessionRows = @([pscustomobject]@{ SessionId = 's1'; Started = 't'; Minutes = 5; StartedBy = 'a'; Agents = 'Triage Agent' })
        (Get-CallSessionRow ([pscustomobject]@{ SessionId = 's1'; Started = 'x'; AgentName = 'Triage Agent' })).Minutes | Should -Be 5
        $built = Get-CallSessionRow ([pscustomobject]@{ SessionId = 's2'; Started = 'x'; AgentName = 'Triage Agent' })
        $built.SessionId | Should -Be 's2'; $built.Agents | Should -Be 'Triage Agent'
        $script:SessionRows = @()
    }
    It 'has a query with the parameters the window sets, one row per call with its session' {
        $text = Get-QueryText 'perception-agent-tool-call-list'
        foreach ($name in 'window', 'agentName', 'entraAgentId', 'toolName') { $text | Should -Match "(?m)^let $name = " }
        $text | Should -Match 'SessionId = tostring\(d\.SessionIdentity\)'
        $text | Should -Not -Match 'summarize .* by AgentName'
    }
    It 'has the window and the Calls button in the console layout' {
        { [xml]$script:CallsXaml.Replace('STYLES', '') } | Should -Not -Throw
        $script:MainXaml | Should -Match 'x:Name="ActivityCalls"'
    }
}

Describe 'Moving between tenants' {
    BeforeEach {
        $script:RealSavedPath = $script:SavedSignInPath
        $script:SavedSignInPath = Join-Path $TestDrive 'mg.authrecord.json'
        Get-ChildItem $TestDrive -Filter 'mg.authrecord*' | Remove-Item
        $script:TenantA = '11111111-1111-1111-1111-111111111111'; $script:TenantB = '22222222-2222-2222-2222-222222222222'
    }
    AfterEach { $script:SavedSignInPath = $script:RealSavedPath }
    It 'keeps the saved sign-in of another tenant aside and puts back the one kept for the tenant asked for' {
        Set-Content $script:SavedSignInPath (@{ tenantId = $script:TenantA } | ConvertTo-Json)
        Set-Content (Join-Path $TestDrive "mg.authrecord.$script:TenantB.json") (@{ tenantId = $script:TenantB } | ConvertTo-Json)
        Select-SavedSignInForTenant $script:TenantB
        (Get-Content $script:SavedSignInPath -Raw | ConvertFrom-Json).tenantId | Should -Be $script:TenantB
        Join-Path $TestDrive "mg.authrecord.$script:TenantA.json" | Should -Exist
    }
    It 'leaves no saved sign-in when none was kept for the tenant asked for' {
        Set-Content $script:SavedSignInPath (@{ tenantId = $script:TenantA } | ConvertTo-Json)
        Select-SavedSignInForTenant $script:TenantB
        $script:SavedSignInPath | Should -Not -Exist
    }
    It 'leaves the saved sign-in alone for the same tenant, or when the tenant cannot be resolved' {
        Set-Content $script:SavedSignInPath (@{ tenantId = $script:TenantA } | ConvertTo-Json)
        Select-SavedSignInForTenant $script:TenantA.ToUpperInvariant()
        Mock Invoke-RestMethod { throw 'offline' }
        Select-SavedSignInForTenant 'contoso.onmicrosoft.com'
        (Get-Content $script:SavedSignInPath -Raw | ConvertFrom-Json).tenantId | Should -Be $script:TenantA
    }
    It 'resolves a domain to its tenant id from the sign-in metadata' {
        Mock Invoke-RestMethod { [pscustomobject]@{ issuer = "https://login.microsoftonline.com/$script:TenantB/v2.0" } }
        Resolve-TenantGuid 'contoso.onmicrosoft.com' | Should -Be $script:TenantB
        Resolve-TenantGuid 'bad/name' | Should -Be ''
    }
}

Describe 'Tenant differences' {
    It 'turns internal agent names into the names people know' {
        Get-AgentDisplayName 'Global.Microsoft.Defender.MainAgent' | Should -Be 'Main Agent'
        Get-AgentDisplayName 'Global.Microsoft.Defender.ThreatIntelligenceAgent' | Should -Be 'Threat Intelligence Agent'
        Get-AgentDisplayName 'Global.Microsoft.Defender.WebAppRedAgent' | Should -Be 'Web App Pen Test Agent'
        Get-AgentDisplayName 'Recon Agent' | Should -Be 'Recon Agent'
        Get-AgentDisplayName '' | Should -Be ''
    }
    It 'reads the sessions period in windows of at most seven days' {
        $w = @(Get-PerceptionSessionWindow -Start ([datetime]'2026-11-09T12:00:00Z') -End ([datetime]'2026-12-09T12:00:00Z'))
        $w.Count | Should -Be 5
        $w[0].Start | Should -Be ([datetime]'2026-11-09T12:00:00Z').ToUniversalTime()
        $w[-1].End | Should -Be ([datetime]'2026-12-09T12:00:00Z').ToUniversalTime()
        @($w | Where-Object { ($_.End - $_.Start).TotalDays -gt 7 }).Count | Should -Be 0
    }
    It 'lists sessions by creation date, once each' {
        Mock Get-GraphAll { [pscustomobject]@{ id = 'a' }; [pscustomobject]@{ id = 'b' } }
        $s = @(Get-PerceptionSessionList -Start ([datetime]'2026-11-25T00:00:00Z') -End ([datetime]'2026-12-09T00:00:00Z'))
        $s.id | Should -Be @('a', 'b')
        Should -Invoke Get-GraphAll -Times 2 -Exactly
        Should -Invoke Get-GraphAll -Times 1 -Exactly -ParameterFilter { $Uri -match 'filter=createdDateTime%20ge%202026-11-25T00%3A00%3A00Z%20and%20createdDateTime%20le%202026-12-02T00%3A00%3A00Z' }
    }
    It 'reads a coverage count after the type property Graph puts first' {
        Mock Invoke-HuntingQuery { [pscustomobject][ordered]@{ 'Count@odata.type' = '#Int64'; Count = 4675 } }
        Mock Get-ScopeSkipReason { 'not consented' }
        $row = @(Get-CoverageProbeRows) | Where-Object Check -EQ 'Entra sign-ins (EntraIdSignInEvents)'
        $row.Detail | Should -Be '4,675 sign-ins in the last day'
    }
    It 'finds agent users from their sign-ins when IdentityInfo does not list them yet' {
        foreach ($name in @(Get-ChildItem $script:QueryDir -Filter '*.kql').BaseName) {
            $text = Get-QueryText $name
            if ($text -match 'AccountUpn startswith "SecurityCopilotAgentUser-"' -and $text -match '\bIdentityInfo\b') { $text | Should -Match 'EntraIdSignInEvents \| where Timestamp > ago\(30d\) and AccountUpn startswith "SecurityCopilotAgentUser-"' }
        }
    }
    It 'gives every query that reads the agent registry the internal-name mapping' {
        foreach ($name in @(Get-ChildItem $script:QueryDir -Filter '*.kql').BaseName) {
            $text = Get-QueryText $name
            if ($text -match '\bAgentsInfo\b') {
                $text | Should -Match 'let AgentRegistry = AgentsInfo'
                ([regex]::Matches($text, '\bAgentsInfo\b')).Count | Should -Be 1
            }
        }
    }
}

Describe 'Consent' {
    It 'recognises a refusal for missing consent, and not a cancel' {
        Test-ConsentRefusal 'AADSTS90094: The grant requires admin permission.' | Should -BeTrue
        Test-ConsentRefusal 'AADSTS65001: The user or administrator has not consented' | Should -BeTrue
        Test-ConsentRefusal 'User canceled authentication.' | Should -BeFalse
    }
    It 'lists the requested permissions the sign-in does not hold' {
        Get-MissingScope -Requested 'A', 'B', 'C' -Granted 'B' | Should -Be @('A', 'C')
        @(Get-MissingScope -Requested 'A' -Granted 'A', 'B') | Should -BeNullOrEmpty
    }
    It 'gives a reason to skip only for a missing permission' {
        $script:MissingScopes = @('Perception.Read.All')
        Get-ScopeSkipReason 'Perception.Read.All' | Should -Match 'not been consented'
        Get-ScopeSkipReason 'ThreatHunting.Read.All' | Should -Be ''
        $script:MissingScopes = @()
    }
}

Describe 'Console data' {
    It 'turns a JSON list cell into plain text' {
        ConvertTo-ListText '["Main Agent","Recon Agent"]' | Should -Be 'Main Agent, Recon Agent'
        ConvertTo-ListText '' | Should -Be ''
        ConvertTo-ListText 'plain' | Should -Be 'plain'
    }
    It 'shortens large counts' {
        Format-Count 950 | Should -Be '950'
        Format-Count 50915 | Should -Be '50.9k'
        Format-Count 2500000 | Should -Be '2.5M'
    }
    It 'builds session list rows newest first with numbers' {
        $rows = @(
            [pscustomobject]@{ Started = '2026-11-25T10:00:00.000Z'; DurationMinutes = '5'; StartedBy = '["a@x"]'; Initiation = 'Started by a user'; Agents = '["Main Agent"]'; ToolCalls = '3'; McpToolCalls = 1; SkillCalls = 0; FailedToolCalls = 0; ModelCalls = 7; OutputMessages = 1; SessionId = 's1' }
            [pscustomobject]@{ Started = '2026-11-26T10:00:00.000Z'; DurationMinutes = 2; StartedBy = '[]'; Initiation = 'Automated or started by another agent'; Agents = '["Recon Agent"]'; ToolCalls = 1; McpToolCalls = 0; SkillCalls = 0; FailedToolCalls = 0; ModelCalls = 2; OutputMessages = 0; SessionId = 's2' }
        )
        $list = @(ConvertTo-SessionListRow $rows)
        $list.SessionId | Should -Be @('s2', 's1')
        $list[1].StartedBy | Should -Be 'a@x'
        $list[1].ToolCalls | Should -Be 3
        $list[0].StartedBy | Should -Be ''
    }
    It 'sums the work per agent across days' {
        $c = @(
            [pscustomobject]@{ Day = 'd1'; Agent = 'Recon Agent'; Sessions = 2; ModelCalls = 10; ToolCalls = 5; McpToolCalls = 1; FailedToolCalls = 0; OutputMessages = 1; ActiveMinutes = 3 }
            [pscustomobject]@{ Day = 'd2'; Agent = 'Recon Agent'; Sessions = 1; ModelCalls = 4; ToolCalls = 2; McpToolCalls = 0; FailedToolCalls = 1; OutputMessages = 0; ActiveMinutes = 2 }
        )
        $r = @(Get-AgentWorkRows $c)[0]
        $r.Days | Should -Be 2
        $r.ModelCalls | Should -Be 14
        $r.FailedTools | Should -Be 1
    }
    It 'shows cards as loading, failed, or filled' {
        $cards = @(Get-HomeCards -Data @{ sessions = @([pscustomobject]@{ StartedBy = '["a@x"]' }, [pscustomobject]@{ StartedBy = '[]' }) } -Errors @{ policyChanges = 'AuditLogs is not available' })
        ($cards | Where-Object Title -eq 'Sessions').Value | Should -Be '2'
        ($cards | Where-Object Title -eq 'Sessions').Note | Should -Match '1 started by a person, 1 by an agent'
        ($cards | Where-Object Title -eq 'Model calls').Note | Should -Be 'Loading'
        ($cards | Where-Object Title -eq 'Changes made by agents').Note | Should -Match 'AuditLogs is not available'
    }
    It 'reports each permission as available or not consented' {
        $rows = @(Get-PermissionRows -Granted 'ThreatHunting.Read.All')
        ($rows | Where-Object Check -eq 'ThreatHunting.Read.All').Status | Should -Be 'Available'
        ($rows | Where-Object Check -eq 'Perception.Read.All').Status | Should -Be 'Not consented'
    }
    It 'filters rows by column value and by text in any column' {
        $rows = @([pscustomobject]@{ Source = 'Sign-in'; Action = 'Token for Graph' }, [pscustomobject]@{ Source = 'Tool run'; Action = 'Run query' })
        @(Select-MatchingRows -Rows $rows -Column 'Source' -Value 'Tool run').Count | Should -Be 1
        @(Select-MatchingRows -Rows $rows -Text 'graph' -Column 'Source' -Value 'All').Count | Should -Be 1
        @(Select-MatchingRows -Rows $rows -Text '').Count | Should -Be 2
    }
    It 'asks only for hunting when the console signs in' {
        Get-RequiredScope -Mode 'Gui' | Should -Be @('ThreatHunting.Read.All')
    }
}

Describe 'Console windows' {
    It 'defines well-formed windows once the styles are in' {
        foreach ($x in $script:MainXaml, $script:SessionXaml) {
            { [xml]($x.Replace('STYLES', $script:ConsoleStyles)) } | Should -Not -Throw
        }
    }
    It 'names every element the code uses' {
        $code = Get-Content -Raw (Join-Path $PSScriptRoot '..\Perception-Audit-Console.ps1')
        $main = [regex]::Matches($script:MainXaml, 'x:Name="([^"]+)"') | ForEach-Object { $_.Groups[1].Value }
        $used = [regex]::Matches($code, '\$script:Ui\.(\w+)') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique | Where-Object { $_ -ne 'Window' }
        foreach ($u in $used) { $main | Should -Contain $u }
        $session = [regex]::Matches($script:SessionXaml, 'x:Name="([^"]+)"') | ForEach-Object { $_.Groups[1].Value }
        foreach ($u in 'Heading', 'SubHeading', 'Note', 'SummaryGrid', 'TimelineGrid', 'TimelineSearch', 'TimelineSource', 'TimelineCount', 'ToolsGrid', 'Defender', 'Pack', 'ExportTimeline') { $session | Should -Contain $u }
    }
}

Describe 'Perception MCP client' {
    It 'reads a plain JSON answer' {
        (ConvertFrom-McpPayload -Text '{"jsonrpc":"2.0","id":1,"result":{"ok":true}}' -Id 1).result.ok | Should -BeTrue
    }
    It 'reads the answer with its id from an event stream' {
        $sse = "event: message`ndata: {`"jsonrpc`":`"2.0`",`"method`":`"notifications/progress`"}`n`nevent: message`ndata: {`"jsonrpc`":`"2.0`",`"id`":7,`"result`":{`"n`":3}}`n`n"
        (ConvertFrom-McpPayload -Text $sse -Id 7).result.n | Should -Be 3
    }
    It 'refuses any tool that is not read-only, before calling the server' {
        Mock Invoke-McpRequest { throw 'must not be called' }
        { Invoke-McpTool -Name 'stop_session' -Arguments @{ sessionId = 'x' } } | Should -Throw '*not one this read-only tool calls*'
        { Invoke-McpTool -Name 'start_session' } | Should -Throw '*not one this read-only tool calls*'
        Should -Invoke Invoke-McpRequest -Times 0
    }
    It 'returns structured content, JSON text, or plain text, and raises tool errors' {
        Mock Connect-PerceptionMcp { }
        Mock Invoke-McpRequest { [pscustomobject]@{ content = @([pscustomobject]@{ type = 'text'; text = '{"value":[1,2]}' }) } }
        (Invoke-McpTool -Name 'list_sessions').value | Should -Be @(1, 2)
        Mock Invoke-McpRequest { [pscustomobject]@{ content = @([pscustomobject]@{ type = 'text'; text = '# Summary' }) } }
        (Invoke-McpTool -Name 'get_session_summary').text | Should -Be '# Summary'
        Mock Invoke-McpRequest { [pscustomobject]@{ isError = $true; content = @([pscustomobject]@{ type = 'text'; text = 'not found' }) } }
        { Invoke-McpTool -Name 'get_session' } | Should -Throw '*not found*'
    }
    It 'follows continuation tokens' {
        Mock Invoke-McpTool {
            if ($Arguments.ContainsKey('continuationToken')) { [pscustomobject]@{ value = @('c') } }
            else { [pscustomobject]@{ value = @('a', 'b'); continuationToken = 't1' } }
        }
        @(Get-McpPaged -Name 'list_sessions') | Should -Be @('a', 'b', 'c')
    }
    It 'lifts the tool name from tool calls and results, and writes times as UTC' {
        $call = ConvertTo-TranscriptRow -Message ([pscustomobject]@{ timestamp = '2026-11-26T08:49:40.9559412+04:00'; role = 'tool'; type = 'toolRequest'; content = '[Tool Call] perception_context-RunAdvancedHunting(query=x)' }) -Agent 'Recon Agent' -RunId 'r1'
        $call.Tool | Should -Be 'perception_context-RunAdvancedHunting'
        $call.Timestamp | Should -Be '2026-11-26T04:49:40.955Z'
        $result = ConvertTo-TranscriptRow -Message ([pscustomobject]@{ timestamp = '2026-11-26T04:50:00Z'; role = 'tool'; type = 'toolOutput'; content = '[Tool Result] view: 1. # Report' }) -Agent 'Recon Agent' -RunId 'r1'
        $result.Tool | Should -Be 'view'
        $plain = ConvertTo-TranscriptRow -Message ([pscustomobject]@{ timestamp = '2026-11-26T04:50:00Z'; role = 'agent'; type = 'agentMessage'; content = 'Looking at the incident' }) -Agent 'Recon Agent' -RunId 'r1'
        $plain.Tool | Should -Be ''
    }
    It 'keeps structured message content as JSON' {
        ConvertTo-MessageText ([pscustomobject]@{ a = 1 }) | Should -Be '{"a":1}'
        ConvertTo-MessageText $null | Should -Be ''
    }
    It 'pairs each approval request with the reply that answered it' {
        $request = [pscustomobject]@{ timestamp = '2026-12-01T05:00:00Z'; role = 'system'; type = 'agentMessage'; author = [pscustomobject]@{ role = 'agent'; id = 'a1' }
            content = @([pscustomobject]@{ type = 'data'; data = [pscustomobject]@{ interactionId = 'i1'; kind = 'tool_permission'; prompt = "# Pen Test Plan, ready for your approval`n`n**Target:** https://app.example.com" } }) }
        $other = [pscustomobject]@{ timestamp = '2026-12-01T05:10:00Z'; role = 'system'; type = 'agentMessage'; author = [pscustomobject]@{ role = 'agent'; id = 'a1' }
            content = @([pscustomobject]@{ type = 'data'; data = [pscustomobject]@{ interactionId = 'i2'; kind = 'tool_permission'; prompt = 'Apply the firewall rule' } }) }
        $reply = [pscustomobject]@{ timestamp = '2026-12-01T11:32:00Z'; role = 'user'; type = 'userMessage'; author = [pscustomobject]@{ role = 'user'; id = 'u-123' }
            content = @([pscustomobject]@{ type = 'data'; data = [pscustomobject]@{ interactionId = 'i1'; decision = 'allow' } }) }
        $plain = [pscustomobject]@{ timestamp = '2026-12-01T11:33:00Z'; role = 'agent'; type = 'agentMessage'; content = '[not json' }
        $rows = foreach ($m in $request, $other, $reply, $plain) { ConvertTo-TranscriptRow -Message $m -Agent 'Web App Pen Test Agent' -RunId 'r1' }
        $out = @(Get-TranscriptApproval -Rows $rows)
        $out.Count | Should -Be 2
        $out[0].Request | Should -Be 'Pen Test Plan, ready for your approval'
        $out[0].Kind | Should -Be 'tool_permission'
        $out[0].Decision | Should -Be 'allow'
        $out[0].DecidedBy | Should -Be 'u-123'
        $out[0].DecidedAt | Should -Be '2026-12-01T11:32:00.000Z'
        $out[0].WaitedMinutes | Should -Be 392
        $out[0].Content | Should -Match 'app\.example\.com'
        $out[1].Decision | Should -Be 'No reply in the transcript'
        $out[1].DecidedBy | Should -Be ''
    }
    It 'finds no approvals in a transcript without requests' {
        @(Get-TranscriptApproval -Rows @([pscustomobject]@{ Content = 'Looking at the incident' }, $null)).Count | Should -Be 0
    }
    It 'gives the session window its transcript controls' {
        foreach ($u in 'LoadTranscript', 'ExportTranscript', 'TranscriptSearch', 'TranscriptType', 'HideUsage', 'TranscriptCount', 'MessageText', 'TranscriptGrid') {
            $script:SessionXaml | Should -Match "x:Name=`"$u`""
        }
    }
}

Describe 'Phase 4 pages' {
    It 'backs every Activity and Changes view with a bundled query' {
        foreach ($v in Get-QueryViews) { Join-Path $script:QueryDir "$($v.Query).kql" | Should -Exist }
        @(Get-QueryViews 'Activity').Count | Should -Be 12
        @(Get-QueryViews 'Changes').Count | Should -Be 6
    }
    It 'passes the agent only to queries that take one, and caps the period' {
        $calls = @(Get-QueryViews 'Activity' | Where-Object Query -eq 'perception-agent-tool-calls')[0]
        $p = Get-ViewParameters -View $calls -Days 30 -Agent 'Recon Agent'
        $p.window | Should -Be '2d'
        $p.agentName | Should -Be 'Recon Agent'
        (Get-QueryText 'perception-agent-tool-calls') | Should -Match '(?m)^let agentName = '
        $signins = @(Get-QueryViews 'Activity' | Where-Object Query -eq 'perception-agent-signins')[0]
        (Get-ViewParameters -View $signins -Days 7 -Agent 'Recon Agent').ContainsKey('agentName') | Should -BeFalse
    }
    It 'filters rows by the agent column the query returns' {
        $rows = @([pscustomobject]@{ AgentName = 'A'; n = 1 }, [pscustomobject]@{ AgentName = 'B'; n = 2 })
        @(Select-AgentRows -Rows $rows -Agent 'B').n | Should -Be @(2)
        @(Select-AgentRows -Rows @([pscustomobject]@{ Agent = 'A' }) -Agent 'A').Count | Should -Be 1
        @(Select-AgentRows -Rows @([pscustomobject]@{ Other = 1 }) -Agent 'A').Count | Should -Be 1
        @(Select-AgentRows -Rows $rows -Agent '').Count | Should -Be 2
    }
    It 'builds agent rows with risk indicators as text' {
        $r = @(ConvertTo-AgentListRow @([pscustomobject]@{ AgentName = 'Recon Agent'; ActiveRiskIndicators = '["High: Compromised agent owner"]'; Events = '5'; ToolCalls = 2; AgentToolCalls = '9608' }))[0]
        $r.AgentToolCalls | Should -Be 9608
        $r.DataToolCalls | Should -Be 2
        $r.RiskIndicators | Should -Be 'High: Compromised agent owner'
        $r.Events | Should -Be 5
    }
    It 'names the controls the Activity and Changes pages use' {
        foreach ($page in 'Activity', 'Changes') {
            foreach ($suffix in 'View', 'Agent', 'Search', 'Count', 'Export', 'Note', 'Grid') { $script:MainXaml | Should -Match "x:Name=`"$page$suffix`"" }
            $script:MainXaml | Should -Match "x:Name=`"Page$page`""
            $script:MainXaml | Should -Match "x:Name=`"Nav$page`""
        }
        foreach ($p in $script:ConsolePages) { $script:MainXaml | Should -Match "x:Name=`"Page$p`""; $script:MainXaml | Should -Match "x:Name=`"Nav$p`"" }
    }
}

Describe 'Empty views' {
    It 'keeps an empty result as empty, so the page does not stay on Loading' {
        $script:ViewCache = @{}
        $script:Ui = @{ ChangesView = [pscustomobject]@{ SelectedItem = 'Changes made by agents' }; ChangesAgent = [pscustomobject]@{ SelectedItem = 'All agents' }; ChangesSearch = [pscustomobject]@{ Text = '' }; ChangesGrid = [pscustomobject]@{ ItemsSource = 'unset' }; ChangesCount = [pscustomobject]@{ Text = 'Loading...' }; Period = [pscustomobject]@{ SelectedItem = [pscustomobject]@{ Tag = '7' } } }
        $key = 'perception-agent-policy-changes|7d|'
        $script:ViewCache[$key] = @()
        Show-QueryViewRows 'Changes'
        $script:Ui.ChangesCount.Text | Should -Be '0 rows'
        $script:Ui = $null
    }

    It 'shows no rows, not one blank row, for an agent with nothing in the view' {
        $script:ViewCache = @{}
        $script:Ui = @{ ActivityView = [pscustomobject]@{ SelectedItem = 'Defender data tools per agent' }; ActivityAgent = [pscustomobject]@{ SelectedItem = 'Main Agent' }; ActivitySearch = [pscustomobject]@{ Text = '' }; ActivityGrid = [pscustomobject]@{ ItemsSource = 'unset' }; ActivityCount = [pscustomobject]@{ Text = 'Loading...' }; Period = [pscustomobject]@{ SelectedItem = [pscustomobject]@{ Tag = '7' } } }
        $script:ViewCache['perception-agent-tool-activity|7d|'] = @([pscustomobject]@{ AgentName = 'Triage Agent'; Calls = 3 }, [pscustomobject]@{ AgentName = 'Recon Agent'; Calls = 1 })
        Show-QueryViewRows 'Activity'
        @($script:Ui.ActivityGrid.ItemsSource).Count | Should -Be 0
        $script:Ui.ActivityCount.Text | Should -Be '0 rows'
        $text = Get-EmptyViewText -Rows $script:ViewCache['perception-agent-tool-activity|7d|'] -Shown @() -Agent 'Main Agent' -Period '7d'
        $text | Should -BeLike 'Main Agent has no rows in this view in the last 7 days*'
        $text | Should -BeLike '*Agents with rows: Recon Agent (1), Triage Agent (1).'
        $script:Ui = $null
    }
}

Describe 'Column sorting' {
    BeforeAll {
        Initialize-RowComparer
        $rows = @(
            [pscustomobject]@{ Name = 'beta'; Calls = '5'; Failed = 2 }
            [pscustomobject]@{ Name = 'Alpha'; Calls = '40'; Failed = '' }
            [pscustomobject]@{ Name = ''; Calls = '12'; Failed = 7 }
        )
        function Get-SortedNames([string]$Member, [bool]$Descending) {
            $list = [Collections.ArrayList]::new($rows)
            $list.Sort([PerceptionAudit.RowComparer]::new($Member, $Descending))
            @($list | ForEach-Object { $_.Name })
        }
    }
    It 'sorts numbers held as text by value' {
        (Get-SortedNames 'Calls' $false) -join ',' | Should -Be 'beta,,Alpha'
        (Get-SortedNames 'Calls' $true) -join ',' | Should -Be 'Alpha,,beta'
    }
    It 'compares a column that mixes blanks and numbers, keeping blanks last both ways' {
        (Get-SortedNames 'Failed' $false) -join ',' | Should -Be 'beta,,Alpha'
        (Get-SortedNames 'Failed' $true) -join ',' | Should -Be ',beta,Alpha'
    }
    It 'sorts text ignoring case, with blanks last' {
        (Get-SortedNames 'Name' $false) -join ',' | Should -Be 'Alpha,beta,'
        (Get-SortedNames 'Name' $true) -join ',' | Should -Be 'beta,Alpha,'
    }
    It 'sorts a grid and exports rows in the order shown' -Skip:([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
        Add-Type -AssemblyName PresentationFramework
        $grid = [Windows.Controls.DataGrid]::new()
        $grid.ItemsSource = $rows
        Set-GridSort -Grid $grid -Member 'Calls' -Direction 'Descending'
        (@(Get-GridRows $grid) | ForEach-Object { $_.Calls }) -join ',' | Should -Be '40,12,5'
    }
}

Describe 'Session inputs' {
    It 'masks sign-in details, custom headers and values that read like credentials' {
        $inputs = @(
            [pscustomobject]@{ kind = 'target'; value = 'https://app.contoso.example'; displayName = '' }
            [pscustomobject]@{ kind = 'authentication'; value = '{"user":"tester","password":"P@ss"}'; displayName = 'Sign-in' }
            [pscustomobject]@{ kind = 'customHeader'; value = 'X-Api: abc'; displayName = '' }
            [pscustomobject]@{ kind = 'keyword'; value = 'Authorization: Bearer eyJabc'; displayName = '' }
            [pscustomobject]@{ kind = 'defenderIncidentId'; value = '42'; displayName = '' }
            $null
        )
        $text = Format-SessionInput $inputs
        $text | Should -Be 'target=https://app.contoso.example; authentication=[masked] (Sign-in); customHeader=[masked]; keyword=[masked]; defenderIncidentId=42'
        $text | Should -Not -Match 'P@ss|abc'
    }
    It 'masks inputs in a session row' {
        $row = ConvertTo-SessionRow -SessionRecord ([pscustomobject]@{ id = 's1' }) -Runs @() -Inputs @([pscustomobject]@{ kind = 'authentication'; value = 'secret' }) -OutputCount 0
        $row.Inputs | Should -Be 'authentication=[masked]'
    }
}

Describe 'Object names' {
    It 'fills names and real types from Graph and explains a lookup of the wrong type' {
        $rows = @(
            [pscustomobject]@{ ObjectType = 'servicePrincipals'; ObjectId = 'AAAAAAAA-0000-0000-0000-000000000001'; ObjectName = ''; ObjectKind = ''; Failed = 2; Succeeded = 0; FailureCodes = '[404]'; FailureMeaning = 'Not found: the object no longer exists or the id is wrong' }
            [pscustomobject]@{ ObjectType = 'groups'; ObjectId = 'aaaaaaaa-0000-0000-0000-000000000002'; ObjectName = 'Executives'; ObjectKind = 'group'; Failed = 0; Succeeded = 3; FailureCodes = '[]'; FailureMeaning = '' }
            [pscustomobject]@{ ObjectType = 'users'; ObjectId = 'aaaaaaaa-0000-0000-0000-000000000003'; ObjectName = ''; ObjectKind = ''; Failed = 1; Succeeded = 0; FailureCodes = '[404]'; FailureMeaning = 'Not found: the object no longer exists or the id is wrong' }
            [pscustomobject]@{ ObjectType = 'directoryRoleTemplates'; ObjectId = 'aaaaaaaa-0000-0000-0000-000000000004'; ObjectName = ''; ObjectKind = ''; Failed = 0; Succeeded = 1; FailureCodes = '[]'; FailureMeaning = '' }
        )
        $found = @{
            'aaaaaaaa-0000-0000-0000-000000000001' = [pscustomobject]@{ Name = 'Contoso blueprint'; Type = 'agentIdentityBlueprint' }
            'aaaaaaaa-0000-0000-0000-000000000004' = [pscustomobject]@{ Name = 'User Administrator'; Type = 'roleDefinition' }
        }
        $out = Add-ObjectName -Rows $rows -Found $found
        $out[0].ObjectName | Should -Be 'Contoso blueprint'
        $out[0].ObjectKind | Should -Be 'agentIdentityBlueprint'
        $out[0].NameSource | Should -Be 'Microsoft Graph'
        $out[0].FailureMeaning | Should -Be 'Not found: the id is an agent identity blueprint, asked for as servicePrincipals'
        $out[1].NameSource | Should -Be 'Defender exposure graph'
        $out[2].ObjectName | Should -Be '(not in the directory)'
        $out[3].ObjectName | Should -Be 'User Administrator'
    }
    It 'runs the objects view through the name lookup' {
        (Get-QueryViews 'Activity' | Where-Object Label -eq 'Objects each agent touched').Command | Should -Be 'Invoke-ObjectsTouchedQuery'
    }
}

Describe 'Work items' {
    It 'sends throttled reads in a batch again and keeps the ones that worked' {
        $script:calls = 0
        Mock Wait-Responsive {}
        Mock Invoke-Graph {
            $script:calls++
            $reqs = @($Body.requests)
            [pscustomobject]@{ responses = @($reqs | ForEach-Object {
                $status = if ($script:calls -eq 1 -and $_.id -eq '2') { 429 } elseif ($_.url -like '*missing*') { 404 } else { 200 }
                [pscustomobject]@{ id = $_.id; status = $status; body = [pscustomobject]@{ title = "T $($_.url)" }; headers = [pscustomobject]@{ 'Retry-After' = '1' } } }) }
        }
        $out = Invoke-GraphBatch @{ a = '/a'; b = '/b'; c = '/missing' }
        $out.Keys.Count | Should -Be 2
        $script:calls | Should -Be 2
    }
    It 'names incidents and users from Graph, leaves alerts for the background step, and says where each name came from' {
        $rows = @(
            [pscustomobject]@{ ItemType = 'Incident'; Item = '42'; ItemName = ''; Detail = '' }
            [pscustomobject]@{ ItemType = 'Alert'; Item = 'da1'; ItemName = ''; Detail = '' }
            [pscustomobject]@{ ItemType = 'Alert'; Item = 'da2'; ItemName = 'Known alert'; Detail = 'High severity, MDE' }
            [pscustomobject]@{ ItemType = 'IP address'; Item = '10.0.0.1'; ItemName = ''; Detail = '' }
        )
        Mock Invoke-GraphBatch { @{ 'Incident|42' = [pscustomobject]@{ displayName = 'Ransomware on host'; severity = 'high'; status = 'active' } } }
        $out = Add-WorkItemName -Rows $rows
        $out[0].ItemName | Should -Be 'Ransomware on host'
        $out[0].Detail | Should -Be 'high severity, active'
        $out[0].NameSource | Should -Be 'Microsoft Graph'
        $out[1].ItemName | Should -Be ''
        $out[2].NameSource | Should -Be 'Defender hunting'
        Should -Invoke Invoke-GraphBatch -Times 1 -ParameterFilter { $Requests.Keys -notcontains 'Alert|da1' }
        Mock Invoke-GraphBatch { @{ 'Alert|da1' = [pscustomobject]@{ title = 'Suspicious sign-in'; severity = 'medium'; serviceSource = 'microsoftDefenderForIdentity' } } }
        $out = Add-AlertName -Rows $out
        $out[1].ItemName | Should -Be 'Suspicious sign-in'
        $out[0].NameSource | Should -Be 'Microsoft Graph'
    }
}

Describe 'Directory work items' {
    It 'names directory objects in one lookup, gives the real type, and marks ids not in the directory' {
        $rows = @(
            [pscustomobject]@{ ItemType = 'Application'; Item = 'aaaaaaaa-0000-0000-0000-00000000000a'; ItemName = ''; Detail = ''; Failed = 0 }
            [pscustomobject]@{ ItemType = 'User'; Item = 'aaaaaaaa-0000-0000-0000-00000000000b'; ItemName = ''; Detail = ''; Failed = 2 }
            [pscustomobject]@{ ItemType = 'User'; Item = 'aaronb'; ItemName = ''; Detail = ''; Failed = 0 }
        )
        Mock Get-DirectoryObjectName { @{ 'aaaaaaaa-0000-0000-0000-00000000000a' = [pscustomobject]@{ Name = 'Contoso blueprint'; Type = 'agentIdentityBlueprint' } } }
        Mock Invoke-GraphBatch { @{} }
        $out = Add-WorkItemName -Rows $rows
        $out[0].ItemName | Should -Be 'Contoso blueprint'
        $out[0].Detail | Should -Be 'agentIdentityBlueprint'
        $out[1].ItemName | Should -Be '(not in the directory)'
        $out[2].ItemName | Should -Be ''
        Should -Invoke Get-DirectoryObjectName -Times 1 -ParameterFilter { @($Ids).Count -eq 2 }
    }
    It 'keeps the rows when the directory cannot be read' {
        Mock Get-DirectoryObjectName { throw 'Forbidden' }
        Mock Invoke-GraphBatch { @{} }
        $out = Add-WorkItemName -Rows @([pscustomobject]@{ ItemType = 'Group'; Item = 'aaaaaaaa-0000-0000-0000-00000000000c'; ItemName = ''; Detail = ''; Failed = 1 })
        $out[0].ItemName | Should -Be ''
    }
}

Describe 'Home cards' {
    It 'opens a page for every card, and the view behind the number where there is one' {
        $data = @{ sessions = @(); consumption = @([pscustomobject]@{ ModelCalls = 1; FailedModelCalls = 0; ToolCalls = 2; McpToolCalls = 1; FailedToolCalls = 0 }); inventory = @(); mcpClients = @(); policyChanges = @() }
        $cards = @(Get-HomeCards -Data $data -Errors @{})
        foreach ($c in $cards) { $c.Target | Should -Not -Be 'Home' }
        ($cards | Where-Object Title -eq 'Tool calls').Target | Should -Be 'Activity|All tool calls per agent'
        ($cards | Where-Object Title -eq 'Model calls').Target | Should -Be 'Sessions'
        ($cards | Where-Object Title -eq 'Playbooks').Note | Should -BeLike 'Select to load*'
        $data['playbooks'] = @([pscustomobject]@{ Playbook = 'Triage alert'; Sessions = 22 }, [pscustomobject]@{ Playbook = 'Investigate attack'; Sessions = 38 })
        $pb = @(Get-HomeCards -Data $data -Errors @{}) | Where-Object Title -eq 'Playbooks'
        $pb.Value | Should -Be '2'
        $pb.Note | Should -Be '60 sessions in the period; most run: Investigate attack (38)'
        $pb.Target | Should -Be 'Playbooks'
        foreach ($c in $cards | Where-Object { $_.Target -match '\|' }) {
            $page, $view = $c.Target -split '\|', 2
            @(Get-QueryViews $page | ForEach-Object Label) | Should -Contain $view
        }
    }
}

Describe 'Playbooks' {
    BeforeAll {
        $pb = [pscustomobject]@{ id = 'g1'; uniqueName = 'analyze-article'; displayName = 'Extract threat intelligence'; description = 'Extract threats.'; webUrl = 'https://example.test/p'
            triggers = @([pscustomobject]@{ inputs = @([pscustomobject]@{ displayName = 'Threat intelligence trigger'; acceptedInputTypes = @('defenderThreatIntelligenceId'); required = $true }) })
            agents = @([pscustomobject]@{ id = 'Microsoft.Defender.MainAgent' }, [pscustomobject]@{ id = 'Microsoft.Defender.InvestigationAgent' }) }
        $s1 = [pscustomobject]@{ id = 'S1'; status = 'succeeded'; statusDetail = 'completed'; createdAt = '2026-11-27T17:13:26.8+04:00'; displayName = 'x'
            inputs = @([pscustomobject]@{ type = 'defenderThreatIntelligenceId'; value = 'v1'; displayName = 'Tool Profile: ARTEX' }); tags = @('method:Manual', 'playbookId=analyze-article') }
    }
    It 'turns a playbook into a row with registry agent names and its inputs' {
        $r = ConvertTo-PlaybookRow $pb
        $r.Agents | Should -Be 'Main Agent, Attack Investigation Agent'
        $r.Inputs | Should -Be 'Threat intelligence trigger (defenderThreatIntelligenceId, required)'
        $r.PlaybookKey | Should -Be 'analyze-article'
    }
    It 'reads the playbook, start method and inputs from a session, in UTC' {
        $m = ConvertTo-McpSessionRow $s1
        $m.PlaybookKey | Should -Be 'analyze-article'
        $m.StartedHow | Should -Be 'Manual'
        $m.Status | Should -Be 'succeeded, completed'
        $m.Inputs | Should -Be 'Tool Profile: ARTEX'
        $m.Created | Should -BeLike '2026-11-27T13:13:26*'
    }
    It 'adds the playbook columns to the session rows by session id' {
        $m = ConvertTo-McpSessionRow $s1; $m | Add-Member -NotePropertyName Playbook -NotePropertyValue 'Extract threat intelligence'
        $rows = @(Merge-SessionPlaybook -Rows @([pscustomobject]@{ Started = 't'; SessionId = 's1'; Agents = 'Main Agent' }, [pscustomobject]@{ Started = 't2'; SessionId = 's2'; Agents = 'Recon Agent' }) -McpSessions @($m))
        $rows[0].Playbook | Should -Be 'Extract threat intelligence'
        $rows[0].PSObject.Properties.Name[1] | Should -Be 'Playbook'
        $rows[1].Playbook | Should -Be ''
        $rows[1].Agents | Should -Be 'Recon Agent'
    }
    It 'counts the sessions of each playbook in the period' {
        Mock Invoke-McpTool { if ($Name -eq 'list_playbooks') { [pscustomobject]@{ value = @($pb) } } else { [pscustomobject]@{ value = @($s1, ([pscustomobject]@{ id = 'old'; createdAt = '2020-01-01T00:00:00Z'; tags = @() })) } } }
        Mock Get-Date { [datetime]'2026-11-28T00:00:00Z' } -ParameterFilter { -not $Date }
        $d = Get-PlaybookData -Days 7
        $d.Playbooks[0].Sessions | Should -Be 1
        $d.Playbooks[0].Manual | Should -Be 1
        @($d.Sessions).Count | Should -Be 1
        $d.Sessions[0].Playbook | Should -Be 'Extract threat intelligence'
    }
}