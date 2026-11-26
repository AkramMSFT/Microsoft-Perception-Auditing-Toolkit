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
