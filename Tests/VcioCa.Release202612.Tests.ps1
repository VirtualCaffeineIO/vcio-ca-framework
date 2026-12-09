<#
    Regression tests for release 2026.12.1, one Describe per work-order
    section that changed a rule or added a check.

    The validator tests run BOTH validators (build/validate.py and
    Tools/Test-VcioCaBaseline.ps1) against a throwaway copy of the repo tree
    with one deliberate defect, and require both to reject it. A rule that
    only ever passes is not a rule, and a rule only one validator enforces is
    the disagreement CI exists to prevent.

    Nothing here talks to a tenant. None of these tests substitutes for the
    lab tests in Docs/test-plan.md.
#>

BeforeAll {
    $script:Root = Split-Path $PSScriptRoot -Parent
    $script:Python = (Get-Command python3 -ErrorAction SilentlyContinue).Source
    if (-not $script:Python) { $script:Python = (Get-Command python -ErrorAction SilentlyContinue).Source }

    function New-TreeCopy {
        <#.SYNOPSIS A disposable copy of the tracked repo tree, outside the repo.#>
        $dest = Join-Path ([System.IO.Path]::GetTempPath()) ("vcio-ca-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dest | Out-Null
        foreach ($d in @('build','Tools','Config','Config-Overlay-P2','Config-Overlay-Agent365','Templates','Transition','Prereqs')) {
            $src = Join-Path $script:Root $d
            if (Test-Path $src) { Copy-Item -Path $src -Destination $dest -Recurse }
        }
        $dest
    }

    function Invoke-BothValidators {
        <#.SYNOPSIS Run both validators on a tree; return exit codes and output.#>
        param([Parameter(Mandatory)][string]$Tree)
        $py = & $script:Python (Join-Path $Tree 'build/validate.py') 2>&1
        $pyExit = $LASTEXITCODE
        $ps = & pwsh -NoProfile -File (Join-Path $Tree 'Tools/Test-VcioCaBaseline.ps1') -Path $Tree 2>&1
        $psExit = $LASTEXITCODE
        [pscustomobject]@{
            PyExit = $pyExit; PyOut = ($py | Out-String)
            PsExit = $psExit; PsOut = ($ps | Out-String)
        }
    }

    function Edit-PolicyJson {
        param([Parameter(Mandatory)][string]$File, [Parameter(Mandatory)][scriptblock]$Mutate)
        $j = Get-Content -Raw $File | ConvertFrom-Json -Depth 50
        & $Mutate $j
        [System.IO.File]::WriteAllText($File, ($j | ConvertTo-Json -Depth 50), [System.Text.UTF8Encoding]::new($false))
    }
}

# ==========================================================================
Describe '2026.12.1 section A: agent policy rules C7 and C8' {

    It 'the shipped tree passes both validators' {
        $tree = New-TreeCopy
        try {
            $r = Invoke-BothValidators -Tree $tree
            $r.PyExit | Should -Be 0 -Because $r.PyOut
            $r.PsExit | Should -Be 0 -Because $r.PsOut
        } finally { Remove-Item $tree -Recurse -Force }
    }

    It 'C7: a group on an agent policy fails both validators' {
        $tree = New-TreeCopy
        try {
            $bg = (Get-Content -Raw (Join-Path $tree 'Config/Groups/SG-CA-BreakGlass.json') | ConvertFrom-Json).id
            Edit-PolicyJson -File (Join-Path $tree 'Config-Overlay-Agent365/ConditionalAccess/CA704-VCIO-Agents-BlockRiskyAgentUsers.json') -Mutate {
                param($j) $j.conditions.users.excludeGroups = @($bg)
            }
            $r = Invoke-BothValidators -Tree $tree
            $r.PyExit | Should -Not -Be 0
            $r.PyOut  | Should -Match 'C7 AGENT GROUPS'
            $r.PsExit | Should -Not -Be 0
            $r.PsOut  | Should -Match 'C7 AGENT GROUPS'
        } finally { Remove-Item $tree -Recurse -Force }
    }

    It 'C7: AllAgentIdUsers mixed with a human scope fails both validators' {
        $tree = New-TreeCopy
        try {
            Edit-PolicyJson -File (Join-Path $tree 'Config-Overlay-Agent365/ConditionalAccess/CA704-VCIO-Agents-BlockRiskyAgentUsers.json') -Mutate {
                param($j) $j.conditions.users.includeUsers = @('AllAgentIdUsers','All')
            }
            $r = Invoke-BothValidators -Tree $tree
            $r.PyOut | Should -Match 'C7 AGENT USERS'
            $r.PsOut | Should -Match 'C7 AGENT USERS'
        } finally { Remove-Item $tree -Recurse -Force }
    }

    It 'C8: an agent policy in the P1 core folder fails both validators' {
        $tree = New-TreeCopy
        try {
            Move-Item (Join-Path $tree 'Config-Overlay-Agent365/ConditionalAccess/CA601-VCIO-Agents-BlockHighRisk.json') `
                      (Join-Path $tree 'Config/ConditionalAccess/CA601-VCIO-Agents-BlockHighRisk.json')
            $r = Invoke-BothValidators -Tree $tree
            $r.PyExit | Should -Not -Be 0
            $r.PyOut  | Should -Match 'C8 AGENT LICENCE'
            $r.PsExit | Should -Not -Be 0
            $r.PsOut  | Should -Match 'C8 AGENT LICENCE'
        } finally { Remove-Item $tree -Recurse -Force }
    }

    It 'CA600 and CA602 ship disabled, CA601 and CA704 report-only' {
        $dir = Join-Path $script:Root 'Config-Overlay-Agent365/ConditionalAccess'
        $state = @{}
        foreach ($f in Get-ChildItem $dir -Filter '*.json') {
            $p = Get-Content -Raw $f.FullName | ConvertFrom-Json
            $state[$p.displayName.Substring(0,5)] = $p.state
        }
        $state['CA600'] | Should -Be 'disabled'
        $state['CA602'] | Should -Be 'disabled'
        $state['CA601'] | Should -Be 'enabledForReportingButNotEnforced'
        $state['CA704'] | Should -Be 'enabledForReportingButNotEnforced'
    }

    It 'no shipped policy uses the undocumented agents.includeAgentUsers block or AllAgentIdResources' {
        $hits = @()
        foreach ($d in @('Config','Config-Overlay-P2','Config-Overlay-Agent365','Templates','Transition')) {
            foreach ($f in Get-ChildItem (Join-Path $script:Root $d) -Recurse -Filter 'CA*.json') {
                $raw = Get-Content -Raw $f.FullName
                if ($raw -match 'includeAgentUsers' -or $raw -match 'AllAgentIdResources') { $hits += $f.Name }
            }
        }
        $hits -join ', ' | Should -BeExactly ''
    }
}

# ==========================================================================
Describe '2026.12.1 section B: CA703 requires risk remediation (rule C9)' {

    BeforeAll {
        $script:Ca703Path = Get-ChildItem (Join-Path $script:Root 'Config-Overlay-P2/ConditionalAccess') -Filter 'CA703-*.json' |
            Select-Object -First 1 -ExpandProperty FullName
    }

    It 'ships riskRemediation AND an authentication strength, at medium user risk' {
        $p = Get-Content -Raw $script:Ca703Path | ConvertFrom-Json
        $p.displayName | Should -Be 'CA703-VCIO-Risk-RequireRemediation-MediumUserRisk-MembersOnly'
        @($p.grantControls.builtInControls) | Should -Be @('riskRemediation')
        $p.grantControls.operator | Should -Be 'AND'
        $p.grantControls.authenticationStrength.id | Should -Be '00000000-0000-0000-0000-000000000002'
        @($p.conditions.userRiskLevels) | Should -Be @('medium')
        $p.sessionControls.signInFrequency.frequencyInterval | Should -Be 'everyTime'
    }

    It 'excludes every guest and external user type' {
        $p = Get-Content -Raw $script:Ca703Path | ConvertFrom-Json
        $types = $p.conditions.users.excludeGuestsOrExternalUsers.guestOrExternalUserTypes -split ','
        foreach ($t in 'internalGuest','b2bCollaborationGuest','b2bCollaborationMember','b2bDirectConnectUser','otherExternalUser','serviceProvider') {
            $types | Should -Contain $t
        }
    }

    It 'C9: riskRemediation without an authentication strength fails both validators' {
        $tree = New-TreeCopy
        try {
            $f = Get-ChildItem (Join-Path $tree 'Config-Overlay-P2/ConditionalAccess') -Filter 'CA703-*.json' | Select-Object -First 1
            Edit-PolicyJson -File $f.FullName -Mutate { param($j) $j.grantControls.authenticationStrength = $null }
            $r = Invoke-BothValidators -Tree $tree
            $r.PyExit | Should -Not -Be 0
            $r.PyOut  | Should -Match 'C9: riskRemediation must be accompanied'
            $r.PsExit | Should -Not -Be 0
            $r.PsOut  | Should -Match 'C9 — riskRemediation must be accompanied'
        } finally { Remove-Item $tree -Recurse -Force }
    }

    It 'C9: riskRemediation with guests in scope fails both validators' {
        $tree = New-TreeCopy
        try {
            $f = Get-ChildItem (Join-Path $tree 'Config-Overlay-P2/ConditionalAccess') -Filter 'CA703-*.json' | Select-Object -First 1
            Edit-PolicyJson -File $f.FullName -Mutate { param($j) $j.conditions.users.excludeGuestsOrExternalUsers = $null }
            $r = Invoke-BothValidators -Tree $tree
            $r.PyOut | Should -Match 'not supported for guests'
            $r.PsOut | Should -Match 'not supported for guests'
        } finally { Remove-Item $tree -Recurse -Force }
    }

    It 'C9: riskRemediation combined with passwordChange fails both validators' {
        $tree = New-TreeCopy
        try {
            $f = Get-ChildItem (Join-Path $tree 'Config-Overlay-P2/ConditionalAccess') -Filter 'CA703-*.json' | Select-Object -First 1
            Edit-PolicyJson -File $f.FullName -Mutate { param($j) $j.grantControls.builtInControls = @('riskRemediation','passwordChange') }
            $r = Invoke-BothValidators -Tree $tree
            $r.PyOut | Should -Match 'must be used separately'
            $r.PsOut | Should -Match 'must be used separately'
        } finally { Remove-Item $tree -Recurse -Force }
    }
}
