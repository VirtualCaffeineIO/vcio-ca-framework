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

# ==========================================================================
Describe '2026.12.1 section C: one privileged role list (rule A8b)' {

    BeforeAll {
        function Get-PsRoleArray([string]$File, [string]$Var) {
            $src = Get-Content -Raw $File
            $ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
            $assign = $ast.FindAll({
                $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $args[0].Left.Extent.Text -eq "`$$Var"
            }, $true) | Select-Object -First 1
            @($assign.Right.FindAll({ $args[0] -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) |
                ForEach-Object { $_.Value })
        }
    }

    It 'the two PowerShell copies hold the same set, with no duplicates' {
        $a = Get-PsRoleArray (Join-Path $script:Root 'Prereqs/Invoke-VcioCaPrereqs.ps1') 'adminRoleIds'
        $b = Get-PsRoleArray (Join-Path $script:Root 'Tools/Compare-VcioPrivilegedScope.ps1') 'ADMIN_ROLES'
        $a.Count | Should -Be 45
        @($a | Sort-Object -Unique).Count | Should -Be $a.Count
        Compare-Object $a $b | Should -BeNullOrEmpty
    }

    It 'includes Windows Update Deployment Administrator and Authentication Policy Administrator' {
        $a = Get-PsRoleArray (Join-Path $script:Root 'Prereqs/Invoke-VcioCaPrereqs.ps1') 'adminRoleIds'
        $a | Should -Contain '32696413-001a-46ae-978c-ce0f6b3620d2'
        $a | Should -Contain '0526716b-113d-4c15-b2c8-68e3c22b9f80'
    }

    It 'never includes Directory Synchronization Accounts (CA002 exempts it by role)' {
        $a = Get-PsRoleArray (Join-Path $script:Root 'Prereqs/Invoke-VcioCaPrereqs.ps1') 'adminRoleIds'
        $a | Should -Not -Contain 'd29b2b05-8046-44ba-8758-1e26182fcf32'
    }

    It 'A8b: a role dropped from the prereqs copy fails the release validator' {
        $tree = New-TreeCopy
        try {
            $f = Join-Path $tree 'Prereqs/Invoke-VcioCaPrereqs.ps1'
            $src = (Get-Content -Raw $f) -replace "\s*'0526716b-113d-4c15-b2c8-68e3c22b9f80'\s*# Authentication Policy Administrator", ''
            $src = $src -replace "('32696413-001a-46ae-978c-ce0f6b3620d2'),", '$1'
            [System.IO.File]::WriteAllText($f, $src, [System.Text.UTF8Encoding]::new($false))
            $out = & $script:Python (Join-Path $tree 'build/validate.py') 2>&1 | Out-String
            $LASTEXITCODE | Should -Not -Be 0
            $out | Should -Match 'A8b: Prereqs/Invoke-VcioCaPrereqs.ps1 \$adminRoleIds differs'
            $out | Should -Match '0526716b-113d-4c15-b2c8-68e3c22b9f80'
        } finally { Remove-Item $tree -Recurse -Force }
    }

    It 'A8b: a policy whose includeRoles drifted fails the release validator' {
        $tree = New-TreeCopy
        try {
            $f = Join-Path $tree 'Config/ConditionalAccess/CA101-VCIO-Privileged-CompliantDevice.json'
            Edit-PolicyJson -File $f -Mutate { param($j) $j.conditions.users.includeRoles = @($j.conditions.users.includeRoles | Select-Object -Skip 1) }
            $out = & $script:Python (Join-Path $tree 'build/validate.py') 2>&1 | Out-String
            $LASTEXITCODE | Should -Not -Be 0
            $out | Should -Match 'A8b: CA101-VCIO-Privileged-CompliantDevice includeRoles differs'
        } finally { Remove-Item $tree -Recurse -Force }
    }
}

# ==========================================================================
Describe '2026.12.1 section D: prerequisite checks' {

    BeforeAll {
        Import-Module (Join-Path $script:Root 'Tools/VcioCaCommon.psm1') -Force
        function New-Drp {
            param([string]$Mfa = 'notRequired', [string]$Join = 'enumeratedDeviceRegistrationMembership', $Quota = 5)
            @{
                multiFactorAuthConfiguration = $Mfa
                userDeviceQuota = $Quota
                azureADJoin = @{ isAdminConfigurable = $true; allowedToJoin = @{ '@odata.type' = "#microsoft.graph.$Join"; users = @(); groups = @('g-autopilot') } }
                azureADRegistration = @{ isAdminConfigurable = $false; allowedToRegister = @{ '@odata.type' = '#microsoft.graph.allDeviceRegistrationMembership' } }
            }
        }
    }

    Context 'CA003 prerequisite: Require MFA to register or join devices = No' {
        It 'notRequired passes'  { (Test-VcioDeviceRegistrationMfaSetting -Policy (New-Drp -Mfa 'notRequired')).Verdict | Should -Be 'PASS' }
        It 'required fails'      { (Test-VcioDeviceRegistrationMfaSetting -Policy (New-Drp -Mfa 'required')).Verdict | Should -Be 'FAIL' }
        It 'an unknown value fails' { (Test-VcioDeviceRegistrationMfaSetting -Policy (New-Drp -Mfa 'unknownFutureValue')).Verdict | Should -Be 'FAIL' }
        It 'null fails'          { (Test-VcioDeviceRegistrationMfaSetting -Policy $null).Verdict | Should -Be 'FAIL' }
    }

    Context 'who may join devices' {
        It 'a named group passes' { (Test-VcioDeviceJoinScope -Policy (New-Drp)).Verdict | Should -Be 'PASS' }
        It 'nobody passes'        { (Test-VcioDeviceJoinScope -Policy (New-Drp -Join 'noDeviceRegistrationMembership')).Verdict | Should -Be 'PASS' }
        It 'all users with no recorded decision FAILS' {
            $r = Test-VcioDeviceJoinScope -Policy (New-Drp -Join 'allDeviceRegistrationMembership')
            $r.Verdict | Should -Be 'FAIL'
            $r.Reason  | Should -Match 'joinAllUsersDecision'
        }
        It 'all users with a recorded decision passes, and says so' {
            $r = Test-VcioDeviceJoinScope -Policy (New-Drp -Join 'allDeviceRegistrationMembership') -Decision 'Autopilot user-driven for all staff'
            $r.Verdict | Should -Be 'PASS'
            $r.Reason  | Should -Match 'recorded decision'
        }
    }

    Context 'per-user device quota' {
        It 'at the limit passes'   { (Test-VcioDeviceQuota -Policy (New-Drp -Quota 10) -MaxQuota 10).Verdict | Should -Be 'PASS' }
        It 'above the limit fails' { (Test-VcioDeviceQuota -Policy (New-Drp -Quota 50) -MaxQuota 10).Verdict | Should -Be 'FAIL' }
        It 'the default limit is 10' { (Test-VcioDeviceQuota -Policy (New-Drp -Quota 11)).Verdict | Should -Be 'FAIL' }
        It 'a non-numeric quota fails' { (Test-VcioDeviceQuota -Policy (New-Drp -Quota 'lots')).Verdict | Should -Be 'FAIL' }
    }

    Context 'Intune: devices with no compliance policy' {
        It 'secureByDefault true passes'  { (Test-VcioIntuneNoPolicyCompliance -Settings @{ secureByDefault = $true }).Verdict | Should -Be 'PASS' }
        It 'secureByDefault false FAILS (the Compliant default)' {
            $r = Test-VcioIntuneNoPolicyCompliance -Settings @{ secureByDefault = $false }
            $r.Verdict | Should -Be 'FAIL'
            $r.Reason  | Should -Match 'COMPLIANT'
        }
        It 'an unreadable setting with no attestation FAILS' {
            (Test-VcioIntuneNoPolicyCompliance -Settings $null -ReadError '403 Forbidden').Verdict | Should -Be 'FAIL'
        }
        It 'an unreadable setting with a dated manual attestation passes, labelled MANUAL' {
            $r = Test-VcioIntuneNoPolicyCompliance -Settings $null -ReadError '403' -Attestation ([pscustomobject]@{ value = 'NotCompliant'; verifiedDate = '2026-12-08' })
            $r.Verdict | Should -Be 'PASS'
            $r.Reason  | Should -Match 'MANUAL'
        }
        It 'an undated attestation does not count' {
            (Test-VcioIntuneNoPolicyCompliance -Settings $null -Attestation ([pscustomobject]@{ value = 'NotCompliant' })).Verdict | Should -Be 'FAIL'
        }
        It 'a live read beats an attestation: false still FAILS' {
            (Test-VcioIntuneNoPolicyCompliance -Settings @{ secureByDefault = $false } -Attestation ([pscustomobject]@{ value = 'NotCompliant'; verifiedDate = '2026-12-08' })).Verdict | Should -Be 'FAIL'
        }
    }

    Context 'baseline scope enforcement (manual setting, automated exclusion list)' {
        BeforeAll {
            $script:Affected = @(
                [pscustomobject]@{ DisplayName = 'CA401-VCIO-Guests-DefaultDenyApps'; ExcludeApplications = @('Office365','2793995e-0a7d-40d7-bd35-6968ba142197') }
            )
            $script:Just = @(
                [pscustomobject]@{ policy = 'CA401-VCIO-Guests-DefaultDenyApps'; excludedApplication = 'Office365'; reason = 'guest collaboration' }
                [pscustomobject]@{ policy = 'CA401-VCIO-Guests-DefaultDenyApps'; excludedApplication = '2793995e-0a7d-40d7-bd35-6968ba142197'; reason = 'My Apps' }
            )
        }
        It 'no attestation FAILS and names the manual step' {
            $r = Test-VcioBaselineScopeAttestation -Attestation $null -AffectedPolicies $script:Affected
            $r.Verdict | Should -Be 'FAIL'
            $r.Reason  | Should -Match 'BaselineScopesSettingsUX'
        }
        It 'enforced, dated, every exclusion justified: PASS' {
            $a = [pscustomobject]@{ setting = 'enforced'; verifiedDate = '2026-12-08'; justifications = $script:Just }
            (Test-VcioBaselineScopeAttestation -Attestation $a -AffectedPolicies $script:Affected).Verdict | Should -Be 'PASS'
        }
        It 'an unjustified exclusion FAILS and is named' {
            $a = [pscustomobject]@{ setting = 'enforced'; verifiedDate = '2026-12-08'; justifications = @($script:Just[0]) }
            $r = Test-VcioBaselineScopeAttestation -Attestation $a -AffectedPolicies $script:Affected
            $r.Verdict | Should -Be 'FAIL'
            $r.Reason  | Should -Match '2793995e'
        }
        It 'a justification with an empty reason does not count' {
            $a = [pscustomobject]@{ setting = 'enforced'; verifiedDate = '2026-12-08'
                justifications = @($script:Just[0], [pscustomobject]@{ policy = 'CA401-VCIO-Guests-DefaultDenyApps'; excludedApplication = '2793995e-0a7d-40d7-bd35-6968ba142197'; reason = '' }) }
            (Test-VcioBaselineScopeAttestation -Attestation $a -AffectedPolicies $script:Affected).Verdict | Should -Be 'FAIL'
        }
        It 'disabled FAILS' {
            $a = [pscustomobject]@{ setting = 'disabled'; verifiedDate = '2026-12-08'; justifications = $script:Just }
            (Test-VcioBaselineScopeAttestation -Attestation $a -AffectedPolicies $script:Affected).Verdict | Should -Be 'FAIL'
        }
        It 'customized without a reason FAILS; with one it passes' {
            $a = [pscustomobject]@{ setting = 'customized'; verifiedDate = '2026-12-08'; justifications = $script:Just }
            (Test-VcioBaselineScopeAttestation -Attestation $a -AffectedPolicies $script:Affected).Verdict | Should -Be 'FAIL'
            $a | Add-Member customizationReason 'LOB app X keeps legacy behaviour on CA200 until 2027-01-31'
            (Test-VcioBaselineScopeAttestation -Attestation $a -AffectedPolicies $script:Affected).Verdict | Should -Be 'PASS'
        }
        It 'an undated attestation FAILS' {
            $a = [pscustomobject]@{ setting = 'enforced'; justifications = $script:Just }
            (Test-VcioBaselineScopeAttestation -Attestation $a -AffectedPolicies $script:Affected).Verdict | Should -Be 'FAIL'
        }
    }

    Context 'gate wiring in the prereqs script' {
        BeforeAll {
            $src = Get-Content -Raw (Join-Path $script:Root 'Prereqs/Invoke-VcioCaPrereqs.ps1')
            $ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
            $hash = $ast.FindAll({
                $args[0] -is [System.Management.Automation.Language.HashtableAst] -and
                ($args[0].KeyValuePairs.Item1.Extent.Text -contains 'PreImport')
            }, $true) | Select-Object -First 1
            $script:G = @{}
            foreach ($kv in $hash.KeyValuePairs) { $script:G[$kv.Item1.Extent.Text] = $kv.Item2.Extent.Text }
            $script:PrereqSrc = $src
        }
        It 'device join scope and quota gate from Ring 1' {
            foreach ($ring in 'Ring1','Ring2','Ring3','Ring4') {
                $script:G[$ring] | Should -Match "'DeviceJoinScope'"
                $script:G[$ring] | Should -Match "'DeviceQuota'"
            }
        }
        It 'the CA003 device setting gates from Ring 2, where CA003 enables' {
            $script:G['Ring1'] | Should -Not -Match "'Ca003DeviceSetting'"
            foreach ($ring in 'Ring2','Ring3','Ring4') { $script:G[$ring] | Should -Match "'Ca003DeviceSetting'" }
        }
        It 'baseline scopes and the Intune compliance default gate from Ring 3, where CA101 and CA401 enable' {
            foreach ($ring in 'Ring3','Ring4') {
                $script:G[$ring] | Should -Match "'BaselineScopeEnforcement'"
                $script:G[$ring] | Should -Match "'IntuneNoPolicyNotCompliant'"
            }
        }
        It 'every new check id the gates name is actually emitted by the script' {
            foreach ($id in 'DeviceJoinScope','DeviceQuota','Ca003DeviceSetting','BaselineScopeEnforcement','IntuneNoPolicyNotCompliant') {
                $script:PrereqSrc | Should -Match ("-Id '$id'")
            }
        }
        It 'the device registration read failure is a FAIL for all three checks, never a skip' {
            $script:PrereqSrc | Should -Match "foreach \(\`$id in 'Ca003DeviceSetting','DeviceJoinScope','DeviceQuota'\)"
        }
    }
}

# ==========================================================================
Describe '2026.12.1 section E: the drift validator expects non-framework policies' {

    BeforeAll {
        function Add-ForeignPolicy([string]$Tree, [string]$Name, [string]$State) {
            $j = [ordered]@{ id = [guid]::NewGuid().ToString(); displayName = $Name; state = $State
                conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All') } }
                grantControls = @{ operator = 'OR'; builtInControls = @('mfa') } }
            $f = Join-Path $Tree "Config/ConditionalAccess/$Name.json"
            [System.IO.File]::WriteAllText($f, ($j | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))
        }
    }

    It 'a report-only Microsoft-managed policy is a WARN, not a finding' {
        $tree = New-TreeCopy
        try {
            Add-ForeignPolicy $tree 'Multifactor authentication for all users' 'enabledForReportingButNotEnforced'
            $out = & pwsh -NoProfile -File (Join-Path $tree 'Tools/Test-VcioCaBaseline.ps1') -Path $tree 2>&1 | Out-String
            $LASTEXITCODE | Should -Be 0 -Because $out
            $out | Should -Match "\[WARN\].*non-framework policy 'Multifactor authentication for all users'"
        } finally { Remove-Item $tree -Recurse -Force }
    }

    It 'an ENFORCED unmapped non-framework policy is a finding' {
        $tree = New-TreeCopy
        try {
            Add-ForeignPolicy $tree 'Legacy MFA policy' 'enabled'
            $out = & pwsh -NoProfile -File (Join-Path $tree 'Tools/Test-VcioCaBaseline.ps1') -Path $tree 2>&1 | Out-String
            $LASTEXITCODE | Should -Not -Be 0
            $out | Should -Match "non-framework policy 'Legacy MFA policy' is ENFORCED"
        } finally { Remove-Item $tree -Recurse -Force }
    }

    It 'an enforced policy mapped in the manifest is INFO, not a finding' {
        $tree = New-TreeCopy
        try {
            Add-ForeignPolicy $tree 'Legacy MFA policy' 'enabled'
            $mf = Join-Path $tree 'manifest.json'
            '{ "tenantId": "t", "fencingMode": "Shared", "preexistingPolicies": [ { "displayName": "Legacy MFA policy", "vcioEquivalent": "CA002-VCIO-Global-MFA" } ] }' |
                Set-Content -Path $mf -Encoding utf8NoBOM
            $out = & pwsh -NoProfile -File (Join-Path $tree 'Tools/Test-VcioCaBaseline.ps1') -Path $tree -Manifest $mf 2>&1 | Out-String
            $out | Should -Match '\[INFO\] Legacy MFA policy : mapped'
            $out | Should -Not -Match "'Legacy MFA policy' is ENFORCED"
        } finally { Remove-Item $tree -Recurse -Force }
    }

    It 'the release validator still rejects any non-framework policy in the repo' {
        $tree = New-TreeCopy
        try {
            Add-ForeignPolicy $tree 'Multifactor authentication for all users' 'enabledForReportingButNotEnforced'
            $out = & $script:Python (Join-Path $tree 'build/validate.py') 2>&1 | Out-String
            $LASTEXITCODE | Should -Not -Be 0
            $out | Should -Match 'CAnnn-VCIO'
        } finally { Remove-Item $tree -Recurse -Force }
    }
}

# ==========================================================================
Describe '2026.12.1 section F: CA705, CA004 and the transition filter' {

    BeforeAll {
        $script:Ca705 = Get-Content -Raw (Join-Path $script:Root 'Config/ConditionalAccess/CA705-VCIO-Privileged-TokenProtection.json') | ConvertFrom-Json
        $script:Ca004 = Get-Content -Raw (Join-Path $script:Root 'Config/ConditionalAccess/CA004-VCIO-Global-ProtectSecurityInfoRegistration.json') | ConvertFrom-Json
        $script:PrivId = (Get-Content -Raw (Join-Path $script:Root 'Config/Groups/SG-CA-Privileged.json') | ConvertFrom-Json).id
    }

    It 'CA705 is in the P1 core, not the P2 overlay' {
        Test-Path (Join-Path $script:Root 'Config-Overlay-P2/ConditionalAccess/CA705-VCIO-Privileged-TokenProtection.json') | Should -BeFalse
    }
    It 'CA705 targets Exchange, SharePoint and Microsoft Teams Services' {
        @($script:Ca705.conditions.applications.includeApplications) | Should -Contain 'cc15fd57-2c6c-4117-a88c-83b1d56b4bbe'
        @($script:Ca705.conditions.applications.includeApplications) | Should -Contain '00000002-0000-0ff1-ce00-000000000000'
        @($script:Ca705.conditions.applications.includeApplications) | Should -Contain '00000003-0000-0ff1-ce00-000000000000'
        @($script:Ca705.conditions.applications.includeApplications) | Should -Not -Contain 'Office365'
    }
    It 'CA705 includes SG-CA-Privileged as well as the roles' {
        @($script:Ca705.conditions.users.includeGroups) | Should -Contain $script:PrivId
        @($script:Ca705.conditions.users.includeRoles).Count | Should -Be 45
    }
    It 'CA705 excludes the four documented unsupported registration types, in exclude mode' {
        $f = $script:Ca705.conditions.devices.deviceFilter
        $f.mode | Should -Be 'exclude'
        foreach ($t in '"CloudPC"','"AzureVirtualDesktop"','"MicrosoftPowerAutomate"','device.profileType -eq "SecureVM"') { $f.rule | Should -Match ([regex]::Escape($t)) }
    }

    It 'C5: the token protection filter on any other policy fails both validators' {
        $tree = New-TreeCopy
        try {
            $rule = $script:Ca705.conditions.devices.deviceFilter.rule
            Edit-PolicyJson -File (Join-Path $tree 'Config/ConditionalAccess/CA204-VCIO-Users-SessionHygiene-Unmanaged.json') -Mutate {
                param($j) $j.conditions.devices.deviceFilter.rule = $rule
            }
            $r = Invoke-BothValidators -Tree $tree
            $r.PyExit | Should -Not -Be 0
            $r.PyOut  | Should -Match 'C5 FILTER DRIFT'
            $r.PsExit | Should -Not -Be 0
            $r.PsOut  | Should -Match 'C5 FILTER DRIFT'
        } finally { Remove-Item $tree -Recurse -Force }
    }

    It 'C5: a widened token protection filter fails both validators' {
        $tree = New-TreeCopy
        try {
            Edit-PolicyJson -File (Join-Path $tree 'Config/ConditionalAccess/CA705-VCIO-Privileged-TokenProtection.json') -Mutate {
                param($j) $j.conditions.devices.deviceFilter.rule = $j.conditions.devices.deviceFilter.rule + ' -or (device.trustType -eq "Workplace")'
            }
            $r = Invoke-BothValidators -Tree $tree
            $r.PyOut | Should -Match 'token protection policy may carry only'
            $r.PsOut | Should -Match 'token protection policy may carry only'
        } finally { Remove-Item $tree -Recurse -Force }
    }

    It 'CA004 requires sign-in frequency every time and excludes guests and external users' {
        $script:Ca004.sessionControls.signInFrequency.frequencyInterval | Should -Be 'everyTime'
        ($script:Ca004.conditions.users.excludeGuestsOrExternalUsers.guestOrExternalUserTypes -split ',').Count | Should -Be 6
        @($script:Ca004.grantControls.builtInControls) | Should -Be @('mfa')
    }

    It 'the hardened CA004 ships only as a template, and an instance gets its own exclusion group' {
        $tpl = Join-Path $script:Root 'Templates/ConditionalAccess/CA004-VCIO-Global-ProtectSecurityInfoRegistration-OPTIN.json'
        Test-Path $tpl | Should -BeTrue
        $t = Get-Content -Raw $tpl | ConvertFrom-Json
        @($t.grantControls.builtInControls) | Should -Be @('compliantDevice')
        @($t.conditions.locations.excludeLocations) | Should -Be @('AllTrusted')
        $out = Join-Path ([System.IO.Path]::GetTempPath()) ("vcio-inst-" + [guid]::NewGuid().ToString('N'))
        try {
            & $script:Python (Join-Path $script:Root 'build/generate.py') --instance 004 PesterTest --out $out | Out-Null
            $inst = Get-Content -Raw (Join-Path $out 'ConditionalAccess/CA004-VCIO-Global-ProtectSecurityInfoRegistration-PesterTest.json') | ConvertFrom-Json
            $grp  = Get-Content -Raw (Join-Path $out 'Groups/SG-CA-Excl-CA004-PesterTest.json') | ConvertFrom-Json
            @($inst.conditions.users.excludeGroups) | Should -Contain $grp.id
        } finally { if (Test-Path $out) { Remove-Item $out -Recurse -Force } }
    }

    It 'every transition filter uses the documented ServerAD value' {
        foreach ($f in Get-ChildItem (Join-Path $script:Root 'Transition/ConditionalAccess') -Filter '*.json') {
            $raw = Get-Content -Raw $f.FullName
            if ($raw -match 'trustType') {
                $raw | Should -MatchExactly ([regex]::Escape('device.trustType -eq \"ServerAD\"'))
                $raw | Should -Not -MatchExactly ([regex]::Escape('\"ServerAd\"'))
            }
        }
    }
}
