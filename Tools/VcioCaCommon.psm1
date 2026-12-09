<#
.SYNOPSIS
    Shared, testable logic for the VCIO CA Framework tools.
.DESCRIPTION
    The three operational scripts connect to Graph at load time, so their
    logic cannot be exercised without a tenant. Everything here is the part
    that CAN be tested: paging, CIDR matching, tenant assertion, manifest
    object resolution, and the three evidence evaluations that the second
    external review found inverted or incomplete.

    Tests/VcioCa.Tests.ps1 covers this module with mocked Graph and Az
    cmdlets — one regression per finding.

    Deliberately NOT here: ADMIN_ROLES. It exists in three copies
    (build/generate.py, the prereqs script, Compare-VcioPrivilegedScope.ps1)
    and build/validate.py rule A8b fails the build if they differ; a fourth
    copy would only add a place for drift.
    Version 2026.12.1.
#>

Set-StrictMode -Version Latest

function Test-VcioHasProperty {
    <#
    .SYNOPSIS Does this object carry a property of this name?
    .DESCRIPTION `(Test-VcioHasProperty $o 'x')` looks harmless and
    is not: under Set-StrictMode -Version Latest, accessing .Name on the
    property collection of an object with ZERO properties throws
    "The property 'Name' cannot be found on this object". An object with one or
    more properties is fine, so the bug hides until a manifest section is left
    empty — `"policyIds": {}` is exactly the shape that triggers it, and that
    is a normal thing for a real manifest to contain. Enumerate instead.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowNull()]$InputObject,
          [Parameter(Mandatory)][string]$Name)
    if ($null -eq $InputObject) { return $false }
    if ($InputObject -is [hashtable]) { return $InputObject.ContainsKey($Name) }
    foreach ($prop in $InputObject.PSObject.Properties) {
        if ($prop.Name -eq $Name) { return $true }
    }
    $false
}

function Get-VcioProp {
    <#.SYNOPSIS Read a property that may not exist, without throwing.#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowNull()]$InputObject,
          [Parameter(Mandatory)][string]$Name,
          $Default = $null)
    if (-not (Test-VcioHasProperty $InputObject $Name)) { return $Default }
    if ($InputObject -is [hashtable]) { return $InputObject[$Name] }
    $InputObject.$Name
}

function Get-VcioPolicyName {
    <#.SYNOPSIS A policy's DisplayName, or a readable stand-in if it has none.#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowNull()]$Policy)
    [string](Get-VcioProp $Policy 'DisplayName' '(unnamed policy)')
}

function Get-VcioPropCollection {
    <#
    .SYNOPSIS Read a collection property that may not exist.
    .DESCRIPTION Callers MUST wrap in @(): a function returning an array has it
    unrolled, so a one-element result would otherwise arrive as a bare scalar.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowNull()]$InputObject,
          [Parameter(Mandatory)][string]$Name)
    @(@((Get-VcioProp $InputObject $Name)) | Where-Object { $_ })
}

# ============================================================ IP / CIDR
# Named-location ranges are CIDR strings in both families. A v4 address must
# never be compared against a v6 range, and the comparison is on the first
# prefixLength BITS, not on bytes or on string prefixes.

function ConvertTo-VcioCidr {
    <#.SYNOPSIS Parse "10.0.0.0/8" or "2001:db8::/32" into an address + prefix.#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Cidr)

    $text = $Cidr.Trim()
    if (-not $text) { return $null }
    $parts = $text.Split('/')
    $addr = $null
    if (-not [System.Net.IPAddress]::TryParse($parts[0], [ref]$addr)) { return $null }

    $bits = if ($addr.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) { 128 } else { 32 }
    $prefix = $bits
    if ($parts.Count -gt 1) {
        $parsed = 0
        if (-not [int]::TryParse($parts[1], [ref]$parsed)) { return $null }
        if ($parsed -lt 0 -or $parsed -gt $bits) { return $null }
        $prefix = $parsed
    }
    [pscustomobject]@{
        Address       = $addr
        PrefixLength  = $prefix
        AddressFamily = $addr.AddressFamily
        Text          = $text
    }
}

function Test-VcioIpInRange {
    <#.SYNOPSIS Is a single IP inside a single CIDR range?#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$IpAddress,
        [Parameter(Mandatory)]$Range
    )
    if (-not $Range) { return $false }
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse(($IpAddress -replace '^\[|\]$',''), [ref]$ip)) { return $false }
    # A malformed range object is "not a match", not a crash.
    $rangeAddress = Get-VcioProp $Range 'Address'
    $rangeFamily  = Get-VcioProp $Range 'AddressFamily'
    $rangePrefix  = Get-VcioProp $Range 'PrefixLength'
    if (-not $rangeAddress -or $null -eq $rangeFamily -or $null -eq $rangePrefix) { return $false }
    # Never compare across families — a 4-byte address against a 16-byte range
    # would otherwise "match" on a byte prefix.
    if ($ip.AddressFamily -ne $rangeFamily) { return $false }

    $a = $ip.GetAddressBytes()
    $b = $rangeAddress.GetAddressBytes()
    $bitsLeft = $rangePrefix
    for ($i = 0; $i -lt $a.Length -and $bitsLeft -gt 0; $i++) {
        if ($bitsLeft -ge 8) {
            if ($a[$i] -ne $b[$i]) { return $false }
            $bitsLeft -= 8
        } else {
            $mask = [byte](0xFF -shl (8 - $bitsLeft) -band 0xFF)
            if (($a[$i] -band $mask) -ne ($b[$i] -band $mask)) { return $false }
            $bitsLeft = 0
        }
    }
    return $true
}

function Test-VcioIsParsableIp {
    <#.SYNOPSIS Can this string be read as an IP at all?#>
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$IpAddress)
    if ([string]::IsNullOrWhiteSpace($IpAddress)) { return $false }
    $parsed = $null
    [System.Net.IPAddress]::TryParse(($IpAddress -replace '^\[|\]$',''), [ref]$parsed)
}

function Test-VcioIpInRanges {
    <#.SYNOPSIS Is an IP inside ANY of a set of CIDR strings?#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][AllowNull()][string]$IpAddress,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Cidrs
    )
    if ([string]::IsNullOrWhiteSpace($IpAddress)) { return $false }
    foreach ($c in $Cidrs) {
        $r = ConvertTo-VcioCidr -Cidr $c
        if ($r -and (Test-VcioIpInRange -IpAddress $IpAddress -Range $r)) { return $true }
    }
    return $false
}

function Get-VcioNamedLocationRanges {
    <#.SYNOPSIS Pull the CIDR strings out of a named-location object.#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowNull()]$NamedLocation)
    if (-not $NamedLocation) { return @() }
    # The SDK surfaces ipRanges either directly or under AdditionalProperties
    # depending on the cmdlet and the API version in play.
    $ranges = $null
    foreach ($probe in 'IpRanges','ipRanges') {
        if ((Test-VcioHasProperty $NamedLocation $probe)) { $ranges = $NamedLocation.$probe; break }
    }
    if (-not $ranges -and (Test-VcioHasProperty $NamedLocation 'AdditionalProperties')) {
        $ap = $NamedLocation.AdditionalProperties
        if ($ap) {
            foreach ($probe in 'ipRanges','IpRanges') {
                if ($ap -is [hashtable] -and $ap.ContainsKey($probe)) { $ranges = $ap[$probe]; break }
                elseif ((Test-VcioHasProperty $ap $probe)) { $ranges = $ap.$probe; break }
            }
        }
    }
    $out = @()
    foreach ($r in @($ranges)) {
        if (-not $r) { continue }
        $cidr = $null
        if ($r -is [hashtable]) {
            foreach ($k in 'cidrAddress','CidrAddress') { if ($r.ContainsKey($k)) { $cidr = $r[$k]; break } }
        } else {
            foreach ($k in 'CidrAddress','cidrAddress') {
                if ((Test-VcioHasProperty $r $k)) { $cidr = $r.$k; break }
            }
        }
        if ($cidr) { $out += [string]$cidr }
    }
    ,$out
}

# ============================================================ paging
# Every Graph collection and every Resource Graph query is paged. A first page
# is not an answer: "nobody else holds this role" and "the first 999 holders
# do not include anyone else" are different statements.

function Get-VcioGraphCollection {
    <#.SYNOPSIS GET a Graph collection, following @odata.nextLink to the end.#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Uri,
        [int]$MaxPages = 1000
    )
    $all = @()
    $next = $Uri
    $pages = 0
    while ($next -and $pages -lt $MaxPages) {
        $resp = Invoke-MgGraphRequest -Method GET -Uri $next
        $pages++
        if (-not $resp) { break }
        $value = $null
        if ($resp -is [hashtable]) {
            if ($resp.ContainsKey('value')) { $value = $resp['value'] }
            $next = if ($resp.ContainsKey('@odata.nextLink')) { $resp['@odata.nextLink'] } else { $null }
        } else {
            if ((Test-VcioHasProperty $resp 'value')) { $value = $resp.value }
            $next = if ((Test-VcioHasProperty $resp '@odata.nextLink')) { $resp.'@odata.nextLink' } else { $null }
        }
        foreach ($v in @($value)) { if ($null -ne $v) { $all += $v } }
    }
    if ($next) { throw "Graph paging exceeded $MaxPages pages for $Uri — refusing to report a partial collection as complete." }
    ,$all
}

function Invoke-VcioAzGraphQuery {
    <#
    .SYNOPSIS Run a Resource Graph query to completion.
    .DESCRIPTION Search-AzGraph caps -First at 1000. Anything larger is an
    error, not a silent truncation, so every caller must page. Prefers the
    SkipToken the result carries; falls back to -Skip.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Query,
        [ValidateRange(1,1000)][int]$PageSize = 1000,
        [int]$MaxPages = 1000
    )
    $all = @()
    $skip = 0
    $token = $null
    $pages = 0
    while ($pages -lt $MaxPages) {
        $batch = if ($token) {
            Search-AzGraph -Query $Query -First $PageSize -SkipToken $token
        } elseif ($skip -gt 0) {
            Search-AzGraph -Query $Query -First $PageSize -Skip $skip
        } else {
            Search-AzGraph -Query $Query -First $PageSize
        }
        $pages++
        $rows = @($batch)
        if (-not $rows.Count) { break }
        $all += $rows
        $skip += $rows.Count

        $token = $null
        if ($batch -and (Test-VcioHasProperty $batch 'SkipToken')) { $token = $batch.SkipToken }
        elseif ($rows.Count -and (Test-VcioHasProperty $rows[0] 'SkipToken')) { $token = $rows[0].SkipToken }
        if (-not $token -and $rows.Count -lt $PageSize) { break }
    }
    if ($pages -ge $MaxPages) { throw "Resource Graph paging exceeded $MaxPages pages — refusing to report a partial result as complete." }
    ,$all
}

# ============================================================ tenant safety
function Assert-VcioTenantContext {
    <#
    .SYNOPSIS Stop unless the live Graph context is the manifest's tenant.
    .DESCRIPTION These tools remove group members and disable policies. Running
    one against the wrong tenant because a cached context was still signed in
    elsewhere is the failure worth making impossible. Call immediately after
    Connect-MgGraph and BEFORE any write — including the run log.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][AllowNull()][string]$ExpectedTenantId)

    if ([string]::IsNullOrWhiteSpace($ExpectedTenantId)) {
        throw 'Manifest has no tenantId. Refusing to run: there is nothing to verify the connected tenant against.'
    }
    $ctx = Get-MgContext
    if (-not $ctx) { throw 'No Microsoft Graph context. Connect-MgGraph first.' }
    $actual = Get-VcioProp $ctx 'TenantId'
    if ([string]::IsNullOrWhiteSpace([string]$actual)) {
        throw 'The Microsoft Graph context carries no TenantId. Refusing to run: the connected tenant cannot be verified.'
    }
    if ($actual -ne $ExpectedTenantId) {
        throw ("TENANT MISMATCH — connected to '$actual' but the manifest names '$ExpectedTenantId'. " +
               'Refusing to run. Nothing has been read or written.')
    }
    $actual
}

function Resolve-VcioObjectId {
    <#
    .SYNOPSIS Manifest object ID first; displayName lookup only as a fallback.
    .DESCRIPTION The shipped GUIDs are uuid5 build IDs that IntuneManagement
    remaps at import, so the manifest records what it actually created.
    Resolving by displayName instead will happily find a policy someone renamed
    or duplicated. Returns the id plus how it was found, so the caller can log
    a fallback as a fallback.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowNull()]$Manifest,
        [Parameter(Mandatory)][ValidateSet('groups','namedLocations','policies')][string]$Kind,
        [Parameter(Mandatory)][string]$Name,
        [scriptblock]$Fallback
    )
    $id = $null
    if ($Manifest -and (Test-VcioHasProperty $Manifest 'objectIds')) {
        $section = $Manifest.objectIds
        if ($section -and (Test-VcioHasProperty $section $Kind)) {
            $map = $section.$Kind
            if ($map -and (Test-VcioHasProperty $map $Name)) {
                $candidate = [string]$map.$Name
                # The example manifest ships all-zero placeholders; those are
                # "not filled in", not an object id.
                if ($candidate -and $candidate -notmatch '^0{8}-0{4}-0{4}-0{4}-0{12}$') { $id = $candidate }
            }
        }
    }
    # Transition policy IDs live under transition.policyIds, not objectIds.
    if (-not $id -and $Kind -eq 'policies' -and $Manifest -and
        (Test-VcioHasProperty $Manifest 'transition')) {
        $t = $Manifest.transition
        if ($t -and (Test-VcioHasProperty $t 'policyIds') -and $t.policyIds -and
            (Test-VcioHasProperty $t.policyIds $Name)) {
            $candidate = [string]$t.policyIds.$Name
            if ($candidate -and $candidate -notmatch '^0{8}-0{4}-0{4}-0{4}-0{12}$') { $id = $candidate }
        }
    }
    if (-not $id -and $Kind -eq 'groups' -and $Name -eq 'SG-CA-Transition-Hybrid' -and
        $Manifest -and (Test-VcioHasProperty $Manifest 'transition')) {
        $t = $Manifest.transition
        if ($t -and (Test-VcioHasProperty $t 'groupId')) {
            $candidate = [string]$t.groupId
            if ($candidate -and $candidate -notmatch '^0{8}-0{4}-0{4}-0{4}-0{12}$') { $id = $candidate }
        }
    }

    if ($id) { return [pscustomobject]@{ Id = $id; Source = 'manifest'; Name = $Name } }
    if ($Fallback) {
        $found = & $Fallback $Name
        if ($found) { return [pscustomobject]@{ Id = [string]$found; Source = 'displayName-fallback'; Name = $Name } }
    }
    [pscustomobject]@{ Id = $null; Source = 'unresolved'; Name = $Name }
}

# ============================================================ evidence
function Test-VcioPermanentRoleAssignment {
    <#
    .SYNOPSIS Does this principal hold a STANDING assignment of the role?
    .DESCRIPTION Evidence is roleAssignmentScheduleInstances with
    assignmentType 'Assigned' and no endDateTime. An ACTIVATED PIM eligibility
    also appears as a role assignment, and it must not count: break-glass exists
    for the moment activation itself is unavailable.

    An empty instance set is a FAIL for the principal, never a skip — "we could
    not see any assignments" is not "this account has one".
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$PrincipalId,
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowNull()]$ScheduleInstances
    )
    $instances = @(@($ScheduleInstances) | Where-Object { $_ })
    if (-not $instances.Count) {
        return [pscustomobject]@{ Pass = $false; Reason =
            'No Global Administrator role-assignment schedule instances were returned at all. An empty result set is not evidence of a standing assignment.' }
    }
    $mine = @($instances | Where-Object { (Get-VcioProp $_ 'PrincipalId') -eq $PrincipalId })
    if (-not $mine.Count) {
        return [pscustomobject]@{ Pass = $false; Reason = 'No Global Administrator assignment of any kind for this account.' }
    }
    $standing = @($mine | Where-Object {
        (Get-VcioProp $_ 'AssignmentType') -eq 'Assigned' -and -not (Get-VcioProp $_ 'EndDateTime')
    })
    if ($standing.Count) {
        return [pscustomobject]@{ Pass = $true; Reason = 'Standing (permanent) Global Administrator assignment.' }
    }
    $activated = @($mine | Where-Object { (Get-VcioProp $_ 'AssignmentType') -eq 'Activated' })
    if ($activated.Count) {
        return [pscustomobject]@{ Pass = $false; Reason =
            'Global Administrator is an ACTIVATED PIM eligibility, not a standing assignment. It appears in the role today and will not be there during the outage break-glass exists for.' }
    }
    $expiring = @($mine | Where-Object { (Get-VcioProp $_ 'AssignmentType') -eq 'Assigned' -and (Get-VcioProp $_ 'EndDateTime') })
    if ($expiring.Count) {
        return [pscustomobject]@{ Pass = $false; Reason =
            "Global Administrator assignment expires $(Get-VcioProp $expiring[0] 'EndDateTime'). Break-glass must not hold a time-bound assignment." }
    }
    [pscustomobject]@{ Pass = $false; Reason = 'No standing Global Administrator assignment found.' }
}

function Test-VcioPrincipalInPolicyScope {
    <#
    .SYNOPSIS Is this principal structurally in a policy's user scope?
    .DESCRIPTION Finding 2: whether a fence APPLIES is a structural fact about
    the policy's assignment, not something to infer from the sign-in log. CA500
    blocks outside a location, so a compliant account signing in from inside its
    fence logs the policy as notApplied — deriving "applies" from the log
    inverts the test and fails exactly the well-behaved accounts.

    Membership must be TRANSITIVE: an account excluded through a nested group
    would otherwise read as fenced. excludeUsers is checked as well as
    excludeGroups — a drifted tenant can name the account directly, and
    ignoring that gives a false PASS.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$PrincipalId,
        [Parameter(Mandatory)]$PolicyUsers,
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowNull()][string[]]$TransitiveGroupIds
    )
    $groups = @(@($TransitiveGroupIds) | Where-Object { $_ })
    $inc      = @(Get-VcioPropCollection $PolicyUsers 'IncludeGroups')
    $exc      = @(Get-VcioPropCollection $PolicyUsers 'ExcludeGroups')
    $excUsers = @(Get-VcioPropCollection $PolicyUsers 'ExcludeUsers')
    $incUsers = @(Get-VcioPropCollection $PolicyUsers 'IncludeUsers')

    if ($PrincipalId -in $excUsers) {
        return [pscustomobject]@{ InScope = $false; Reason = 'Account is named directly in the policy''s excludeUsers.' }
    }
    $excHit = @($groups | Where-Object { $_ -in $exc })
    if ($excHit.Count) {
        return [pscustomobject]@{ InScope = $false; Reason = "Account is a transitive member of excluded group $($excHit[0])." }
    }
    $incHit = @($groups | Where-Object { $_ -in $inc })
    if ($incHit.Count) {
        return [pscustomobject]@{ InScope = $true; Reason = "Transitive member of included group $($incHit[0])." }
    }
    if ('All' -in $incUsers) {
        return [pscustomobject]@{ InScope = $true; Reason = 'Policy includes All users.' }
    }
    if ($PrincipalId -in $incUsers) {
        return [pscustomobject]@{ InScope = $true; Reason = 'Account is named directly in includeUsers.' }
    }
    [pscustomobject]@{ InScope = $false; Reason = 'Account is in none of the policy''s included groups or users.' }
}

function Test-VcioSignInsWithinFence {
    <#
    .SYNOPSIS Did anything SUCCEED from outside the fenced ranges?
    .DESCRIPTION Finding 2, part two. The evidence a fence holds is about
    source IP, not about which policies the log lists:
      - success from inside the ranges  -> fine
      - success from outside            -> FAIL, the fence did not hold
      - failure from outside            -> desirable, reported not failed
      - success whose IP cannot be parsed or is absent -> UNVERIFIED. A success
        we cannot place inside the ranges is not evidence of compliance.
    No sign-ins at all -> UNVERIFIED. No data is not the same as no problem.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowNull()]$SignIns,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Cidrs
    )
    $all = @(@($SignIns) | Where-Object { $_ })
    $result = [pscustomobject]@{
        Verdict          = 'UNVERIFIED'
        Total            = $all.Count
        InsideSuccess    = 0
        OutsideSuccess   = @()
        OutsideBlocked   = 0
        UnplaceableSuccess = @()
        Reason           = ''
    }
    if (-not $all.Count) {
        $result.Reason = 'No sign-ins in the window — nothing proves the fence holds.'
        return $result
    }
    if (-not @($Cidrs).Count) {
        $result.Reason = 'The governing named location has no IP ranges, so "inside" is undefined. A fence with no ranges is not a fence.'
        return $result
    }

    foreach ($s in $all) {
        $ip = $null
        foreach ($probe in 'IpAddress','ipAddress') {
            if ((Test-VcioHasProperty $s $probe)) { $ip = [string]$s.$probe; break }
        }
        $code = $null
        if ((Test-VcioHasProperty $s 'Status') -and $s.Status) {
            foreach ($probe in 'ErrorCode','errorCode') {
                if ((Test-VcioHasProperty $s.Status $probe)) { $code = $s.Status.$probe; break }
            }
        }
        $succeeded = ($code -eq 0)
        $inside = Test-VcioIpInRanges -IpAddress $ip -Cidrs $Cidrs

        if ($succeeded) {
            if ($inside) { $result.InsideSuccess++ }
            elseif (-not (Test-VcioIsParsableIp -IpAddress $ip)) {
                $result.UnplaceableSuccess += ($(if ($ip) { $ip } else { '(no IP recorded)' }))
            } else {
                $result.OutsideSuccess += $ip
            }
        } else {
            if (-not $inside) { $result.OutsideBlocked++ }
        }
    }

    if (@($result.OutsideSuccess).Count -gt 0) {
        $result.Verdict = 'FAIL'
        $result.Reason = "$(@($result.OutsideSuccess).Count) successful sign-in(s) from outside the governing location: $((@($result.OutsideSuccess) | Select-Object -Unique -First 5) -join ', ')."
    } elseif (@($result.UnplaceableSuccess).Count -gt 0) {
        $result.Verdict = 'UNVERIFIED'
        $result.Reason = "$(@($result.UnplaceableSuccess).Count) successful sign-in(s) whose source IP could not be placed inside the ranges: $((@($result.UnplaceableSuccess) | Select-Object -Unique -First 5) -join ', '). A success we cannot place inside the fence is not evidence the fence held."
    } elseif ($result.InsideSuccess -gt 0) {
        $result.Verdict = 'PASS'
        $result.Reason = "$($result.InsideSuccess) successful sign-in(s), all from inside the fenced ranges; $($result.OutsideBlocked) blocked attempt(s) from outside (desirable, reported not failed)."
    } else {
        $result.Verdict = 'UNVERIFIED'
        $result.Reason = "No successful sign-in from inside the fenced ranges in the window ($($result.OutsideBlocked) blocked attempt(s) from outside). Nothing proves the account can still work through its fence."
    }
    $result
}

# The one device-filter string a standard policy may carry. Kept identical to
# build/generate.py's FILTER_COMPLIANT; validator rule C5 pins the repo side.
$script:VCIO_FILTER_COMPLIANT = 'device.isCompliant -eq True'

function Test-VcioCompliantDeviceExcludeFilter {
    <#
    .SYNOPSIS Does this policy carry EXACTLY the compliant-device exclude filter?
    .DESCRIPTION Finding 6A precondition 1. The whole notApplied acceptance
    rests on this being the framework's filter and nothing else, so matching
    the attribute NAME is not enough — `device.isCompliant -eq False` contains
    it and means the opposite, and an include-mode filter with the same rule
    inverts which devices the policy reaches.

    Required: Mode is 'exclude' AND the rule, after whitespace normalisation,
    equals FILTER_COMPLIANT. Include mode, -eq False, -ne, or any additional
    clause means the policy does NOT carry the filter, and notApplied on it
    never passes.

    Comparison is case-insensitive after whitespace collapse. Every case the
    brief names — include mode, False, -ne, extra clauses — differs by more
    than casing, so this rejects all of them while not failing a tenant where
    Graph echoed the rule with different capitalisation.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowNull()]$DeviceFilter)

    if (-not $DeviceFilter) { return $false }
    $mode = $null; $rule = $null
    foreach ($probe in 'Mode','mode') {
        if ((Test-VcioHasProperty $DeviceFilter $probe)) { $mode = [string]$DeviceFilter.$probe; break }
    }
    foreach ($probe in 'Rule','rule') {
        if ((Test-VcioHasProperty $DeviceFilter $probe)) { $rule = [string]$DeviceFilter.$probe; break }
    }
    if ([string]::IsNullOrWhiteSpace($mode) -or [string]::IsNullOrWhiteSpace($rule)) { return $false }
    if ($mode.Trim() -ine 'exclude') { return $false }

    $normalised = ($rule -replace '\s+', ' ').Trim()
    return ($normalised -ieq $script:VCIO_FILTER_COMPLIANT)
}

function Test-VcioUserInStandardScope {
    <#
    .SYNOPSIS Is this removed user EFFECTIVELY in scope of all four standard policies?
    .DESCRIPTION Finding 6A precondition 3. Accepting notApplied as evidence of
    coverage assumes the policy would have reached the user at all. Checking
    SG-CA-Users membership and the exclusions is not enough to establish that:
    it never reads what each policy actually TARGETS. A policy whose
    includeGroups points at some other group reaches nobody in SG-CA-Users, and
    a user it does not reach returns notApplied on it for a reason that has
    nothing to do with their device.

    Inclusion is therefore evaluated per policy, explicitly:

      INCLUDED by P when any of
        - P.includeUsers contains 'All'
        - P.includeUsers contains the user's object id
        - P.includeGroups contains a group the user is a transitive member of
        - P.includeRoles contains a role the user holds ACTIVELY (active
          directory role assignments; PIM-eligible does not count, because an
          unactivated eligibility does not put the user in the policy's scope)

      IN SCOPE for P when INCLUDED and not excluded. The exclusion checks are
      unchanged: excludeUsers by object id, excludeGroups by TRANSITIVE
      membership, because an exclusion inherited through a nested group is
      still an exclusion.

    Effective standard scope requires being in scope for ALL FOUR.

    Two more outcomes, neither of which verifies:

      DEFECT  a policy with empty includeUsers, includeGroups AND includeRoles
              targets nobody at all.
      DRIFT   the user is effectively included, but the policy does not include
              SG-CA-Users. That group is the framework's contract; a tenant
              whose standard policies target something else has drifted, even
              where this particular user happens to be in the other group.
              Reported separately from OUT OF SCOPE because the remedy differs
              — one is a membership problem, the other is a policy problem.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$PrincipalId,
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowNull()][string[]]$TransitiveGroupIds,
        [Parameter(Mandatory)][string]$UsersGroupId,
        [Parameter(Mandatory)][AllowEmptyCollection()]$Policies,
        [AllowEmptyCollection()][AllowNull()][string[]]$ActiveRoleIds = @()
    )
    $groups = @(@($TransitiveGroupIds) | Where-Object { $_ })
    $roles  = @(@($ActiveRoleIds)      | Where-Object { $_ })

    # Policy objects may be partial. Collections come through
    # Get-VcioPropCollection (callers wrap in @(); a returned array unrolls),
    # and DisplayName through Get-VcioProp with a readable fallback so an
    # unnamed policy produces a message rather than an exception.
    function Get-Coll($Object, [string]$Name) { @(Get-VcioPropCollection $Object $Name) }

    function New-ScopeResult([string]$Status, [string]$Reason, [string]$PolicyName) {
        [pscustomobject]@{
            Status     = $Status
            InScope    = ($Status -eq 'InScope')
            Reason     = $Reason
            PolicyName = $PolicyName
        }
    }

    # ---- a policy that targets nobody is a defect, whoever the user is.
    foreach ($pol in @($Policies)) {
        $incU = @(Get-Coll $pol 'IncludeUsers')
        $incG = @(Get-Coll $pol 'IncludeGroups')
        $incR = @(Get-Coll $pol 'IncludeRoles')
        if (-not $incU.Count -and -not $incG.Count -and -not $incR.Count) {
            return New-ScopeResult 'Defect' `
                "$(Get-VcioPolicyName $pol) has empty includeUsers, includeGroups and includeRoles — it targets nobody, so nothing it returns is evidence of coverage." `
                (Get-VcioPolicyName $pol)
        }
    }

    # ---- the framework's contract on the user side.
    if ($UsersGroupId -notin $groups) {
        return New-ScopeResult 'OutOfScope' `
            'not a transitive member of SG-CA-Users — the standard policies key on that group, so they would not reach this user whatever their device state.' `
            ''
    }

    # ---- per policy: included, then not excluded. First miss is reported.
    foreach ($pol in @($Policies)) {
        $incU = @(Get-Coll $pol 'IncludeUsers')
        $incG = @(Get-Coll $pol 'IncludeGroups')
        $incR = @(Get-Coll $pol 'IncludeRoles')

        $byAll   = ('All' -in $incU)
        $byUser  = ($PrincipalId -in $incU)
        $groupHit = @($groups | Where-Object { $_ -in $incG })
        $roleHit  = @($roles  | Where-Object { $_ -in $incR })

        if (-not ($byAll -or $byUser -or $groupHit.Count -or $roleHit.Count)) {
            $why = @()
            if ($incG.Count) { $why += "includes group(s) $($incG -join ', '), of which the user is a member of none" }
            if ($incU.Count) { $why += "includes user(s) not matching this one" }
            if ($incR.Count) { $why += "includes role(s) $($incR -join ', '), none of which the user actively holds" }
            return New-ScopeResult 'OutOfScope' `
                "$(Get-VcioPolicyName $pol) $($why -join '; ') — the policy does not reach this user." `
                (Get-VcioPolicyName $pol)
        }

        $excUsers = @(Get-Coll $pol 'ExcludeUsers')
        if ($PrincipalId -in $excUsers) {
            return New-ScopeResult 'OutOfScope' "named directly in $(Get-VcioPolicyName $pol)'s excludeUsers." (Get-VcioPolicyName $pol)
        }
        $excGroups = @(Get-Coll $pol 'ExcludeGroups')
        $excHit = @($groups | Where-Object { $_ -in $excGroups })
        if ($excHit.Count) {
            return New-ScopeResult 'OutOfScope' `
                "a transitive member of group $($excHit[0]), which $(Get-VcioPolicyName $pol) excludes." (Get-VcioPolicyName $pol)
        }
    }

    # ---- the framework's contract on the policy side.
    foreach ($pol in @($Policies)) {
        $incU = @(Get-Coll $pol 'IncludeUsers')
        $incG = @(Get-Coll $pol 'IncludeGroups')
        if (('All' -in $incU) -or ($UsersGroupId -in $incG)) { continue }
        return New-ScopeResult 'Drift' `
            ("$(Get-VcioPolicyName $pol) does not include SG-CA-Users ($UsersGroupId); it targets $(if ($incG.Count) { "group(s) $($incG -join ', ')" } else { 'something else' }) instead. " +
             'The user is reached by it today, but the framework contract is that the standard policies target SG-CA-Users — this tenant has drifted and the exit cannot be verified against it.') `
            (Get-VcioPolicyName $pol)
    }

    New-ScopeResult 'InScope' 'in SG-CA-Users, included by all four standard policies, and excluded by none.' ''
}

function Get-VcioSignInClientCategory {
    <#
    .SYNOPSIS Map a sign-in's ClientAppUsed onto a CA clientAppTypes value.
    .DESCRIPTION The sign-in log records a display string; conditions are
    expressed in the enum. 'other' is the catch-all the CA enum uses for legacy
    protocols that are not Exchange ActiveSync.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowNull()][AllowEmptyString()]$SignIn)
    $used = $null
    foreach ($probe in 'ClientAppUsed','clientAppUsed') {
        if ($SignIn -and (Test-VcioHasProperty $SignIn $probe)) { $used = [string]$SignIn.$probe; break }
    }
    if ([string]::IsNullOrWhiteSpace($used)) { return 'unknown' }
    switch -Regex ($used) {
        '^\s*browser\s*$'                      { return 'browser' }
        'mobile apps and desktop clients'       { return 'mobileAppsAndDesktopClients' }
        'exchange activesync'                   { return 'exchangeActiveSync' }
        default                                 { return 'other' }
    }
}

function Get-VcioSignInPlatform {
    <#.SYNOPSIS Map DeviceDetail.OperatingSystem onto a CA platform value.#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowNull()]$SignIn)
    $os = $null
    if ($SignIn -and (Test-VcioHasProperty $SignIn 'DeviceDetail') -and $SignIn.DeviceDetail) {
        foreach ($probe in 'OperatingSystem','operatingSystem') {
            if ((Test-VcioHasProperty $SignIn.DeviceDetail $probe)) { $os = [string]$SignIn.DeviceDetail.$probe; break }
        }
    }
    if ([string]::IsNullOrWhiteSpace($os)) { return 'unknown' }
    switch -Regex ($os) {
        'windows\s*phone'   { return 'windowsPhone' }
        'windows'           { return 'windows' }
        'ios|iphone|ipad'   { return 'iOS' }
        'android'           { return 'android' }
        'mac\s*os|macos'    { return 'macOS' }
        'linux|ubuntu|rhel' { return 'linux' }
        default             { return 'unknown' }
    }
}

function Test-VcioStandardCoverage {
    <#
    .SYNOPSIS Is a removed user demonstrably back under the standard policies?
    .DESCRIPTION Finding 6, second pass. The earlier rule — "each of the four
    shows an enforced result on some sign-in" — cannot be right, because
    notApplied is the CORRECT outcome for a compliant device on CA204, CA300
    and CA301: those three carry the compliant-device exclude filter, so a
    compliant device is deliberately filtered out of them. "Not notApplied"
    can therefore never be the rule. The rule has to say when notApplied is
    legitimate, and the sign-in log carries the fact that decides it —
    DeviceDetail.IsCompliant.

    So: per sign-in, per policy.

      MARGIN      Only sign-ins at or after RemovedAt + PropagationMinutes are
                  considered. Group membership changes are not instantaneous,
                  and a sign-in in that window may have been evaluated against
                  the old membership. Default 30 minutes.

      MATCH       A policy matches a sign-in when the sign-in's client app
                  category is in the policy's clientAppTypes AND its platform
                  is in the policy's includePlatforms. CA200 and CA301 are
                  Windows-only; CA204 and CA300 are any platform. Non-matching
                  pairs are skipped — a browser sign-in says nothing about
                  CA200, which only covers desktop clients.

      PASS        success or failure — the policy was enforced and reached a
                  verdict.
                  notApplied ONLY when the policy carries the compliant-device
                  exclude filter and DeviceDetail.IsCompliant is true. CA200
                  has no filter, so notApplied on CA200 never passes: it means
                  the policy did not reach the user at all.
                  Anything else fails, including a policy that matched but is
                  absent from the sign-in's applied list — absence is not
                  evidence of coverage.

      DEFECT      Any reportOnly* result fails the user AND is reported as a
                  configuration defect. Phase 1 already required all four
                  standard policies to be 'enabled'; a report-only result means
                  one was changed underneath the exit, which is exactly the
                  state this procedure must not finish in.

    VERIFIED when at least one considered sign-in matched at least one policy
    and every matching pair passed.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowNull()]$SignIns,
        [Parameter(Mandatory)][AllowEmptyCollection()]$Policies,
        [Parameter(Mandatory)][datetime]$RemovedAt,
        [ValidateRange(0,1440)][int]$PropagationMinutes = 30
    )
    $cutoff    = $RemovedAt.ToUniversalTime().AddMinutes($PropagationMinutes)
    $failures  = New-Object System.Collections.Generic.List[string]
    $defects   = New-Object System.Collections.Generic.List[string]
    $considered = 0
    $ignored    = 0
    $matched    = 0
    $reportOnly = @('reportonlysuccess','reportonlyfailure','reportonlynotapplied','reportonlyinterrupted')

    foreach ($s in @(@($SignIns) | Where-Object { $_ })) {
        $created = $null
        foreach ($probe in 'CreatedDateTime','createdDateTime') {
            if ((Test-VcioHasProperty $s $probe)) { $created = $s.$probe; break }
        }
        if ($null -eq $created) { continue }
        $when = if ($created -is [datetime]) { $created } else {
            [datetime]::Parse([string]$created, $null,
                [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal) }
        if ($when.ToUniversalTime() -lt $cutoff) { $ignored++; continue }
        $considered++

        $category = Get-VcioSignInClientCategory -SignIn $s
        $platform = Get-VcioSignInPlatform -SignIn $s
        $isCompliant = $false
        if ((Test-VcioHasProperty $s 'DeviceDetail') -and $s.DeviceDetail) {
            foreach ($probe in 'IsCompliant','isCompliant') {
                if ((Test-VcioHasProperty $s.DeviceDetail $probe)) { $isCompliant = [bool]$s.DeviceDetail.$probe; break }
            }
        }
        $applied = $null
        foreach ($probe in 'AppliedConditionalAccessPolicies','appliedConditionalAccessPolicies') {
            if ((Test-VcioHasProperty $s $probe)) { $applied = $s.$probe; break }
        }
        $stamp = $when.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

        foreach ($pol in @($Policies)) {
            $types = @(Get-VcioPropCollection $pol 'ClientAppTypes')
            $plats = @(Get-VcioPropCollection $pol 'IncludePlatforms')
            $clientMatch   = (-not $types.Count) -or ('all' -in $types) -or ($category -in $types)
            $platformMatch = (-not $plats.Count) -or ('all' -in $plats) -or ($platform -in $plats)
            if (-not ($clientMatch -and $platformMatch)) { continue }
            $matched++

            $entry = @(@($applied) | Where-Object { $_ -and (
                ((Test-VcioHasProperty $_ 'Id') -and [string]$_.Id -eq [string](Get-VcioProp $pol 'Id')) -or
                ((Test-VcioHasProperty $_ 'id') -and [string]$_.id -eq [string](Get-VcioProp $pol 'Id'))) }) | Select-Object -First 1
            if (-not $entry) {
                $failures.Add("$stamp $(Get-VcioPolicyName $pol) matched this sign-in ($category/$platform) but is absent from its applied-policies list — the policy did not evaluate for this user.")
                continue
            }
            $res = $null
            foreach ($probe in 'Result','result') {
                if ((Test-VcioHasProperty $entry $probe)) { $res = [string]$entry.$probe; break }
            }
            $r = if ($res) { $res.ToLowerInvariant() } else { '' }

            if ($r -in @('success','failure')) { continue }
            if ($r -in $reportOnly) {
                $defects.Add("$(Get-VcioPolicyName $pol) returned '$res' at $stamp — it is not enforcing. Phase 1 required all four standard policies to be 'enabled'; one has changed underneath the exit.")
                $failures.Add("$stamp $(Get-VcioPolicyName $pol) result '$res' is report-only, not enforced.")
                continue
            }
            if ($r -eq 'notapplied') {
                if ((Get-VcioProp $pol 'HasCompliantDeviceFilter') -and $isCompliant) {
                    # Correct and expected: the compliant-device exclude filter
                    # took this device out of scope. That IS coverage working.
                    continue
                }
                if (Get-VcioProp $pol 'HasCompliantDeviceFilter') {
                    $failures.Add("$stamp $(Get-VcioPolicyName $pol) returned notApplied on a device that is not compliant — the exclude filter does not explain it.")
                } else {
                    $failures.Add("$stamp $(Get-VcioPolicyName $pol) returned notApplied and carries no compliant-device filter — the policy did not reach this user.")
                }
                continue
            }
            $failures.Add("$stamp $(Get-VcioPolicyName $pol) returned an unrecognised result '$res'.")
        }
    }

    $verified = ($considered -gt 0 -and $matched -gt 0 -and $failures.Count -eq 0)
    [pscustomobject]@{
        Verified             = $verified
        Failures             = @($failures)
        ConfigurationDefects = @($defects)
        SignInsConsidered    = $considered
        SignInsIgnoredInMargin = $ignored
        MatchingPairs        = $matched
        PropagationMinutes   = $PropagationMinutes
    }
}

# ============================================================ 2026.12.1 prerequisites
# Section D of the 2026.12.1 work order. Each function takes what Graph (or
# the manifest) returned and gives a verdict; the prereqs script does the
# reads and prints. Every one is fail-safe: an absent or partial object is a
# FAIL with a reason, never a pass, because "we could not see the setting" is
# not "the setting is right". Sources are named in each function.

function New-VcioVerdict([string]$Verdict, [string]$Reason) {
    [pscustomobject]@{ Verdict = $Verdict; Reason = $Reason }
}

function Test-VcioBaselineScopeAttestation {
    <#
    .SYNOPSIS Is baseline scope enforcement confirmed, and is every resource exclusion justified?
    .DESCRIPTION Learn: All resources policies with a resource exclusion now
    evaluate baseline-scope sign-ins (rollout from 15 June 2026) unless the
    tenant opted out in the Baseline scopes settings
    (https://learn.microsoft.com/entra/identity/conditional-access/concept-enforcement-resource-exclusions).
    Graph publishes no read of that setting, so the setting itself is a
    MANUAL check recorded in manifest.baselineScopes. Graph does publish the
    query for the affected policies; the caller runs it and passes the result
    as -AffectedPolicies, and every (policy, excluded app) pair it returns must
    carry a written justification in the manifest.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]$Attestation,
        [AllowNull()][AllowEmptyCollection()]$AffectedPolicies
    )
    if ($null -eq $Attestation -or -not (Test-VcioHasProperty $Attestation 'setting')) {
        return New-VcioVerdict 'FAIL' 'No manifest.baselineScopes record. Graph exposes no read of the Baseline scopes setting, so this is a manual check: open https://aka.ms/BaselineScopesSettingsUX, record what it shows in manifest.baselineScopes (setting, verifiedDate, verifiedBy), and justify every resource exclusion.'
    }
    $setting = [string](Get-VcioProp $Attestation 'setting')
    $date    = [string](Get-VcioProp $Attestation 'verifiedDate')
    if ([string]::IsNullOrWhiteSpace($date)) {
        return New-VcioVerdict 'FAIL' 'manifest.baselineScopes has no verifiedDate. An undated attestation is not evidence.'
    }
    switch ($setting) {
        'enforced'   { }
        'customized' {
            if ([string]::IsNullOrWhiteSpace([string](Get-VcioProp $Attestation 'customizationReason'))) {
                return New-VcioVerdict 'FAIL' 'Baseline scopes are set to Customize behavior, which retains the legacy bypass for some policies, and manifest.baselineScopes.customizationReason is empty. Record which policies keep the legacy behaviour and why.'
            }
        }
        'disabled' {
            return New-VcioVerdict 'FAIL' 'Baseline scope enforcement is DISABLED. Every All resources policy with an exclusion (CA101, CA200, CA201, CA401, CA200-TRANSITION) lets baseline-scope sign-ins through unevaluated. Enable enforcement before enforcing those policies.'
        }
        default {
            return New-VcioVerdict 'FAIL' "manifest.baselineScopes.setting is '$setting'; expected enforced, customized or disabled."
        }
    }

    $justified = @{}
    foreach ($j in @(Get-VcioPropCollection $Attestation 'justifications')) {
        $key = '{0}|{1}' -f [string](Get-VcioProp $j 'policy'), [string](Get-VcioProp $j 'excludedApplication')
        if (-not [string]::IsNullOrWhiteSpace([string](Get-VcioProp $j 'reason'))) { $justified[$key] = $true }
    }
    $missing = @()
    $pairs = 0
    foreach ($p in @(@($AffectedPolicies) | Where-Object { $_ })) {
        $name = Get-VcioPolicyName $p
        foreach ($app in @(Get-VcioPropCollection $p 'ExcludeApplications')) {
            $pairs++
            if (-not $justified.ContainsKey("$name|$app")) { $missing += "$name excludes $app" }
        }
    }
    if ($missing.Count) {
        return New-VcioVerdict 'FAIL' ("Resource exclusions with no written justification in manifest.baselineScopes.justifications: " + ($missing -join '; '))
    }
    New-VcioVerdict 'PASS' "Baseline scopes '$setting', verified $date; $pairs resource exclusion(s) justified."
}

function Test-VcioIntuneNoPolicyCompliance {
    <#
    .SYNOPSIS Are devices with no compliance policy marked Not compliant?
    .DESCRIPTION Intune's "Mark devices with no compliance policy assigned as"
    defaults to Compliant; Learn says to set it to Not compliant when
    Conditional Access uses compliance
    (https://learn.microsoft.com/intune/device-security/compliance/overview#compliance-policy-settings).
    Graph: deviceManagementSettings.secureByDefault, "Device should be
    noncompliant when there is no compliance policy targeted when this is true"
    (https://learn.microsoft.com/graph/api/resources/intune-deviceconfig-devicemanagementsettings?view=graph-rest-1.0).
    If the read failed, a dated manual attestation is accepted in its place;
    without one the check FAILs.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]$Settings,
        [string]$ReadError,
        [AllowNull()]$Attestation
    )
    if ($null -ne $Settings -and (Test-VcioHasProperty $Settings 'secureByDefault')) {
        $v = Get-VcioProp $Settings 'secureByDefault'
        if ($v -eq $true) { return New-VcioVerdict 'PASS' 'secureByDefault is true: devices with no compliance policy are Not compliant.' }
        return New-VcioVerdict 'FAIL' "secureByDefault is '$v': devices with no compliance policy are treated as COMPLIANT, so they satisfy every require-compliant-device policy. Set Endpoint security > Device compliance > Compliance policy settings > Mark devices with no compliance policy assigned as: Not compliant."
    }
    $date  = [string](Get-VcioProp $Attestation 'verifiedDate')
    $value = [string](Get-VcioProp $Attestation 'value')
    if (-not [string]::IsNullOrWhiteSpace($date) -and $value -eq 'NotCompliant') {
        return New-VcioVerdict 'PASS' "Graph read unavailable ($ReadError); MANUAL attestation dated $date records Not compliant."
    }
    $why = if ($ReadError) { $ReadError } else { 'the response carried no secureByDefault' }
    New-VcioVerdict 'FAIL' "Could not read the Intune compliance policy settings ($why). Unreadable is not passable: check the setting in the Intune admin center and record it in manifest.manualChecks.intuneNoPolicyNotCompliant (value NotCompliant, verifiedDate)."
}

function Test-VcioDeviceRegistrationMfaSetting {
    <#
    .SYNOPSIS Is the tenant-wide "Require MFA to register or join devices" set to No?
    .DESCRIPTION Learn: with a Register or join devices Conditional Access
    policy (CA003), this device setting must be No, "Otherwise, Conditional
    Access policies with this user action aren't properly enforced"
    (https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-device-registration).
    Graph beta deviceRegistrationPolicy.multiFactorAuthConfiguration:
    notRequired | required
    (https://learn.microsoft.com/graph/api/resources/deviceregistrationpolicy?view=graph-rest-beta).
    #>
    [CmdletBinding()]
    param([AllowNull()]$Policy)
    $v = [string](Get-VcioProp $Policy 'multiFactorAuthConfiguration')
    switch ($v) {
        'notRequired' { New-VcioVerdict 'PASS' 'Device setting "Require MFA to register or join devices" is No; CA003 is the single control.' }
        'required'    { New-VcioVerdict 'FAIL' 'Device setting "Require MFA to register or join devices" is Yes. Learn: CA003 is not properly enforced until it is No. Entra ID > Devices > Device settings.' }
        default       { New-VcioVerdict 'FAIL' "Device registration policy carries no readable multiFactorAuthConfiguration ('$v'). Unreadable is not passable." }
    }
}

function Test-VcioDeviceJoinScope {
    <#
    .SYNOPSIS Who may Microsoft Entra join devices?
    .DESCRIPTION Huntress (3 Dec 2026) recorded 468 rogue device registrations
    in November through device code phishing, and recommends limiting who can
    register devices and how many. "All users may join" is the default; it is
    a FAIL unless the tenant records the decision to keep it
    (manifest.deviceSettings.joinAllUsersDecision). Graph beta
    deviceRegistrationPolicy.azureADJoin.allowedToJoin, typed
    all / enumerated / noDeviceRegistrationMembership
    (https://learn.microsoft.com/graph/api/resources/azureadjoinpolicy?view=graph-rest-beta).
    Registration (azureADRegistration) is reported, not gated: Learn's own
    example shows it as not admin-configurable.
    #>
    [CmdletBinding()]
    param([AllowNull()]$Policy, [string]$Decision)
    $join = Get-VcioProp $Policy 'azureADJoin'
    $allowed = Get-VcioProp $join 'allowedToJoin'
    $type = [string](Get-VcioProp $allowed '@odata.type')
    $reg = Get-VcioProp $Policy 'azureADRegistration'
    $regType = [string](Get-VcioProp (Get-VcioProp $reg 'allowedToRegister') '@odata.type')
    $regNote = if ($regType) { " Registration: $($regType -replace '^#microsoft\.graph\.','')." } else { '' }
    if ($type -like '*noDeviceRegistrationMembership') {
        return New-VcioVerdict 'PASS' "Nobody may Entra join devices.$regNote"
    }
    if ($type -like '*enumeratedDeviceRegistrationMembership') {
        $u = @(Get-VcioPropCollection $allowed 'users').Count
        $g = @(Get-VcioPropCollection $allowed 'groups').Count
        return New-VcioVerdict 'PASS' "Entra join restricted to $u user(s) and $g group(s).$regNote"
    }
    if ($type -like '*allDeviceRegistrationMembership') {
        if (-not [string]::IsNullOrWhiteSpace($Decision)) {
            return New-VcioVerdict 'PASS' "All users may Entra join devices, by recorded decision: $Decision.$regNote"
        }
        return New-VcioVerdict 'FAIL' "All users may Entra join devices, and no decision is recorded in manifest.deviceSettings.joinAllUsersDecision. Restrict it to the enrolment staff or Autopilot group, or record why not.$regNote"
    }
    New-VcioVerdict 'FAIL' "Device registration policy carries no readable azureADJoin.allowedToJoin ('$type'). Unreadable is not passable."
}

function Test-VcioDeviceQuota {
    <#
    .SYNOPSIS Is the per-user device quota at or below the tenant's maximum?
    .DESCRIPTION Graph beta deviceRegistrationPolicy.userDeviceQuota, default
    50 (https://learn.microsoft.com/graph/api/resources/deviceregistrationpolicy?view=graph-rest-beta).
    The framework default maximum is 10 (manifest.deviceSettings.maxUserDeviceQuota
    overrides it). A rogue registration needs one free slot.
    #>
    [CmdletBinding()]
    param([AllowNull()]$Policy, [int]$MaxQuota = 10)
    $raw = Get-VcioProp $Policy 'userDeviceQuota'
    $q = 0
    if ($null -eq $raw -or -not [int]::TryParse([string]$raw, [ref]$q)) {
        return New-VcioVerdict 'FAIL' "Device registration policy carries no readable userDeviceQuota ('$raw'). Unreadable is not passable."
    }
    if ($q -le $MaxQuota) { return New-VcioVerdict 'PASS' "Maximum devices per user is $q (limit $MaxQuota)." }
    New-VcioVerdict 'FAIL' "Maximum devices per user is $q, above the limit of $MaxQuota. Entra ID > Devices > Device settings > Maximum number of devices per user."
}

Export-ModuleMember -Function Test-VcioHasProperty, Get-VcioProp, Get-VcioPropCollection, Get-VcioPolicyName, ConvertTo-VcioCidr, Test-VcioIpInRange, Test-VcioIpInRanges, Test-VcioIsParsableIp,
    Get-VcioNamedLocationRanges, Get-VcioGraphCollection, Invoke-VcioAzGraphQuery,
    Assert-VcioTenantContext, Resolve-VcioObjectId, Test-VcioPermanentRoleAssignment,
    Test-VcioPrincipalInPolicyScope, Test-VcioSignInsWithinFence, Test-VcioStandardCoverage,
    Get-VcioSignInClientCategory, Get-VcioSignInPlatform,
    Test-VcioCompliantDeviceExcludeFilter, Test-VcioUserInStandardScope,
    Test-VcioBaselineScopeAttestation, Test-VcioIntuneNoPolicyCompliance,
    Test-VcioDeviceRegistrationMfaSetting, Test-VcioDeviceJoinScope, Test-VcioDeviceQuota
