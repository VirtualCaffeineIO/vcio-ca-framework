# Microsoft-managed policies and agent-proposed policies

Two kinds of Conditional Access policy appear in a tenant without anyone on the deployment team creating them. Microsoft creates **Microsoft-managed policies** in eligible tenants, and Microsoft's Security Copilot agents (the **Conditional Access Optimization Agent** and, in preview since November 2026, the **Identity Risk Reduction Agent**) propose new policies in report-only. The framework has to say what happens to each, because an unowned policy is either a silent gap or a silent lockout.

**The rule: the framework is the authority.** Where a Microsoft-managed or agent-proposed policy duplicates a framework policy, the framework policy is authoritative and the other is set to report-only or Off, with the decision recorded. Where it covers something the framework does not, it is reviewed under the runbook's monthly report-only decision like any other policy: enable it (and own it), extend it with a date, or turn it Off. Nothing is left to auto-enable by default.

## What Microsoft-managed policies do

Source: [Learn: Microsoft-managed Conditional Access policies](https://learn.microsoft.com/entra/identity/conditional-access/managed-policies), read 2026-12-08.

* They are created **in Report-only**, and Microsoft **enables them no less than 30 days later** if they are left there, with notice by email and Message center two weeks before. "In some cases, policies might be enabled faster than 30 days."
* Administrators can exclude users and change the state, but **cannot rename or delete** them.
* As new users, groups or workloads become eligible, Microsoft adds them to scope automatically; admin-configured exclusions are always preserved.

Ten are documented today: Block all high risk agents from accessing all resources (Preview); Block legacy authentication; Block device code flow; Multifactor authentication for admins accessing Microsoft Admin portals; Multifactor authentication for all users; Multifactor authentication for per-user multifactor authentication users; Multifactor authentication and reauthentication for risky sign-ins; Block access for high-risk users; Require remediation for high-risk users; and Require phishing resistant authentication for admins (a Baseline security mode policy).

## What to do with each one

**1. Exclude break-glass in every one, separately.** A managed policy does not know about `SG-CA-BreakGlass`. Add the group as an exclusion to each managed policy the day it appears, before it can auto-enable. The exclusion is preserved by Microsoft's later scope updates.

**2. Decide the authoritative policy for each duplicate pair, and record it.**

| Microsoft-managed policy | Framework policy | Authoritative | Do with the managed policy |
|---|---|---|---|
| Block legacy authentication | CA000 | **CA000** | Off once CA000 is On (Ring 1). Until then, leaving it to enable is harmless and closes the same door |
| Block device code flow | CA001 | **CA001** | Off once CA001 is On. CA001 carries the framework's Teams Rooms and device exceptions in `SG-CA-Excl-CA001`; the managed policy does not |
| Multifactor authentication for all users | CA002 | **CA002** | Off once CA002 is On. CA002 exempts the sync role and the fenced service accounts by design; the managed policy would challenge them |
| Multifactor authentication for per-user MFA users | CA002 | **CA002** | Off once CA002 is On and per-user MFA has been retired |
| Multifactor authentication for admins accessing Microsoft Admin portals | CA100, CA103 | **CA100 / CA103** | Off once CA100 and CA103 are On. Both are stronger (phishing-resistant strength; CA103 adds a compliant device) |
| Require phishing resistant authentication for admins | CA100 | **CA100** | Off once CA100 is On. CA100 targets the framework's 45 roles plus `SG-CA-Privileged` |
| Multifactor authentication and reauthentication for risky sign-ins | CA702 (and CA701 at high) | **CA702 / CA701** | Off once CA701 and CA702 are On |
| Block access for high-risk users | CA700 | **CA700** | Off once CA700 is On |
| Require remediation for high-risk users | CA700 (high), CA703 (medium) | **CA700** at high risk | See the caveat below |
| Block all high risk agents from accessing all resources (Preview) | CA601 (Agent 365 overlay) | **CA601** where the overlay is imported | Off once CA601 is On. In a tenant without the overlay, the managed policy is the only agent-risk control: review it, do not just turn it Off |

Record each decision in the deployment manifest under `preexistingPolicies` (the same list the SwitchReadiness gate already reads), with the framework equivalent named.

**3. The remediation caveat (CA700 and CA703 in report-only).** Learn: "Existing user risk policies in Report-only or Off state don't prevent this Microsoft-managed policy from being created." A P2 tenant soaking CA700 and CA703 in report-only during Ring 3 should therefore expect **Require remediation for high-risk users** to appear and to enable itself no less than 30 days later, which means a live risk policy the framework did not write is enforcing during the framework's observation period. It also creates a group, "Conditional Access: User Risk remediation", and populates it with eligible active users registered for MFA, up to the tenant's P2 licence count. Microsoft skips tenants that already have an **enabled** customer-managed user-risk policy, so the order matters: enabling CA700 (block at high user risk) before the managed policy appears prevents its creation. Once CA700 is On, "Block overrides all others" for the same users. Whether the commercial rollout of this managed policy has reached every tenant is unconfirmed (Message center MC1476122 had noted only education tenants as of 21 September 2026).

The trade the framework makes at high user risk, Block (CA700) rather than remediation, means a high-risk user is never self-remediated and an administrator must intervene. Learn now lists an attacker-added device case for the remediation flow (the device object is disabled). Whether that device handling still runs under a Block policy is not stated, and is a lab question (`Docs/test-plan.md`). Revisiting CA700 is backlog item 24, not part of this release.

## Agent-proposed policies

Microsoft's Security Copilot agents can propose Conditional Access changes. Learn's report-only page: "Where available, the Conditional Access Optimization Agent creates suggested policies in report-only mode" ([Learn: report-only](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-report-only#compare-and-validate-policies-before-enforcement)). Microsoft's December 2026 Entra roundup adds the Identity Risk Reduction Agent (public preview), which also proposes Conditional Access changes in report-only.

**Which authority wins:** the framework. An agent's proposal is input to the monthly report-only decision, never a change in its own right. The rules:

1. **A proposal never enforces without a person.** Agent-created policies arrive report-only. Nobody turns one On outside the change-control path (export, change, validate, document).
2. **A proposal that duplicates a framework policy is turned Off** with a note naming the framework policy that already does it.
3. **A proposal that closes a real gap is re-expressed in the framework**, in `build/generate.py`, with its own number, exclusion group and break-glass exclusion, and the agent's copy is turned Off. The framework's structural rules (one exclusion group per policy, break-glass everywhere) do not apply to a policy the framework did not generate, so an agent's policy is not adopted as-is.
4. **A proposal that weakens a framework control** (an exclusion added to CA002, a grant relaxed) is rejected and recorded.

Agent-created policies are policies Microsoft products wrote with an agent identity. Those agents can only act where they were enabled and licensed; turning one off is a Security Copilot decision, covered in [Learn: Disable agent identities](https://learn.microsoft.com/entra/agent-id/disable-agent-identities).

## What the drift validator does with them

`Tools/Test-VcioCaBaseline.ps1` runs against a tenant export, which will contain policies the framework did not write. From 2026.12.1 it treats a policy whose name does not follow `CAnnn-VCIO-*` as follows:

| The policy is | Drift validator |
|---|---|
| Listed in the manifest's `preexistingPolicies` | INFO, not checked further (a mapped decision exists) |
| Report-only or Off, not listed | **WARN**: expected (Microsoft-managed and agent-proposed policies arrive report-only). It names the policy so the monthly review can decide it |
| Enabled, not listed | **FINDING**: an enforced policy nobody mapped to the framework. Map it in the manifest, or turn it off |

The WARN is the "expect them" part of the work order. Before 2026.12.1 every non-framework policy in an export was a finding, so a tenant with Microsoft-managed policies could not pass a drift run at all.
