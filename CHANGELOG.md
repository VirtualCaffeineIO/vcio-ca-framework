# Changelog

Date-based versioning: `YYYY.M.R` (year, month, release-in-month).

## 2026.12.1-rc1, 2026-12-08 (pre-release, lab evaluation only)

> **Lab evaluation only.** Built from Microsoft Learn and the Microsoft Graph reference as read on 2026-12-08. It passes CI (both validators, the instance fixture, the Pester suite), and it has **not** been imported into or tested against any tenant. **2026.7.1 remains the only tenant-validated release.** Every change below that needs a tenant test is marked **UNTESTED** and has an item in [Docs/test-plan.md](Docs/test-plan.md).

Implements the 2026-12-08 work order: every Priority 1 item (1 to 13) and Priority 2 items 15, 16, 19, 21, 22 and 23 of the 8 December 2026 delta review, which builds on the 24 November 2026 threat review. Out of scope and on the backlog: Priority 2 items 14 (workload identity template), 17 (CA101 Intune exclusions), 18 (browser residual), 20 (onboarding and recovery global exclusion), 24 (CA700 against risk remediation), and all of Priority 3.

### A. Agent policies move to an Agent 365 overlay (items 1, 2, 3, 12)

* **CA600, CA601, CA602 and CA704 move to `Config-Overlay-Agent365/`**, imported only where Microsoft 365 E7, or Microsoft Agent 365 with Entra ID P1 (or M365 E3), is licensed. CA601 and CA704 additionally need Entra ID P2 or M365 E5 for agent risk. The README's editions table and lines 21, 22 and 26 no longer present agents as P1 core or CA704 as plain P2.
* **Agent users are targeted with `users.includeUsers: ["AllAgentIdUsers"]`** (CA602, CA704), Microsoft's own Graph example. The 2026.9.1 `conditions.agents.includeAgentUsers` block is not in the Graph reference or in any Learn example and is removed. **UNTESTED** (test plan 5).
* **CA600 retargeted from All agent resources to All resources**, Microsoft's allow-only-approved recipe, and **ships disabled**: the approved-agent exclusion by custom security attribute has no published Graph form. Enabled without it, CA600 blocks every agent. **UNTESTED, placeholder** (test plan 3, 4).
* **CA602 ships disabled**: the Agent execution environments condition Learn requires ("agents running in cloud infrastructure are blocked with no path to compliance" without it) has no published Graph property. **UNTESTED, placeholder** (test plan 5).
* CA601 and CA704 ship report-only. **UNTESTED** (test plan 3).
* `Config-Overlay-Agent365/README.md`: the licence, exactly what Learn says CA600 and CA602 should do, that the shipped JSON is a placeholder pending a tenant export, the export steps, the agent boundary notes (Users-scoped policies never reach agent users; groups unsupported; on-behalf-of agents follow user policies; nothing under security defaults, at blueprint token acquisition, at the token exchange endpoint, or for API keys), the approved-agent inventory, and CA601 as authoritative over the Microsoft-managed high-risk-agent block.
* Validators, both: **C7** fails a group on an agent policy and AllAgentIdUsers mixed with human scope; **C8** fails an agent policy outside the Agent 365 overlay.

### B. CA703 requires risk remediation (item 5)

* **CA703 is now `CA703-VCIO-Risk-RequireRemediation-MediumUserRisk-MembersOnly`**: grant `riskRemediation` (Graph v1.0 enum, confirmed) AND the built-in Multifactor authentication strength, sign-in frequency every time, at medium user risk. Guests and external users (all six types) are excluded, because Learn says remediation is not supported for them. Replaces MFA AND password change, which a passwordless user cannot satisfy. The Graph value was confirmed, so the section A fallback was not needed and CA703 ships report-only. **UNTESTED** (test plan 7, 8).
* Validators, both: **C9** encodes Graph's stated constraints for `riskRemediation` and `passwordChange`.
* Upgrade: the new display name means the import creates a second policy; delete the old one ([Docs/upgrade.md](Docs/upgrade.md)).

### C. The privileged role list (item 4)

* **The Tier 0 criterion is written** in `build/generate.py` and the README: T1 Microsoft's PRIVILEGED label (adopted whole, readers included), T2 can change, bypass or roll back a framework control, T3 administers a workload or endpoint estate the framework protects or depends on. Every role records its basis.
* **45 roles, from 23.** All 35 PRIVILEGED roles in the live permissions reference (ms.date 2026-11-03, read 2026-12-08), so the 20 labelled roles that were outside are in; the 8 unlabelled roles already in stay under T2 or T3; **Windows Update Deployment Administrator** (T3) and **Authentication Policy Administrator** (T2) are added. IDs were taken from the page source, not typed. **UNTESTED**: import with 45 role targets, and the effect on holders of the added reader roles (test plan 14).
* **Rule A8b** (release validator, CI): the prereqs script's copy, `Compare-VcioPrivilegedScope.ps1`'s copy, and the `includeRoles` of CA100, CA101, CA102 and CA705 must equal `ADMIN_ROLE_TABLE`. This is the September decision that was never executed.

### D. Prerequisites and the prereqs script (items 7, 8, 9, 10)

* New checks in `Invoke-VcioCaPrereqs.ps1`, logic in `VcioCaCommon.psm1`:
  * `DeviceJoinScope` (gates Ring 1 on): Entra join restricted to a group or nobody, or a recorded decision. **UNTESTED** (test plan 16).
  * `DeviceQuota` (Ring 1 on): per-user device quota at or below 10 (manifest-overridable). **UNTESTED** (test plan 16).
  * `Ca003DeviceSetting` (Ring 2 on): "Require MFA to register or join devices" = No. **UNTESTED** (test plan 16).
  * `IntuneNoPolicyNotCompliant` (Ring 3 on): `secureByDefault` true; a refused read accepts a dated manual attestation. **UNTESTED** (test plan 17).
  * `BaselineScopeEnforcement` (Ring 3 on): Graph publishes no read of the setting, so it is a documented manual check in the manifest; Microsoft's Graph query lists every All resources policy with an exclusion and each excluded app needs a written justification. **UNTESTED** (test plan 18).
* Every unreadable setting is a FAIL with a reason. The StrictMode sweep and the fail-safe verdict assertions cover all five; 39 new Pester cases. New Graph scope: `Policy.Read.DeviceConfiguration`.
* Example manifest: `baselineScopes` (with a justification for every exclusion the framework ships), `deviceSettings`, `manualChecks`.
* Runbook: **rogue device response** (delete the device, revoke sessions, reset credentials, audit MFA methods), with Huntress's 3 December 2026 finding that a password reset alone does not remove the access. Implementation guide Phase B3 documents each prerequisite.

### E. Documentation (items 6, 11, 13, 21, 22, 23)

* **Report-only enforces nothing**, and compliant-device policies in report-only can prompt macOS, iOS and Android users for a certificate: README and runbook. Enforcement order with CA001 first.
* `Docs/managed-policies.md`: expect Microsoft-managed policies, exclude break-glass in each, the authoritative framework policy for each duplicate pair, and the caveat that report-only CA700 and CA703 do not prevent the managed remediation policy. Which authority wins when Microsoft's agents propose policy: the framework.
* **Drift validator** now WARNs on report-only or Off non-framework policies (Microsoft-managed and agent-proposed policies arrive that way), INFOs mapped ones, and fails only an enforced unmapped one. **UNTESTED** against a real export (test plan 19).
* `Docs/outside-conditional-access.md`: Users can create agent blueprints No; consent restriction, admin consent workflow, Users can register applications No; application management policies; CA500 and CA501 do nothing for app registrations.
* `Docs/authentication-methods.md`: SMS and voice dates as revised on 3 December 2026 (1 February 2027; 1 July 2027 for Global Administrators and external users; internal guests in February), internal guests, break-glass under mandatory MFA, the three CA301 blocked populations, compliance grace periods, the Intune Enrollment service principal.
* README line 82 aligned with `Docs/partner-access.md`: whether CA400, CA402 and CA103 reach a GDAP technician is decided by the Ring 2 and Ring 3 tests, not stated as fact. **UNTESTED** (test plan 6).

### F. CA705, CA004, transition filters (items 15, 16, 19)

* **CA705 moves to the P1 core** (Learn: token protection requires Entra ID P1), adds **Microsoft Teams Services** and **`SG-CA-Privileged`**, and excludes the four tenant-independent unsupported registration types by device filter. "Windows-only today" is corrected: token protection for native apps is GA on iOS, iPadOS and macOS too; the framework's Apple variant is backlog. **UNTESTED** (test plan 13).
* Validator rule **C5 changed deliberately**: the token protection exclusion filter is allowed on a token protection policy only, exactly that string, exclude mode.
* **CA004**: sign-in frequency every time; guests and external users excluded (Microsoft's template; a TAP does not work for guests). **UNTESTED** (test plan 9, 10, 11).
* **CA004-OPTIN**, the hardened opt-in template: outside trusted named locations, a compliant device to register security info. `--instance 004 <Name>`. The CI instance fixture builds and validates it. **UNTESTED** (test plan 12).
* **`ServerAd` → `ServerAD`** in `generate.py`, the README and the three Transition filters. **UNTESTED**: case sensitivity is a tenant question (test plan 15).

### G. Release

* `Docs/test-plan.md`: the first lab session in order (November question 9, then questions 4 to 6, the CA602 export, the GDAP Ring 3 cases), then every other untested item.
* `Docs/upgrade.md`: 2026.9.1 → 2026.12.1, not lab-validated.
* Version strings 2026.12.1. The README banner names 2026.12.1-rc1 and states 2026.7.1 is the only tenant-validated release.

### Known open questions

From the delta review's section (f), still unverified on 2026-12-08:

* Whether CA100 to CA103 and CA705 evaluate for a GDAP technician, and whether device or strength claims are satisfiable over GDAP.
* Baseline scope enforcement: the March versus 15 June 2026 start-date conflict on Learn, and completion of the rollout.
* Commercial rollout of the managed "Require remediation for high-risk users" policy (MC1476122 noted education tenants only as of 21 September 2026).
* The GA date of Require risk remediation (no preview label on the concept page; a sibling page still links a "-preview" anchor).
* Windows Hello and Platform SSO as standalone factors against authentication strength (the Message center item and the strengths page disagree; rollout ends late December 2026).
* Telephony provider status (Learn: private preview, two providers).
* Token protection on Apple platforms: GA in the platform table, "Apple (Preview)" in the device heading of the same page.
* Preview status of "All agent identities" and of agent risk across sibling pages.
* Workload Identities Premium licence quantity, and whether it is inside E7 or Agent 365.
* `ServerAd` case sensitivity; `windowsPhone` in the Graph platform enum; Authenticator delegated registration against a compliant device policy; approved client app retirement; the Intune Enrollment guidance conflict.
* SCuBA, CIS v7.0.0 and BOD 25-01 items; insurer and regulatory claims; CVE numbers, Stryker details, incident IDs and CISA AA26-237A in the November register.
* Role-targeted policies and PIM-eligible admins before activation (the framework covers them through `SG-CA-Privileged`).
* The Graph names for the agent execution environments condition and the custom-security-attribute exclusion of approved agents (now the reason CA600 and CA602 ship disabled).
* Whether CA003's MFA requirement stops a registration that redeems a device code token (test plan 1).
* Whether the attacker-added device remediation runs when a Block policy applies at the same risk level.
* How CA004 treats the forced passkey registration prompt after 1 February 2027 (test plan 11).
* How "all agent identities" treats Agent IDs created for discovered local agents, and what Conditional Access for assistive agents (preview) changes in targeting.
* Message Center items published 24 November to 3 December 2026 (coverage incomplete).

New with this release:

* Whether IntuneManagement updates a same-named policy in place on upgrade (CA705's folder move) or duplicates it (F2, never run).
* Whether 45 role targets per policy import and evaluate without a limit being hit.
* Whether `GET /v1.0/deviceManagement?$select=settings` is readable with the script's existing Intune scopes.
* Learn's token protection page writes `systemLabels -eq`; the filter reference lists only Contains/NotContains for that collection. The framework uses `-contains`.

The November review's twenty tenant questions, by status: questions 1 to 3, 4 to 6, 7, 8, 9, 12, 16 and 17 have items in the test plan for this release; questions 10, 11, 13, 14, 15, 18, 19 and 20 are carried in the test plan's last section, unchanged by this release.

## 2026.9.1-rc1 (pre-release, untested against a tenant)

> **Work in progress.** This is 2026.9.1 pre-release code. The policy redesign and tooling are complete and pass CI, but the live-tenant tests (device matrix, upgrade from 2026.7.1, agent policy enforcement, transition exit) have **NOT** been run. For lab evaluation only. Neither fresh customer deployments nor upgrades have been validated against a live tenant. The previous release is tag `2026.7.1`. Track lab status in [PR #1](https://github.com/VirtualCaffeineIO/vcio-ca-framework/pull/1).

## 2026.9.1 — 2026-09-11

Closes the findings from the third external review pass. **For lab evaluation only** until the live-tenant tests are recorded — the F2 upgrade result in [Docs/upgrade.md](Docs/upgrade.md), and F1/F3 alongside it. Neither fresh deployments nor upgrades have been validated against a live tenant.

### Closure map

Work-order section → the external review finding it closes.

| Work-order section | External finding |
|---|---|
| A1, C5 | **F2** — Company-or-compliant exemption |
| A2 | **F3** — CA202 vs APP filter |
| A3, B5, D1 | **F1** — Security Defaults migration (plus the device-code correction) |
| A4 | Sync-account correction |
| A5, D5 | CA403 service provider block (elevated to blocker) |
| A6 | **F5** — risk policies |
| A7, C3, F3 | **F8b** — CA601 inert |
| A8, E1 | **F7** — admin coverage |
| A9, C4 | **F8a** — CA801 redundant |
| A10, C2, E2 | Hybrid-transition consequence of **F2** |
| A11, A12, B3a, C6 | **F5** — per-system fencing |
| B1–B4 | **F6** — prereq PASS is not a gate |
| B4 (SPO/EXO), D3 | **F4** — AER unconfigured |
| C1 | 37 vs 38 count |
| D2 | CA003/CA004 not evaluated in report-only |
| D6 | WHfB/PSSO under CA004 since 2026-07-06 |
| F2, `Docs/upgrade.md` | Stable GUIDs do not establish upgrade |

**Not lab-validated.** 2026.7.1 shipped after a full import into a live tenant. This release has not had one: F1 (device matrix), F2 (upgrade) and F3 (CA601 targeting and enforcement) all need a lab tenant, and F2 additionally needs Windows PowerShell 5.1 for IntuneManagement. Only F4 — both validators clean against the tree — has been run. Nothing here should be read as tenant-verified.

### Policy changes

* **A1 — one device filter.** `FILTER_MANAGED_OR` and `FILTER_MANAGED_AND` are gone, replaced by `FILTER_COMPLIANT` = `device.isCompliant -eq True` on CA204, CA300, CA301 and CA802. Device ownership is not a security state: a corporate-owned device that has fallen out of compliance is not a managed device, and a filter that said otherwise was excusing exactly the devices worth catching. Both old constants are deleted so nothing can reference them again. Validator rule C5 pins the remaining string.
* **A2 — CA202 and CA803 grant on compliant device OR app protection**, with no device filter at all. The old exclude-filter removed enrolled-and-compliant devices from the policy's scope, which meant an enrolled device that *fell out of* compliance was reached by neither the compliance path nor the MAM path. Now: compliant device passes on compliance, unmanaged device passes on APP, and an enrolled non-compliant device is blocked unless some other effective APP assignment reaches it — the shipped filters do not, a customer-added one might, and F1 tests for it.
* **A3 — CA001 split into CA001 (device code flow) and CA007 (authentication transfer)**, each with its own exclusion group. Teams Rooms, IoT and console devices legitimately need device code flow and go in `SG-CA-Excl-CA001`; nothing legitimate needs authentication transfer, so `SG-CA-Excl-CA007` stays empty. Sharing one group handed every device-code exception a free auth-transfer bypass. CA007 joins Ring 2, not Ring 1.
* **A4 — CA002 exempts the Directory Synchronization Accounts role** (`d29b2b05-8046-44ba-8758-1e26182fcf32`, verified against Microsoft Learn before commit, not taken from memory). `users_block()` gained `excludeRoles` to support it. The Entra Connect sync account cannot do interactive MFA, and the previous workaround — parking it in `SG-CA-ServiceAccounts` — put it behind a fence carrying the application servers' egress rather than the Connect server's. It is never a member of that group. Optional fencing for it is a dedicated `CA500-VCIO-ServiceAccounts-IPFence-DirSync` instance on `SG-CA-SA-DirSync`.
* **A5 — CA403 excludes service providers.** Blocking a GDAP partner technician from the admin portals breaks the engagement and pushes the customer toward a standing local admin account for the partner, which is worse than a governed GDAP relationship. Service providers remain governed by CA400, CA402, CA103 and their home tenant. New [Docs/partner-access.md](Docs/partner-access.md) carries the reasoning, the Ring 2 and Ring 3 tests, and the fallbacks — written down, not chosen.
* **A6 — CA700 and CA701 no longer exclude service accounts.** They are blocks, not interactive challenges: there is nothing for a non-interactive account to fail to complete, and a compromised service account is precisely what "high risk" means. The exclusion was protecting the attacker. CA702 and CA703 keep it, because they demand MFA and a password change.
* **A7 — CA601 gained an agent principal scope** (`clientApplications.includeAgentIdServicePrincipals: ["All"]`, exactly as CA600 has it). `agentIdRiskLevels` is a condition, not a scope; the policy had `includeUsers: ['None']` and no principals, which is the inert shape the validators exist to catch. Now enforced as rule C3.
* **A8 — new core group `SG-CA-Privileged`** (F7), included on CA100, CA101 and CA102 alongside the built-in roles. Role targeting is blind to custom directory roles, AU-scoped assignments and Azure RBAC entirely — an Owner at subscription scope is control-plane privilege that the 100s never saw. Ships empty; reconciled by the new E1 tool.
* **`ADMIN_ROLES` corrected against Microsoft Learn** (F7). Every template ID and name in the list was re-verified 2026-09-11 against the [Entra built-in roles permissions reference](https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference#all-roles). Three labels inherited from the 2026.6 community list were wrong:
  * `e93e3737-fa85-474a-aee4-7d3fb86510f3` was labelled "Entra ID Backup Administrator". Learn lists it as **Dragon Administrator**, a product admin role carrying no privileged label. It is not Tier 0 and has been **removed** — a phishing-resistant-MFA-plus-compliant-device scope is not where a product admin role belongs. No replacement was added; the list is 24 roles → **23**.
  * `b6a27b2b-f905-4b2e-81b5-0d90e0ef1fdb` was labelled "Windows 365 Administrator"; it is **Entra Backup Administrator**.
  * `11451d60-acb2-45eb-a7d6-43d0f0125c13` was labelled "Windows Update Deployment Administrator"; it is **Windows 365 Administrator**.
  The two corrected IDs were already in the list, so only the removal changes enforcement scope. CA100, CA101, CA102 and CA705 regenerated; no policy GUID moved. The list is duplicated in `Prereqs/Invoke-VcioCaPrereqs.ps1` and `Tools/Compare-VcioPrivilegedScope.ps1`, and both copies were corrected in step.
* **A9 — CA801 is now the Tier 0 posture** (compliant device **AND** phishing-resistant MFA). The old Step-Up posture (compliant device *or* MFA) enforced nothing new for anyone inside CA002's MFA scope — MFA alone already satisfied it — so the slot is reused for the posture that was actually missing. Reusing it is deliberate; **retiring an old instance is a documented step, not a rename** ([Docs/upgrade.md](Docs/upgrade.md)). Redundancy of this shape is now caught by rule C4.
* **A10 — the transition set.** New core group `SG-CA-Transition-Hybrid`, plus CA204-T, CA300-T and CA301-T alongside the existing CA200-T, all targeting that group with a filter that also admits hybrid-joined devices. Standard CA200, CA204, CA300 and CA301 now exclude it, so exactly one of each pair reaches a given user. Emptying the group is the exit. The exit **date** is not in the policy JSON: Graph documents `conditionalAccessPolicy.description` as "Not used" and nothing proves a value there survives an IntuneManagement round trip, so it lives in the deployment manifest and is enforced by rule C2 plus the E2 script against an operator deadline. Honest description: expiry *monitoring* with a shipped exit script, or a licensed access review with auto-remove — not an expiry the platform enforces.
* **A11 — service-account fencing has two modes, one per tenant.** Shared (default) is the existing CA500/CA501 on the shared group and location. Per-System adds CA500/CA501 SYSTEMNAME templates, one instance pair per system on its own `SG-CA-SA-<SYSTEM>` group and `VCIO-NL-SA-<SYSTEM>` location. In Per-System the shared CA500 and CA501 are set to **disabled**, not report-only — report-only still evaluates and would impose the shared location on a per-system account. The mode is declared in the manifest and both the gate (B3a) and the drift validator (C6) read it.
* **A12 — new `Deploy/manifest.example.json`.** Tenant ID, framework version, fencing mode, tenant object IDs for every group / named location / policy as created at import, the transition exit date and IDs, per-account CA501 owner and deadline, the expected Azure management-group and subscription inventory, and the partner tenant IDs. Real manifests live in `Deploy/<customer>/`, which is gitignored. Every tool in `Tools/` takes `-Manifest`.

### Gates

* **B1 — `-PreImport` is replaced by `-Gate <PreImport|SwitchReadiness|PostSwitch|Ring1|Ring2|Ring3|Ring4>`.** Each gate carries a fixed list of checks that are FAIL at that gate; the script exits non-zero on any of them. Checks outside the list still run and print, as INFO. **WARN never appears in a gate's list** — if something matters at a gate it is a FAIL there, and if it does not, it does not get to half-block the run. This removes the judgement call that "re-run and see if it looks OK" used to require.
* **B2 — the Ring 1 gate** now fails on: security defaults enabled; service-account coverage (B3a); fewer than two break-glass accounts, or any that is synced or disabled; a break-glass account whose Global Administrator assignment is **PIM-eligible rather than permanent** — checked through role management, because `Get-MgDirectoryRoleMember` cannot tell a standing assignment from an active activation, and an eligible-only break-glass account has to activate through the very sign-in path that is broken when you need it; any break-glass account without a FIDO2 credential; any enabled member user with no usable MFA method who is not a recorded worksheet exception; and any Directory Synchronization Accounts holder sitting in `SG-CA-ServiceAccounts`.
* **B3a — service-account coverage**, checked at SwitchReadiness, Ring 1 and every later gate. Structure per declared mode, then **evidence**: over the last 30 days of sign-ins the governing CA500 must appear in the account's applied-policies list (proving the fence reaches it, not merely that it exists), and nothing may succeed from outside the governing location. A blocked attempt from outside is desirable and is reported, not failed. An account with **no sign-ins in the window is UNVERIFIED**, reported by name, and the gate does not pass on UNVERIFIED — no data is not the same as no problem. An account in the CA002 exemption group with no enforced fence fails by name. A named location still holding an RFC 5737 documentation range is not a fence.
* **B3 — the Ring 3 gate** adds: every `ADMIN_ROLES` holder **and every `SG-CA-Privileged` member** has a phishing-resistant method registered, and E1's last run was clean — no uncovered privileged principal and no INCOMPLETE scope.
* **B4 — the Ring 4 gate** reads the App Protection **assignment collection**, not `isAssigned`, which only says something is assigned somewhere; it verifies an All Users assignment with no exclusion assignment that removes an `SG-CA-Users` member; it resolves the iOS/Android filter and compares its **rule text** against `app.deviceManagementType -eq "Unmanaged"` in include mode, because a filter renamed to look right is the failure worth catching; and it checks the targeted app list against the shipped JSON. SharePoint must return `AllowLimitedAccess`; every OWA mailbox policy any `SG-CA-Users` member is mapped to must be `ReadOnly` or `ReadOnlyPlusAttachmentsBlocked`, and a user on an unrestricted policy fails by name. A missing SPO or EXO module is a FAIL, not a skip — the gate cannot be assumed.
* **B5 — switching off Security Defaults is two gates**, because the readiness gate must pass while SD is still on. `SwitchReadiness` does not gate on SD and does gate on break-glass, registration readiness, B3a, CA000/CA001/CA002 being present and report-only, and every pre-existing enforced policy being mapped in the manifest. `PostSwitch` gates on SD off, those three enabled, a pilot sign-in showing CA002 applied with success in the last hour, and legacy-auth/device-code attempts showing CA000/CA001 failures — or none having occurred.

### Validators

* **C1** — the PowerShell validator globs `Transition/`, which the Python one already did.
* **C2** — transition lifecycle, drift validator, with the manifest. Fails when the group is non-empty after `exitDate`; when any transition policy is anything other than `enabled` while the group is non-empty, because the standard policies' exclusions are already live and only an enforced transition policy replaces them; and when one is left enabled over a long-empty group. Warns 30 days out. Membership it cannot read is UNVERIFIED and does not pass.
* **C3** — a policy with `includeUsers: ['None']` must have non-empty `agents.includeAgentUsers`, `clientApplications.includeAgentIdServicePrincipals`, or `clientApplications.includeServicePrincipals`. A non-null block with empty collections is still inert, and `agentIdRiskLevels` alone is not scope.
* **C4** — a `[compliantDevice, mfa]` OR-grant over a population inside CA002's scope is flagged REDUNDANT.
* **C5** — any device filter in a standard (non-`Transition/`) policy must equal `FILTER_COMPLIANT` exactly.
* **C6** — fencing mode, drift validator. Shared: shared CA500 enabled, no per-system instances except the permitted DirSync one, whose members must not be in `SG-CA-ServiceAccounts`. Per-System: shared CA500 and CA501 disabled, every `SG-CA-SA-*` group with an enabled CA500 instance.
* **Both validators now implement the same structural rule set**, plus required-identity presence per folder, the A10 transition pairing in both directions, the A9 instance-owns-its-exclusion-group rule, and MigrationTable completeness. **Neither gates on a policy count** — the tree count is printed for information only. A new CI workflow runs both against the repo on every change so they cannot disagree, and regenerates the tree to prove no JSON was hand-edited. Because the repo tree deliberately holds no template instances, CI also builds throwaway `CITEST` instances of CA801 and CA500 in a temp copy outside the repo, validates that copy, and then strips one instance's exclusion group to prove the A9 rule actually fires. Nothing reaches a tenant, and the rule is no longer only ever exercised by passing.

### Docs

* **D1** — new "Switching from Security Defaults" section in the implementation guide (Phase B2), covering the two-gate procedure, what the tenant loses if the gap is left open (legacy-auth block, device-code block, MFA), CA007 staying report-only into Ring 2, and the leave-On-then-report-only-then-delete sequence for tenants with existing enforced policies.
* **D2** — new runbook ring table. CA500 moves to Ring 1 with CA002; CA007 joins Ring 2; CA501 leaves the ring model for an owner and date in the worksheet; Ring 1 carries B3a; Rings 2 and 3 each add the GDAP partner sign-in test; Ring 4 adds the SPO/EXO checks. Plus: CA003 and CA004 are piloted rather than soaked, because report-only produces no data for user-action policies; and CA004 now gates WHfB and macOS PSSO registration, which a TAP satisfies.
* **D3** — new [Docs/app-enforced-restrictions.md](Docs/app-enforced-restrictions.md): the SharePoint tenant setting and its site-level override, the per-OWA-mailbox-policy Exchange setting and the absence of any organization-level switch, idle session timeout as the third consumer, a nine-row test matrix, and the boundary stated plainly — EXO and SPO only, Teams files by way of SPO, nothing else honours it.
* **D4** — new worksheet items: 6a (CA501 owner and deadline per account, or the recorded IP-fenced-without-allow-list decision), 6b (fencing mode), 14a (cross-tenant **inbound compliant-device trust** from the partner tenant, an organizational setting that is off by default), 15 (`SG-CA-Privileged` membership source), 16 (`SG-CA-Transition-Hybrid` membership and EXIT date). Item 13 gains a note on the OR-grant model for mobile. **Existing item numbers are immutable from this release onward** — completed customer worksheets reference them, so a new parameter takes a sub-letter under the item it extends or appends past the highest existing number, and never displaces one. The worksheet says so at the top of the table.
* **D5** — new [Docs/partner-access.md](Docs/partner-access.md).
* **D6** — onboarding.md records that CA004 gates WHfB and macOS Platform SSO registration, and that a TAP satisfies it.
* **D7** — README: version, policy index, the gate model, the transition edition, the new template shape and the `--instance` flow, and the pre-release notice.
* **D8** — this entry.
* Also new: [Docs/upgrade.md](Docs/upgrade.md), holding the CA801 retirement procedure and the F2 checklist that is not yet ticked.

### Second source-review pass (2026-09-18)

Seven findings against the scripts, all verified by reading the cited lines before changing anything. Regression tests in `Tests/VcioCa.Tests.ps1` (Pester, Graph and Az stubbed — no tenant needed), one Describe per finding, wired into CI.

* **1 — the Ring 3 privileged check had never run.** Its loop variable was `$pid`, the read-only automatic PID variable. Assigning it raises *"Cannot overwrite variable PID because it is read-only or constant"*, and with `$ErrorActionPreference = 'Stop'` that aborted the entire `-Gate Ring3` run. This was a functional break, not a naming nit. Renamed to `$principalId`; the regression test walks the AST of every shipped script and fails on any `foreach` that binds a read-only automatic.
* **2 — B3a's fence evidence was inverted.** CA500 blocks *outside* the fenced ranges, so a well-behaved service account signing in from inside its fence matches no condition and the policy logs as `notApplied`. The old check demanded a non-`notApplied` result as proof the fence applied — which only a *blocked* attempt produces — so it failed exactly the accounts that were behaving, and read every legitimate inside sign-in as an "outside success". Rebuilt in two halves: whether the fence **applies** is now structural (the account is in the governing CA500's `includeGroups` and not in its `excludeGroups`/`excludeUsers`, membership resolved **transitively** so a nested exclusion cannot read as fenced, policy `enabled`), and whether the fence **holds** is source IP compared against the governing named location's ranges, IPv4 and IPv6, with cross-family comparison refused. Any success from outside fails; a blocked attempt from outside is reported, not failed; a success whose IP cannot be placed inside the ranges is UNVERIFIED rather than a pass; no sign-ins in 30 days remains UNVERIFIED and still does not pass.
* **3 — every enumeration read one page.** `Search-AzGraph -First` caps at 1000, so the `-First 5000` call was erroring rather than truncating, and the Graph collections used `$top=999` without following `@odata.nextLink`. "The first 999 holders do not include anyone else" is not "nobody else holds this role". Both are paged to completion now and throw rather than return a partial set as complete. PIM eligibility also covers **management-group** scope, which was absent entirely — an Owner eligibility at a management group is inherited by every subscription beneath it and this tool could not see it.
* **4 — the PreImport gate contradicted the migration procedure.** It failed on Security Defaults being enabled, and the implementation guide told the operator to disable them and re-run two lines after telling them not to. Following that opened precisely the unprotected window the two-gate B5 procedure exists to close: Security Defaults off, VCIO policies still report-only. `SecurityDefaults` is removed from `PreImport` and gates `PostSwitch` only; the contradictory instruction is gone.
* **5 — break-glass Global Administrator evidence was weak and skippable.** Plain role assignments cannot distinguish a standing grant from an **activated** PIM eligibility, and an activated eligibility is worthless for break-glass — activation needs the very sign-in path that is broken when you need it. Evidence is now `roleAssignmentScheduleInstances` with `assignmentType` `Assigned` and no `endDateTime`, evaluated for **every** member individually. The old `if ($gaAssignments.Count)` wrapper meant an empty or unreadable result produced no check at all and the gate passed on no evidence; an empty set is now a FAIL for each member, never a skip.
* **6 — post-removal coverage accepted the wrong evidence.** The removal stamp was a date-only local value written once after the whole loop, so a partial run left members removed with nothing recording it, and a same-day sign-in from *before* the removal satisfied the filter. `removedAt` is now a precise UTC instant persisted **before** each removal, and the search is strictly after it. Evidence is an **enforced** result — `success` or `failure` — never `reportOnly*` (which proves evaluation, not enforcement) and never `notApplied`. *Reading note:* the four standard policies cannot co-occur on one sign-in (CA200 is `mobileAppsAndDesktopClients`; CA300/CA301 are `browser`, mutually exclusive on `clientAppTypes`), so the check is per policy — each of the four must show an enforced result on some post-removal sign-in. Requiring all four on a single sign-in would never be satisfiable and the exit would never complete.
* **7 — the tools trusted whatever tenant was cached.** Both now `Connect-MgGraph -TenantId` from the manifest and assert `(Get-MgContext).TenantId` matches, stopping before any read or write — including the run log, which was the first thing E2 wrote. Groups and policies resolve by the object IDs the manifest recorded at import; displayName is a fallback only, and is logged as one, because the shipped GUIDs are uuid5 build IDs that IntuneManagement remaps and a displayName lookup will match a policy someone renamed or duplicated.

**Finding 6, reopened and closed properly (2026-09-18).** Two defects remained.

* **6A — the verification rule was still wrong, for a sharper reason than the one first reported.** `notApplied` is the *correct* outcome for a compliant device on CA204, CA300 and CA301: those three carry the compliant-device exclude filter, so a compliant device is deliberately filtered out of them. "Not `notApplied`" can therefore never be the rule — and the earlier "each of the four shows an enforced result somewhere" would have held a compliant user permanently unverified. The rule has to say when `notApplied` is legitimate, and the sign-in log carries the fact that decides it: `DeviceDetail.IsCompliant`. Rebuilt per sign-in, per policy. Only sign-ins at or after `removedAt + PropagationMinutes` (default **30**, a parameter, documented) are considered, because a group membership change is not instantaneous and a sign-in inside that window may have been evaluated against the old membership. A policy **matches** a sign-in when the sign-in's client-app category is in its `clientAppTypes` and its platform is in its `includePlatforms` — CA200 and CA301 are Windows-only, CA204 and CA300 are any platform — and non-matching pairs are skipped, because a browser sign-in says nothing about CA200. A matching pair **passes** on `success` or `failure`; on `notApplied` only when the policy carries the compliant-device filter **and** the device is compliant; never on `notApplied` for CA200, which has no filter, so `notApplied` there means the policy did not reach the user. Any `reportOnly*` result fails the user **and** is reported as a configuration defect, because phase 1 already required all four to be `enabled` — a report-only result means one changed underneath the exit. A matching policy absent from the applied list fails too: absence is not evidence of coverage.
* **6B — the record-then-remove order created a skip.** `removedAt` was stamped *before* the API call, so a sign-in between the stamp and the actual removal counted as post-removal evidence. Worse, the id was recorded before the call and any recorded id was skipped on the next run, so a `Remove-MgGroupMemberByRef` that threw under `$ErrorActionPreference = 'Stop'` left the user in the group, marked as done, permanently — and `groupEmptiedDate` was then written from the roster without re-reading membership. Replaced with a state machine: each user is `pending` (with `attemptedAt`) written durably **before** the call; `removed` (with `removedAt`) written **after** it returns; `verified` once coverage is proven. Every run re-reads membership first — a `pending` user who is still a member is **retried**, and one who is no longer a member is reconciled to `removed` with a conservatively late timestamp. `groupEmptiedDate` is written only after a fresh `Get-MgGroupMember` returns zero members, never from the roster.

**Finding 6A, reopened and closed (2026-09-18).** The `notApplied` acceptance rested on three facts the code never established. Each is now a precondition evaluated at verification time from live tenant state, not inherited from phase 1 — which may have run days earlier against a tenant that has since drifted.

1. **Exact filter semantics.** `HasCompliantDeviceFilter` was a regex match on the attribute *name*, so `device.isCompliant -eq False` satisfied it and means the opposite, and an include-mode filter with the same rule inverts which devices the policy reaches. It now requires `DeviceFilter.Mode` to be `exclude` **and** the rule, after whitespace normalisation, to equal `FILTER_COMPLIANT` exactly. Include mode, `-eq False`, `-ne`, or any extra clause means the policy does not carry the filter and `notApplied` on it never passes. (Comparison is case-insensitive after collapsing whitespace: every case the rule must reject differs by more than capitalisation, so this stays strict without failing a tenant where Graph echoed the rule with different casing.)
2. **Policy state at verification time.** All four standard policies are re-read from Graph at the start of phase 3 and must be `enabled`. Any other state stops verification for **every** user with a configuration-defect message, and nothing is marked verified in that run. A `notApplied` result from a policy that is not enforcing proves nothing.
3. **Effective scope of the removed user.** Before any sign-in is read, the user must be a transitive member of `SG-CA-Users`, must not be named in `excludeUsers` of any of the four, and must not be a transitive member of any group in their `excludeGroups` — `SG-CA-BreakGlass`, the `SG-CA-Excl-CA2xx/3xx` groups, `SG-CA-Transition-Hybrid` itself, and anything a drifted tenant has added. A user out of scope is reported by name as **OUT OF SCOPE** and is never verified, however compliant the device. Without this, a user no policy covers would have been marked verified and the transition policies disabled out from under them.

Precondition 3 was extended again after a further pass: checking `SG-CA-Users` membership and the exclusions never read what each policy actually **targets**. A policy whose `includeGroups` points at some other group reaches nobody in `SG-CA-Users`, and a user it does not reach returns `notApplied` on it for a reason that has nothing to do with their device. Inclusion is now evaluated explicitly, per policy: `includeUsers` containing `All` or the user's object id, `includeGroups` intersecting the user's transitive membership, or `includeRoles` intersecting a role the user holds **actively** (active directory role assignments; a PIM-eligible but unactivated role does not put anyone in scope, and a role assignment landing on a group is resolved through the user's transitive groups). In scope for a policy means included **and** not excluded, and effective standard scope requires all four. Two further outcomes, neither of which verifies: a policy with empty `includeUsers`, `includeGroups` **and** `includeRoles` is a **DEFECT** because it targets nobody; and a policy that reaches the user without including `SG-CA-Users` is **DRIFT** — the group is the framework's contract, so a tenant targeting something else has drifted even where this particular user happens to be in the other group. DRIFT is reported separately from OUT OF SCOPE because the remedy differs: one is a membership problem, the other a policy problem.

The run log now states, per policy, whether the compliant-device exclude filter is present and therefore what `notApplied` means — a silent change there would otherwise be invisible.

**A latent bug the 6A positive case surfaced.** `$o.PSObject.Properties.Name -contains 'x'` throws under `Set-StrictMode -Version Latest` when `$o` has **zero** properties — and a manifest section written as `{}` deserialises to exactly that. It was in 38 places across the three tools. Replaced with `Test-VcioHasProperty`, which enumerates instead; a regression asserts no shipped script still uses the fragile form. (`Tools/Test-VcioCaBaseline.ps1` retains two, harmlessly: it does not set strict mode.)

Also found while testing 6B: the script is `ConfirmImpact='High'`, so an unattended run blocks on the first `ShouldProcess` prompt — a daily scheduled job would wait forever and look exactly like one with nothing to do. `-Confirm:$false` is now required and documented in the script help and the runbook.

New: `Tools/VcioCaCommon.psm1` holds the logic all three scripts share and that can be tested without a tenant — CIDR matching, paging, the tenant assertion, manifest object resolution, and the three evidence evaluations above. It deliberately does **not** carry a fourth copy of `ADMIN_ROLES`.

### Tools

* **E1 — `Tools/Compare-VcioPrivilegedScope.ps1`.** Enumerates Entra directory role assignments (active and PIM-eligible, built-in and custom, tenant- and AU-scoped, expanding group assignments) and Azure RBAC assignments (active and PIM-eligible, at management-group, subscription, resource-group and resource scope, via Resource Graph `authorizationresources` plus the eligibility API) for Owner, Contributor, User Access Administrator, RBAC Administrator, and every custom role carrying `Microsoft.Authorization/roleAssignments/write` or `*`. Diffs the union against `SG-CA-Privileged` plus the built-in role holders. Reports privileged-but-uncovered by name (FAIL), stale membership (WARN), and any expected scope it could not read or any live scope absent from the manifest (INCOMPLETE — the run is not clean, and B3 will not pass on it). Monthly, as the backstop to adding users at grant time.
* **E2 — `Tools/Invoke-VcioTransitionExit.ps1`.** Implements the transition exit in the only safe order: verify every member is in `SG-CA-Users` and that CA200/CA204/CA300/CA301 are enabled — any miss stops the run by name with the transition policies untouched — then export the roster and empty the group, then on later runs confirm a post-removal sign-in per removed user, and only then disable the transition policies. Elapsed time is never accepted as evidence; an unverified user leaves the policies enabled, which is safe over an empty group. Idempotent, `-WhatIf` supported. Schedule daily, or use a licensed access review with auto-remove.

### Contents

28 core policies, 6 overlay, 4 transition variants, 6 templates — 44 in the tree, counted, and gated on by neither validator. 23 built-in admin roles targeted by the 100s (down from 24). 35 core groups plus one template-scope placeholder. 3 named locations plus one template-scope placeholder. Same uuid5 namespace as 2026.7.1, so every unchanged policy kept its ID.

## 2026.7.1 — 2026-07-09 (initial release)

**Lab-validated:** full import via IntuneManagement into a live tenant — 27 core + 6 overlay policies, 32 groups (created by dependency resolution), 3 named locations, agent-condition policies (CA600–602, CA704) and token protection (CA705) accepted by Graph; structural canaries verified in the portal (CA103 AND-grant with phishing-resistant strength + compliant device; CA203 every-time sign-in frequency); prereqs post-import gate green.

### Contents
* 27 core policies (Entra ID P1), 6 overlay policies (P2), 4 per-app extension templates (Restricted / Step-Up / Fenced / MAM-Mobile), 1 hybrid transition variant.
* 32 groups — break-glass, users persona, service accounts, one exclusion group per policy — with governance requirements embedded in group descriptions.
* 3 named locations, all deployment parameters (RFC 5737 placeholder IPs match nothing real).
* Companion App Protection baseline (iOS, Android, Windows/Edge) aligned to Microsoft Data Protection Framework Level 2, plus iOS/Android unmanaged-device managed-app assignment filters (no Windows filter — managed-app filters do not exist for Windows; Windows MAM assigns unfiltered by MDM-coexistence design).
* Prereqs script (`-Fix`, stage auto-detection, Graph SDK self-install): security defaults, break-glass verification, Intune Enrollment SP, TAP enablement, assignment filters, and App Protection creation via Graph — including the Windows MAM type, which IntuneManagement cannot import.
* Release validators (Python + PowerShell): inert scopes, GUID wiring, exclusion-group reuse, break-glass exclusions, encoding, placeholder escapes.
* Docs: implementation guide (A–E walkthrough with expected outputs), deployment parameters worksheet, operating runbook (four-ring enablement), onboarding (TAP / Autopilot hierarchy).

### Field notes from lab validation
* IntuneManagement imports iOS/Android App Protection but not `windowsManagedAppProtection` — prereqs script creates it via Graph.
* Managed-app assignment filters exist for iOS/Android only; `windowsMobileApplicationManagement` filter creation is rejected by Graph.
* Groups are dependency objects in IntuneManagement — no "Groups" import row; created during CA import via Replace Dependency IDs.
* Embedded sign-in windows and passwordless-only admin accounts don't mix — registration interrupts must be cleared in a real browser first (documented in the implementation guide).
