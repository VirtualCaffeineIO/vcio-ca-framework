# Test plan: what has not been tested, and in what order to test it

**2026.12.1-rc1 has not been imported into, or evaluated in, any tenant.** Every change in it was built from Microsoft Learn and the Microsoft Graph reference as read on 2026-12-08, and passes CI (both validators, the instance fixture and the Pester suite, with Graph stubbed). CI proves the JSON is internally consistent and that the scripts' verdict logic is right for the inputs it was given. It proves nothing about how Entra evaluates the policies. 2026.7.1 remains the only tenant-validated release.

This document is the script for the first lab session. Each item has the question, why paper cannot answer it, how to run it, and where to record the result. Record every result in the **Result** line of its item, with the date and the tenant, and link the sign-in log or export that shows it. An item is closed only by a recorded observation; "it seemed fine" is not a result.

## Lab prerequisites

* A lab tenant with Entra ID P2 (or E5), Intune, and at least one Windows 11 device you can wipe. For items 3 to 5, Microsoft Agent 365 (or E7) as well; without it, item 3 is still runnable and the rest of the agent items wait.
* Windows PowerShell 5.1 with IntuneManagement, and PowerShell 7 with the Graph SDK, per the implementation guide.
* A GDAP relationship from a partner tenant you control, with one technician account holding a phishing-resistant method, for item 6.
* The framework imported per the implementation guide, everything report-only, CA600 and CA602 disabled.

## Session order (the first lab hour)

The order is the December delta review's: the item the November 2026 threat record makes most urgent first, then the agent items whose answers change what ships, then GDAP.

### 1. Does a device code token register a device under CA003? (November question 9)

**Question.** A device code phishing token already carries the victim's MFA claim. Does CA003 (MFA to register or join devices) stop a device registration made with it? With the tenant setting "Require MFA to register or join devices" at **Yes**, and at **No**?

**Why it matters.** Huntress recorded 468 rogue device registrations in November 2026 made exactly this way, each yielding a Primary Refresh Token. The framework's analysis is that CA003 as shipped does not stop it and that CA001 (block device code flow) is the stopping control; that is analysis, not observation.

**Run.** With CA001 **report-only** (so it does not block), CA003 **On**, and the device setting at No: obtain a device code token for a test user through the Microsoft Authentication Broker client ID, complete the device code sign-in with MFA, and attempt a device registration with the token (the public research tooling for this flow; a throwaway lab user only). Repeat with the device setting at Yes. Then set CA001 **On** and confirm the device code sign-in itself is blocked.

**Record.** For each run: did a device object appear, what does the sign-in log show for CA003 and CA001, and did the device receive a PRT. **Result:** NOT RUN.

### 2. Rogue device response, end to end

**Run.** Using the device from item 1 (or a deliberately registered second device), work the runbook's [rogue device response](runbook.md#rogue-device-response) and confirm that after step 1 (delete the device) and step 2 (revoke sessions) the device's PRT no longer obtains tokens, and that a password reset alone (run first, on a second device) does not. **Result:** NOT RUN.

### 3. What do the agent policies do in a tenant without the licence? (November question 6)

**Question.** In a tenant without Agent 365 or E7, does an imported agent policy evaluate, sit inert, or fail to import?

**Run.** Import `Config-Overlay-Agent365/` into a P2 tenant without the agent licence. Record whether all four import, their state, and whether CA601 or CA704 appear in any agent sign-in log entry. **Result:** NOT RUN.

### 4. What does CA600 block, and how is the approved-agent exclusion expressed in Graph? (November questions 4 and 5)

**Question.** 2026.12.1 retargets CA600 from All agent resources to All resources (Microsoft's allow-only-approved recipe), and ships it disabled because the custom-security-attribute exclusion has no published Graph form.

**Run.** In an Agent 365 tenant: (a) set CA600 to report-only and have an agent identity request a Microsoft Graph token; record the report-only result. (b) Following the [overlay README's export steps](../Config-Overlay-Agent365/README.md#turning-a-placeholder-into-a-real-policy-the-export-steps), create the AgentAttributes / AgentApprovalStatus attribute, assign IT_Approved to one agent, add the attribute exclusion in the portal, export the policy, and record the exact property and rule string. (c) Repeat (a) for the approved and an unapproved agent. (d) If a foreign multitenant blueprint is available, record whether an agent identity it spawns is blocked.

**Record.** The exported JSON for the exclusion, verbatim. That is what goes into `build/generate.py`. **Result:** NOT RUN.

### 5. The CA602 export: the Agent execution environments condition

**Run.** In the portal, add **Agent execution environments (Preview): Agent user sessions initiated from endpoints** to CA602, export it, and record the property name and value verbatim. If a Windows 365 Cloud PC for Agents is available, confirm a compliant agent user passes and a cloud-hosted agent user is not evaluated. Also confirm that `users.includeUsers: ["AllAgentIdUsers"]` (CA602, CA704) round-trips through export unchanged. **Result:** NOT RUN.

### 6. GDAP Ring 3 cases (November questions 1 to 3)

**Run.** The four cases in [partner-access.md](partner-access.md#ring-3--the-four-cases), plus: does CA402's session control apply to the GDAP session, and does any of CA100 to CA102 or CA705 show as applied or notApplied in the technician's sign-in? Record in the manifest's `partnerAccessTests.Ring3` and here. Until this is recorded, the README says CA400, CA402 and CA103 are written to reach partner technicians, not that they do. **Result:** NOT RUN.

## Every other untested change in 2026.12.1

Run these after the first hour, in any order. Each is marked UNTESTED in the CHANGELOG.

| # | Change | What to observe | Result |
|---|---|---|---|
| 7 | CA703 Require risk remediation (`riskRemediation` + MFA strength, guests excluded) | The portal accepts the imported policy and shows Require risk remediation with the authentication strength and sign-in frequency every time. A test user at medium user risk (use a risk simulation) with a password is taken through secure password change; a passwordless test user has sessions revoked and signs in again; a guest is not in scope (November question 16) | NOT RUN |
| 8 | CA703 and the Microsoft-managed remediation policy | In a P2 tenant with CA700 and CA703 report-only, does "Require remediation for high-risk users" appear, and when? With CA700 On, is it skipped? Does the attacker-added device handling run when CA700 blocks at the same risk level? | NOT RUN |
| 9 | CA004 with sign-in frequency every time, members only | WHfB provisioning in Autopilot OOBE and macOS Platform SSO registration with a single-use TAP still complete (November question 8); a guest is not prompted by CA004 | NOT RUN |
| 10 | CA004 and **passkey registration during account recovery** (public preview, November 2026) | With the preview enabled, does a user in account recovery meet CA004, and can they complete it? Record with the onboarding and recovery global exclusion off and on | NOT RUN |
| 11 | CA004 and the **forced passkey registration for SMS-only users after 1 February 2027** | An SMS-only test user (in the February group) signs in after the retirement date, or with the retirement simulated if Microsoft offers it: does CA004 evaluate the blocking passkey registration prompt, and can the user satisfy its MFA grant? Run before 1 February 2027 if Microsoft provides any way to trigger the flow early | NOT RUN |
| 12 | CA004-OPTIN (hardened) | Instantiate it. On a trusted named location a not-yet-compliant Autopilot device completes WHfB provisioning with a TAP; off the trusted location it is blocked; a compliant device off-network passes | NOT RUN |
| 13 | CA705 with Teams, `SG-CA-Privileged` and the device filter | Token protection binds for an admin on a compliant Windows device across Outlook, Teams and OneDrive; an Entra joined Cloud PC admin is excluded by the filter (no status 1003); a PIM-eligible admin in `SG-CA-Privileged` is in scope before activation; which device classes still hit 1003 (November question 17). Confirm `systemLabels -contains` matches (Learn's token protection page writes `-eq`) | NOT RUN |
| 14 | 45 role targets on CA100, CA101, CA102, CA705 | The policies import with all 45 roles; a holder of an added reader role (Security Reader) is prompted for phishing-resistant MFA and a compliant device as CA100 and CA101 intend | NOT RUN |
| 15 | `ServerAD` in the transition filters (November question 12) | A hybrid joined, non-compliant device of a member of `SG-CA-Transition-Hybrid` is excluded by the CA204-T, CA300-T and CA301-T filters. Then test `ServerAd` on a copy to learn whether case mattered | NOT RUN |
| 16 | Prereqs: device registration policy read | `/beta/policies/deviceRegistrationPolicy` returns `multiFactorAuthConfiguration`, `userDeviceQuota` and `azureADJoin.allowedToJoin` as the Graph reference documents, with the `Policy.Read.DeviceConfiguration` scope | NOT RUN |
| 17 | Prereqs: Intune compliance default read | `GET /v1.0/deviceManagement?$select=settings` returns `secureByDefault` with the script's existing Intune scopes; if refused, record the scope that works and the manual attestation path | NOT RUN |
| 18 | Prereqs: baseline scopes | The Baseline scopes settings page state after Microsoft's rollout (Learn: no selection shown once enforcement is the default). Microsoft's Graph query returns CA101, CA200, CA201, CA401 and CA200-T. With enforcement on, Azure CLI and VS Code sign-ins meet CA101 for an admin (November question 7) | NOT RUN |
| 19 | Drift validator against a real export | A tenant export containing Microsoft-managed policies produces WARNs, not findings, and an enforced unmapped non-framework policy produces a finding | NOT RUN |
| 20 | Report-only certificate prompt | During the soak, a macOS, an iOS and an Android test user meet a device certificate prompt from a report-only compliant-device policy, as Learn warns. Record which policies trigger it | NOT RUN |

## Carried from the November and December reviews, not specific to this release

These were open before 2026.12.1 and remain open. They are listed so the lab session can pick them up; none blocks the tags above.

* November question 10: can an admin register a passkey in Authenticator on an unmanaged phone under a compliant device policy (CA101, CA103)?
* November question 11: does an unregistered browser land inside CA204, CA300 and CA301, and where does a compliant device land when its browser cannot present identity?
* November question 13: are CA701, CA702 and CA100 evaluated on the security info registration user action?
* November question 14: do synced passkeys satisfy the built-in Phishing-resistant MFA strength?
* November question 15: after the Windows Hello for Business and Platform SSO standalone-factor rollout (late December 2026), does a Hello gesture satisfy CA102, CA203, CA702 and a strength? Run after the rollout window closes.
* November question 18: is device compliance re-evaluated when an authorization code is redeemed from a different machine (CA101, CA103 against ConsentFix)?
* November question 19: do CA005, CA006 and the device policies block the preview onboarding and recovery journey with the global exclusion off?
* November question 20: what does a hybrid-only device get in SharePoint under the standard CA300, and do the three CA301 populations fail as predicted?
* F1 (device matrix) and F2 (upgrade from 2026.7.1, now also 2026.9.1 to 2026.12.1) from the 2026.9.1 release.
