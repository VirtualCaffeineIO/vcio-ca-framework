# Upgrading an Existing Deployment

Applies when a tenant already holds a previous version of the framework. Sections run newest first; a tenant two releases behind runs them oldest first. A fresh tenant does not need this document: follow [implementation-guide.md](implementation-guide.md) instead.

> **Status: neither upgrade path (2026.7.1 → 2026.9.1, 2026.9.1 → 2026.12.1) is lab-validated.** The F2 upgrade test has not been run. Until its result is recorded in this document, an existing 2026.7.1 tenant should stay on 2026.7.1, which remains the only tenant-validated release. **2026.9.1-rc1 and 2026.12.1-rc1 are for lab evaluation only** in any case: a fresh deployment is no more validated than an upgrade, because no live-tenant test has been run.

## Before anything

1. **Export.** IntuneManagement bulk export of the whole tenant, kept somewhere you can find it. This is the rollback: re-importing the previous export is how you undo the upgrade.
2. **Record current enforcement states.** Which policies are On, which are report-only, which are off. An upgrade that silently returns an enforced policy to report-only is a security regression that nobody notices for a month.
3. **Record customer edits.** Populated exclusion groups, real IP ranges in the named locations, added app IDs, any policy the customer edited in the portal.

## 2026.9.1 → 2026.12.1

> **Status: not lab-validated.** Like 2026.9.1, this upgrade path has not been run against a tenant. 2026.7.1 remains the only tenant-validated release. Everything below is written from the generator's output, not from an observed import. Whether IntuneManagement updates a same-named policy in place or creates a duplicate is exactly what the F2 test was meant to record, and it has not run; treat every "updated in place" below as the expectation to verify.

### What changed shape

| Policy | 2026.9.1 | 2026.12.1 | Upgrade step |
|---|---|---|---|
| CA703 | `CA703-VCIO-Risk-PasswordChange-MediumUserRisk` (MFA **and** password change) | `CA703-VCIO-Risk-RequireRemediation-MediumUserRisk-MembersOnly` (Require risk remediation; guests excluded) | **New display name, so the import creates a second policy.** Import, confirm the new CA703 exists in the state the old one had, then **delete the old one**. Both on together is harmless (remediation overrides password change) but leaves an unowned policy. `SG-CA-Excl-CA703` is the same group with the same ID; its membership carries over |
| CA705 | `Config-Overlay-P2/` | `Config/` (core) | Same display name; the core import updates it in place. Added: Teams Services, `SG-CA-Privileged`, the device filter. Check its state is unchanged after import |
| CA600, CA601, CA602 | `Config/` (core) | `Config-Overlay-Agent365/` | Same display names. **Tenant without Agent 365 or E7:** the core import no longer carries them, so they stay in the tenant as 2026.9.1 left them. Delete them, or set them Off, and record the decision |
| CA704 | `Config-Overlay-P2/` | `Config-Overlay-Agent365/` | As above |
| CA600, CA602 | report-only | **disabled** | Importing the overlay sets them disabled. If the tenant had either On, read the overlay README first: CA600 now targets All resources and blocks every agent without an approved-agent exclusion |
| CA602, CA704 | `conditions.agents.includeAgentUsers` | `users.includeUsers: ["AllAgentIdUsers"]` | The old block was never in the Graph reference. If the 2026.9.1 policies imported at all, compare the tenant's export with the new JSON before importing over them |
| CA004 | MFA, all users | MFA, **sign-in frequency every time**, guests and external users **excluded** | Updated in place. Guests no longer meet CA004; CA400 still applies to them |
| CA100, CA101, CA102, CA705 | 23 roles | 45 roles | Updated in place. Before Ring 3 enforcement, re-run the Ring 3 gate: the phishing-resistant method check now covers holders of the 22 added roles, reader roles included |
| CA200-T, CA204-T, CA300-T, CA301-T | filter `trustType -eq "ServerAd"` | `"ServerAD"` | Updated in place. Test plan item: confirm a hybrid joined device still matches |

New in the tenant: the hardened CA004 template (instantiate only if adopted), and nothing else. No group was added or removed.

### New gate checks

Every gate from Ring 1 now reads the device registration policy, and Ring 3 adds the Intune compliance default and the baseline-scopes attestation. A tenant already past Ring 1 or Ring 3 should re-run its current gate after the upgrade: the new checks may fail on settings that were never checked before. Add `baselineScopes`, `deviceSettings` and, if needed, `manualChecks` to the manifest (see `Deploy/manifest.example.json`), and consent to the one new Graph scope, `Policy.Read.DeviceConfiguration`.

### After the import

1. Delete the old CA703 (above).
2. Decide the agent policies (above) and record the decision.
3. Exclude `SG-CA-BreakGlass` from every Microsoft-managed policy in the tenant and record the authoritative-policy decisions ([managed-policies.md](managed-policies.md)).
4. Re-run the current gate, then the drift validator against a fresh export. The drift validator now WARNs on report-only non-framework policies instead of failing on them.

## 2026.7.1 → 2026.9.1

### Retirement step: the old CA801 (required, do this first)

2026.9.1 reuses the CA801 slot. In 2026.7.1, `CA801-VCIO-Ext-StepUp-APPNAME` was the Step-Up posture (compliant device **or** MFA). That posture was removed — for anyone inside CA002's scope, MFA alone already satisfied it, so it enforced nothing CA002 did not. In 2026.9.1, CA801 is `Ext-Tier0-APPNAME`: compliant device **and** phishing-resistant MFA.

**The two are not the same policy and one must not become the other by import.** Before importing 2026.9.1 into a tenant that holds 2026.7.1:

1. Find every instantiated Step-Up policy:
   ```powershell
   Get-MgIdentityConditionalAccessPolicy -All |
       Where-Object DisplayName -like 'CA801-VCIO-Ext-StepUp-*' |
       Select-Object DisplayName, State, Id
   ```
2. Export each one, and note its exclusion group and that group's membership.
3. Delete each one, and delete its instance exclusion group (`SG-CA-Excl-CA801-<App>`) once you have the membership recorded.
4. Decide, per app, what replaces it. A Step-Up app is usually either Restricted (CA800) or genuinely Tier 0 (the new CA801) — that is a classification decision with the business owner, not a mechanical substitution. Instantiate the replacement afterwards:
   ```powershell
   python3 build/generate.py --instance 800 <AppName>   # or 801, for real Tier 0
   ```

Skipping this leaves an orphaned Step-Up policy that the 2026.9.1 validators do not recognise and that no longer matches any shipped template.

### What the import should do

| Object | Expected |
|---|---|
| Existing policies | Updated **in place**, not duplicated |
| CA001 | Renamed to `CA001-VCIO-Global-BlockDeviceCodeFlow`, still blocking device code flow only |
| CA007 | **Created** — `Global-BlockAuthTransfer`, with a new `SG-CA-Excl-CA007` |
| CA204-T, CA300-T, CA301-T | Created in `Transition/` |
| `SG-CA-Privileged`, `SG-CA-Transition-Hybrid` | Created, empty |
| MigrationTable | Remaps to the **existing** groups and named locations, not new copies |
| Customer group membership | Preserved |
| Named location IP ranges | Preserved |
| Enforcement states | Preserved — an On policy must not return to report-only |

### After the import

1. Populate `SG-CA-Privileged` from `Tools/Compare-VcioPrivilegedScope.ps1`, and `SG-CA-Transition-Hybrid` if the tenant has a hybrid population (worksheet item 16, with an EXIT date).
2. Add the transition exit date and the fencing mode to the deployment manifest — the manifest is new in 2026.9.1 and several checks now need it.
3. Re-run the gate for the tenant's current ring: `Prereqs/Invoke-VcioCaPrereqs.ps1 -Gate RingN -Manifest <path>`.
4. Run the drift validator against a fresh export: `Tools/Test-VcioCaBaseline.ps1 -Path <export> -Manifest <path>`.

### Rollback

Re-import the 2026.7.1 export taken before the upgrade. Because rollback is a re-import rather than a reversal, the pre-upgrade export is not optional.

## F2 — upgrade test result

**NOT RUN.** This section is where the result goes.

The test requires a lab tenant holding 2026.7.1 as deployed — with customer-shaped edits: populated groups, real IP ranges, at least one exclusion-group member, two policies set to On, and one instantiated `CA801-VCIO-Ext-StepUp-TESTAPP` with its instance exclusion group holding a member — and Windows PowerShell 5.1 to run IntuneManagement. Neither was available when 2026.9.1 was prepared.

When it runs, record:

- [ ] Policies updated in place versus duplicated
- [ ] CA001 renamed; CA007 created
- [ ] MigrationTable remapped to existing groups and locations
- [ ] Customer group membership preserved
- [ ] Named location IP ranges preserved
- [ ] Enforcement states preserved (no On policy silently returned to report-only)
- [ ] Old CA801 instance and its instance group retired per the steps above
- [ ] New Tier 0 instance created with a distinct exclusion group whose ID resolves through the MigrationTable to a real, separate tenant group — not a renamed one, not shared with any other policy
- [ ] Rollback by re-importing the 2026.7.1 export

Until every box is ticked here, the README says lab evaluation only.
