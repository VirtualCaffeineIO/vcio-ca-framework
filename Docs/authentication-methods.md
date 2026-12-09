# Authentication methods and the policies that depend on them

Several framework policies assume something about how users authenticate. This note collects the method facts that change what those policies do, with the dates Microsoft has published. Read on Microsoft Learn on 2026-12-08 unless marked.

## SMS and voice retirement

Source: [Learn: SMS and voice retirement](https://learn.microsoft.com/entra/identity/authentication/concept-sms-voice-retirement) (revised 3 December 2026).

| Date | What happens |
|---|---|
| 1 September 2026 | Passkeys become the default authentication experience and are automatically enabled for users enabled for SMS or voice |
| **1 February 2027** | Microsoft-provided SMS and voice are retired for **all users except Global Administrators and external users**. **Internal guest users are in this group** |
| After 1 February 2027 | A user in that group whose **only** MFA method is SMS or voice must register a passkey during sign-in. The prompt is **blocking**, and there is **no opt-out** |
| **1 July 2027** | The same retirement for **Global Administrators and external users** (B2B guests). Internal guests are not in this group |
| After 1 July 2027 | Same blocking passkey registration prompt for those two groups, no opt-out |

A temporary opt-out covers only the September 2026 to February 2027 changes. Third-party telephony providers selectable through the Microsoft Security Store are the documented way to keep SMS or voice, and Learn still describes them as private preview.

What it means for the framework:

* **CA002 and CA400** keep working for anyone with any other method. An SMS-only user is not blocked by CA002; they are stopped earlier, at the forced passkey registration.
* **CA004** gates security-info registration, and the forced passkey registration is a security-info registration. How CA004's MFA grant is evaluated for an SMS-only user who can no longer complete MFA by SMS is **not documented**; it is a lab case in [test-plan.md](test-plan.md) and should be run before 1 February 2027. The practical answer is to get every user off SMS-only before then: run the registration readiness check (`RegistrationReadiness`) with SMS-only users in mind, and issue a Temporary Access Pass to anyone who cannot self-register.
* **Break-glass accounts** never use SMS (they are FIDO2, below), so the July date does not affect them.

## Internal guests

Internal guests (accounts with `userType` Guest that authenticate against this tenant) follow the **February** date, not the July one. They are in CA400's scope (`internalGuest` is one of the six guest types the framework targets) and, from 2026.12.1, **out of CA004's and CA703's scope**: Microsoft's security-info registration template excludes guests and external users because a Temporary Access Pass does not work for them, and Require risk remediation is not supported for them ([Learn: security info registration](https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-security-info-registration); [Learn: risk-based access policies](https://learn.microsoft.com/entra/id-protection/concept-identity-protection-policies#require-risk-remediation-control)). Converting internal guests to B2B or to members is the cleaner long-term answer.

## Break-glass accounts and mandatory MFA

The framework excludes `SG-CA-BreakGlass` from every policy. That does not exempt the accounts from Microsoft's own enforcement: "Break glass or emergency access accounts are also required to sign in with MFA once enforcement begins" for the Azure portal, the admin centers and Azure resource management, and Microsoft recommends a passkey (FIDO2) or certificate-based authentication for them ([Learn: mandatory MFA](https://learn.microsoft.com/entra/identity/authentication/concept-mandatory-multifactor-authentication#accounts)). The framework already requires a FIDO2 credential on each break-glass account (gate check `BreakGlassFido2`), and Learn's emergency-access guidance names passkey (FIDO2) as the recommended method ([Learn: emergency access accounts](https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access#create-emergency-access-accounts)). A break-glass account with only a password cannot reach the admin portals at all.

## CA301: the three populations blocked with no self-service path

CA301 requires an app protection policy for browser access from unmanaged Windows. Learn: a device using Windows app protection "must not be Microsoft Entra ID Joined or Mobile Device Management (MDM) enrolled to any tenant" ([Learn: Windows app protection settings](https://learn.microsoft.com/intune/app-management/protection/ref-settings-windows)), and an app-protection-only policy that reaches managed devices "will block access to all applications" ([Learn: app protection for Windows](https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-windows-app-protection)). CA301's compliant-device exclude filter keeps compliant devices out, which leaves three populations blocked in the browser with nothing they can do about it themselves:

1. **A PC enrolled in this tenant's Intune but currently not compliant.** It is not excluded by the filter (not compliant), and it cannot receive Windows MAM (it is MDM enrolled). Fix the compliance, not the policy.
2. **A PC joined or enrolled in another tenant**: contractors, and the MSP's own technicians' laptops. It cannot receive this tenant's MAM. These users need a device this tenant manages, a Cloud PC, or a documented exception.
3. **A compliant PC whose browser cannot present the device identity** (Edge not signed in to a work profile, InPrivate, or another browser without the SSO extension). It looks unmanaged and unprotected. Fix the browser.

Helpdesk scripts should name all three. None is a JSON defect.

## Compliance grace periods

* **Autopilot:** BitLocker and Secure Boot status are not captured until the device reboots, so a compliance policy requiring them needs a grace period for Autopilot devices, which "can be as short as 0.25 days" ([Learn: Autopilot known issues](https://learn.microsoft.com/autopilot/known-issues)). Without it, a new device fails CA200 on its first sign-in.
* **Windows in general:** Windows now evaluates some compliance settings client-side as they change (September 2026, per the November threat review, which cites the Intune what's new page), so a user who turns off the firewall or real-time protection can lose access mid-day. A short grace period on those settings turns that into a warning first.
* **Devices with no compliance policy** must be marked Not compliant, a Ring 3 gate check ([implementation-guide.md](implementation-guide.md#phase-b3--tenant-prerequisites-the-policies-depend-on)).

## The Microsoft Intune Enrollment service principal

CA101, CA200, CA201 and CA203 reference the Microsoft Intune Enrollment app (`d4ebce55-015a-49b5-a083-c84d1797ae8c`). Its service principal is not present in every new tenant, and the import fails with `ServicePrincipalNotFound` without it. `Prereqs/Invoke-VcioCaPrereqs.ps1 -Gate PreImport -Fix` creates it (`New-MgServicePrincipal -AppId d4ebce55-015a-49b5-a083-c84d1797ae8c`), and `IntuneEnrollSP` is a PreImport gate check.
