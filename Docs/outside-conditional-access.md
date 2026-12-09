# Controls outside Conditional Access

Conditional Access decides whether a token is issued to a user, an agent or a workload identity that a policy targets. Several of the attack paths that mattered most in 2026 never ask it. This document lists the tenant settings that close those paths, because importing the framework does not set any of them and a tenant that skips them is exposed regardless of how many of the framework policies are On.

Each item says what to set, why, and where Microsoft documents it. All were read on Microsoft Learn on 2026-12-08 unless marked.

## 1. Users can create agent blueprints: No

By default every user can create an agent identity blueprint, create agent identities from it, and manage them ([Learn: restrict who can create applications and agents](https://learn.microsoft.com/entra/identity/role-based-access-control/delegate-app-roles#restrict-who-can-create-applications-and-agents)). Set **Users can create agent blueprints** to **No** (Entra ID, App registrations, settings) so that creation is limited to administrators and holders of the Agent ID Developer role. Message center MC1506733 announced this default from 4 November 2026 with rollout through late November; Microsoft has not published a completion statement. Do this in every customer tenant, Agent 365 licence or not: blueprint creation is not something Conditional Access evaluates ([Learn: Conditional Access for agents](https://learn.microsoft.com/entra/identity/conditional-access/agent-id#boundaries-and-limitations)).

## 2. Consent: restrict user consent, enable the admin consent workflow, Users can register applications: No

From the same Learn page: by default all users can register applications. Set **Users can register applications** to **No**, set user consent to **Do not allow user consent** (Enterprise apps, Consent and permissions), and turn on the **admin consent workflow** so that users can still request an app and an administrator decides. Grant the Application Developer role where someone genuinely needs to register apps.

Consent is how a third-party agent or application enters a tenant. Learn is explicit that there is "no method to prevent users from granting consent to agent identities without also affecting ability to grant consent to applications" ([Learn: Disable agent identities](https://learn.microsoft.com/entra/agent-id/disable-agent-identities#block-acquisition-of-agent-identities-from-isvs)), which is one more reason to restrict user consent as a whole.

## 3. Application management policies

Tenant-wide application management policies can block new password credentials (client secrets) on applications and cap the lifetime of secrets and certificates. Microsoft's 25 November 2026 write-up of the ARTEX framework, used by Storm-0940 and other actors, recommends application management policies and managed identities after describing stolen application credentials, credentials added to applications, and an application assigning itself Global Administrator ([Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)). Configure a default policy that blocks new client secrets and caps certificate lifetime, with documented exceptions for the applications that cannot yet move. Which licence tier the policies need was not re-confirmed for this release (the November review noted the "free Workload ID edition" claim as unverified); confirm it against the tenant's licences before promising it to a customer.

## 4. CA500 and CA501 do nothing for app registrations

**CA500 (IP fence) and CA501 (app restriction) target user-type service accounts. They do not see service principals.** Learn: "Calls made by service principals aren't blocked by Conditional Access policies scoped to users. Use Conditional Access for workload identities to define policies that target service principals" ([Learn: Require MFA for device registration, user exclusions](https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-device-registration#user-exclusions)). An application signing in with its own secret or certificate (client credentials flow) meets none of the framework policies. In the 2026 MSP-channel incidents that was the dominant path: stolen application secrets authenticated through client credentials, "so user-focused Conditional Access policies don't apply" (Field Effect, as cited in the November threat review).

The controls for application identities are:

* **Least-privilege consent** for vendor and integration apps, reviewed on the same cycle as the exclusion groups. An application holding `Application.ReadWrite.All`, `RoleManagement.ReadWrite.Directory` or authentication-method permissions is Tier 0.
* **Credential hygiene**: no long-lived client secrets (item 3), certificates or federated credentials instead, and secrets never in code repositories.
* **Managed identities or workload identity federation** for anything running in Azure or a supported CI system, so there is no secret to steal.
* **Alerting** on a service principal that adds a credential to itself or another application, and on any service principal assigned a directory role.
* **Conditional Access for workload identities**, which needs Workload Identities Premium and applies only to single-tenant service principals registered in the tenant ([Learn: Conditional Access for workload identities](https://learn.microsoft.com/entra/identity/conditional-access/workload-identity)). It cannot cover vendor multitenant apps. A location-fence template for it is planned for the next release (backlog item 14), not shipped here.

Vendor multitenant applications are beyond any Conditional Access policy in the customer tenant. Their controls are consent scope, the vendor's own security, and the customer's ability to revoke.

## 5. Device settings

Who may join devices, the per-user device quota, and the "Require MFA to register or join devices" setting are prerequisites with gate checks. They are documented in [implementation-guide.md, Phase B3](implementation-guide.md#phase-b3-tenant-prerequisites-the-policies-depend-on), and the response to a rogue device is in the [runbook](runbook.md#rogue-device-response).
