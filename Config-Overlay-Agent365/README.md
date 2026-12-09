# Agent 365 overlay (CA600, CA601, CA602, CA704)

Conditional Access for AI agents is licensed separately from the rest of this framework. These four policies were part of the P1 core (CA600 to CA602) and the P2 overlay (CA704) until 2026.12.1. They now live here because neither of those licence bases covers them.

**Status in 2026.12.1-rc1: lab evaluation only, and two of the four are placeholders.** None of these policies has been imported into or evaluated in a tenant.

| Policy | Shipped state | What it is |
|---|---|---|
| CA600-VCIO-Agents-DefaultDeny | **disabled** (placeholder) | All agent identities, All resources, block. Needs an approved-agent exclusion before it can be turned on |
| CA601-VCIO-Agents-BlockHighRisk | report-only | All agent identities, All resources, agent risk High, block |
| CA602-VCIO-Agents-CompliantDevice-AgentUsers | **disabled** (placeholder) | All agent users, All resources, require compliant device. Needs the agent execution environments condition before it can be turned on |
| CA704-VCIO-Agents-BlockRiskyAgentUsers | report-only | All agent users, All resources, agent risk Medium and High, block |

## Licence

Microsoft Learn, read 2026-12-08:

* Conditional Access for agents needs **Microsoft 365 E7**, or **Microsoft Agent 365 paired with at least Microsoft Entra ID P1 or Microsoft 365 E3**.
* Agent risk-based policy needs, in addition, **Microsoft Entra ID P2 or Microsoft 365 E5**. That is **CA601** and **CA704**.

Sources: [Secure autonomous agents, prerequisites](https://learn.microsoft.com/entra/identity/conditional-access/policy-autonomous-agents#prerequisites); [Secure agents that act as users, prerequisites](https://learn.microsoft.com/entra/identity/conditional-access/policy-agent-user#prerequisites).

| Tenant holds | Import |
|---|---|
| Neither Agent 365 nor E7 | Nothing from this folder |
| Agent 365 (or E7) with P1 | CA600, CA602 (after the placeholder steps below) |
| Agent 365 (or E7) with P2 or E5 | All four |

Import this folder as its own IntuneManagement run, exactly like `Config-Overlay-P2/`: Bulk, Import, root `Config-Overlay-Agent365`. Its `MigrationTable.json` is a copy of the core table; none of these policies references a group.

How a tenant without the licence treats an imported agent policy (does it evaluate, go read-only, or stop) is not stated by Microsoft. It is a lab question (test plan, item 3).

## Why two policies ship disabled

The framework does not write Graph property names or values that Microsoft has not published. For two of these policies the Graph form of the condition Learn requires is not published anywhere we could find on 2026-12-08: not in the [conditionalAccessConditionSet](https://learn.microsoft.com/graph/api/resources/conditionalaccessconditionset?view=graph-rest-beta), [conditionalAccessClientApplications](https://learn.microsoft.com/graph/api/resources/conditionalaccessclientapplications?view=graph-rest-beta) or [conditionalAccessUsers](https://learn.microsoft.com/graph/api/resources/conditionalaccessusers?view=graph-rest-beta) beta references, and not in any Learn Graph example. Rather than guess, the policy ships in the shape that is documented, with state **disabled** (not report-only), and the missing piece is built in the portal and exported.

### CA600: what Learn says it should do

Learn's "Allow only specific agents to access resources" recipe: include **All agent identities**, target **All resources**, grant **Block**, and **exclude the approved agents**, either individually (enhanced object picker) or, as Learn calls it, "the recommended approach", by custom security attribute (an attribute set `AgentAttributes`, attribute `AgentApprovalStatus`, operator Contains, value such as `IT_Approved`). [Learn: Secure autonomous agents](https://learn.microsoft.com/entra/identity/conditional-access/policy-autonomous-agents#allow-only-specific-agents-to-access-resources).

The shipped JSON is that policy **without the exclusion**. Its scope is documented: `clientApplications.includeAgentIdServicePrincipals: ["All"]` with `includeApplications: ["All"]` is Microsoft's own Graph example ([Learn: Disable agent identities, Policy 1](https://learn.microsoft.com/entra/agent-id/disable-agent-identities#policy-1-block-agent-identity-authentication)). The attribute exclusion is not: `agentIdServicePrincipalFilter` is a documented property, but the rule syntax for an agent attribute is not, so it is left `null`. Enabled as shipped, CA600 blocks every agent identity in the tenant, including every Copilot Studio agent, which now receive an Agent ID automatically. That is why it is disabled.

What changed from 2026.9.1: the old CA600 targeted `AllAgentIdResources`. Learn defines **All agent resources** as applying "when agents access any agent-specific resource"; Microsoft's own example of that value is a policy that stops **users** signing into agents. It did not stop an agent identity requesting a Microsoft Graph or SharePoint token, which is what "default deny" has to mean.

### CA602: what Learn says it should do

Learn's "Require a compliant device" recipe for agents that act as users: include **All agent users**, target **All resources**, condition **Agent execution environments (Preview): Agent user sessions initiated from endpoints**, grant **Require device to be marked as compliant**. Learn's warning: "Device compliance requires Intune enrollment, which today is only supported on Windows 365 Cloud PCs for Agents. Without the **Agent execution environments** condition scoping this policy, agents running in cloud infrastructure are blocked with no path to compliance." [Learn: Secure agents that act as users](https://learn.microsoft.com/entra/identity/conditional-access/policy-agent-user#require-a-compliant-device).

The shipped JSON is that policy **without the condition**, because no Graph property for it is published. Enabled as shipped, it blocks every cloud-hosted agent user. That is why it is disabled.

What changed from 2026.9.1: agent users are now targeted with `users.includeUsers: ["AllAgentIdUsers"]`, which is Microsoft's own Graph example ([Learn: Disable agent identities, Policy 2](https://learn.microsoft.com/entra/agent-id/disable-agent-identities#policy-2-block-agents-user-account-authentication)). The 2026.9.1 `conditions.agents.includeAgentUsers` block is not in the Graph reference or in any Learn example and has been removed. CA704 changed the same way.

### Turning a placeholder into a real policy (the export steps)

Do this in a lab tenant that holds the licence, once per framework release, and commit the result back to `build/generate.py`, never to the JSON.

1. Import this folder (CA600 and CA602 arrive disabled).
2. In the Entra admin center, open the policy and add the missing piece exactly as the Learn recipe above describes: for CA600 the approved-agent exclusion (by custom security attribute, after creating and assigning the attribute; or by individual agent identity), for CA602 the **Agent execution environments** condition set to **Agent user sessions initiated from endpoints**. Leave the state at **Report-only**.
3. Export the policy with IntuneManagement (or `GET https://graph.microsoft.com/beta/identity/conditionalAccess/policies/{id}`).
4. Read the exported JSON for the property that holds the new condition. Record its name and value, the date, and the tenant export it came from in the test plan (`Docs/test-plan.md`, items 4 and 5).
5. Encode that property in `build/generate.py` with the export as its cited source, regenerate, and change the shipped state from `disabled` to `enabledForReportingButNotEnforced`.
6. Before either policy goes **On**: CA600 needs the approved-agent inventory (below); CA602 needs at least one agent on a Windows 365 Cloud PC for Agents to prove the compliant path works.

## Agent notes

These are the boundaries Learn states for Conditional Access on agents ([Learn: Conditional Access for agents](https://learn.microsoft.com/entra/identity/conditional-access/agent-id#boundaries-and-limitations)), plus what they mean for this framework.

* **Policies scoped through Users never reach agent user accounts.** CA002, CA700 and every other "All users" policy in the framework does nothing for an agent user, "whether the policy targets all users, selected users, groups, directory roles, or external users". Agent users are reached only by a policy that targets agent users: CA602 and CA704.
* **A policy targeting agent identities does not apply to the agent's user account**, and a policy targeting a blueprint covers only its agent identities. CA600 and CA601 (agent identities) and CA602 and CA704 (agent users) are separate on purpose.
* **Groups are not supported for agents**, for include or exclude. The framework's one-exclusion-group-per-policy model cannot apply here, so none of these policies carries `SG-CA-BreakGlass` or an `SG-CA-Excl-*` group. Both validators fail an agent policy that carries a group (rule C7). Exceptions are made by agent identity, blueprint or custom security attribute.
* **On-behalf-of agents are governed by the user's policies.** An agent acting with a signed-in user's delegated token is evaluated as that user; the human policies apply, not these.
* **Nothing applies in a tenant on security defaults.**
* **Nothing applies when a blueprint acquires a token** to create agent identities or agent user accounts, or when an agent identity performs the intermediate token exchange at the `AAD Token Exchange Endpoint: Public` (resource `fb60f99c-7a34-4190-8149-302f77469936`).
* **An agent that authenticates with an API key** bypasses Entra token issuance entirely. No Conditional Access policy sees it.
* **What CA600 covers.** All agent identities requesting tokens for any resource protected by Entra. It does not cover agent users (CA602/CA704), human users signing into agents, or the exceptions above.
* **Agent risk is offline and in preview.** CA601 and CA704 are containment after detection, not prevention ([Learn: ID Protection for agents](https://learn.microsoft.com/entra/id-protection/concept-risky-agents)).
* **CA601 duplicates a Microsoft-managed policy.** "Block all high risk agents from accessing all resources (Preview)" is created by Microsoft in eligible tenants. Where both exist, **CA601 is authoritative**: it is the one under the framework's change control. Leave the managed policy in report-only or Off, and record that decision in the manifest. See [Docs/managed-policies.md](../Docs/managed-policies.md).

## The approved-agent inventory

CA600 cannot enforce until an inventory exists, because without it the policy blocks everything. The inventory must include:

* every Copilot Studio agent (each new agent now receives an Agent ID with no opt-out, and older agents are being migrated),
* agents created by Security Copilot, Azure AI Foundry and Teams,
* the Agent IDs that Microsoft now issues for **discovered local agents** (public preview, December 2026), which "all agent identities" will include,
* any third-party agent whose blueprint was consented into the tenant.

Reconcile it monthly against the agent identities list, as the runbook's monitoring baseline already requires.

## Controls outside Conditional Access that matter more for agents

Set **Users can create agent blueprints** to **No** (Entra ID, App registrations settings). By default every user can create an agent identity blueprint and agent identities ([Learn: restrict who can create applications and agents](https://learn.microsoft.com/entra/identity/role-based-access-control/delegate-app-roles#restrict-who-can-create-applications-and-agents)). Restrict user consent and enable the admin consent workflow, because a consent to a foreign multitenant blueprint is how a third-party agent enters the tenant. Both are covered in [Docs/outside-conditional-access.md](../Docs/outside-conditional-access.md).
