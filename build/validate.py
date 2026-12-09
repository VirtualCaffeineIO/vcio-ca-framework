#!/usr/bin/env python3
"""VCIO CA Framework — release validator.
Fails the build on the defect classes that JSON-only baselines ship:
inert scopes, dangling GUIDs, encoding drift, exclusion-group reuse,
missing break-glass exclusions. Exit code 0 = clean, 1 = findings.

This is the RELEASE validator: it runs in CI against the repo tree.
Tools/Test-VcioCaBaseline.ps1 is the operator's DRIFT validator and runs
against a tenant export with the deployment manifest. They have different
jobs, but the structural rules below are implemented in both, and CI runs
both against this tree so they cannot disagree.

Neither validator gates on a policy COUNT. Each checks that every required
policy identity is present by displayName pattern and that the structural
relationships hold. The tree count is printed for information only.
"""
import json, os, sys, glob, re

ROOT = os.path.join(os.path.dirname(__file__), "..")
findings = []
def fail(f, msg): findings.append(f"{os.path.relpath(f, ROOT)}: {msg}")

WELL_KNOWN_APPS = {
    "All", "None", "Office365", "MicrosoftAdminPortals", "AllAgentIdResources",
    "797f4846-ba00-4fd7-ba43-dac1f8f63013", "0000000a-0000-0000-c000-000000000000",
    "d4ebce55-015a-49b5-a083-c84d1797ae8c", "2793995e-0a7d-40d7-bd35-6968ba142197",
    "00000002-0000-0ff1-ce00-000000000000", "00000003-0000-0ff1-ce00-000000000000",
    "REPLACE-WITH-APP-ID",
}
VALID_STATES = {"enabled", "disabled", "enabledForReportingButNotEnforced"}
BUILTIN_STRENGTHS = {"00000000-0000-0000-0000-000000000002",
                     "00000000-0000-0000-0000-000000000003",
                     "00000000-0000-0000-0000-000000000004"}

# C5 — the one device-filter string any standard policy may carry.
FILTER_COMPLIANT = 'device.isCompliant -eq True'
# C5 (2026.12.1) — the one other string, allowed ONLY on a policy whose session
# control is token protection: Microsoft's documented exclusions for device
# registration types token protection does not support. Kept identical to
# build/generate.py FILTER_TOKEN_PROTECTION.
FILTER_TOKEN_PROTECTION = (
    '(device.systemLabels -contains "CloudPC" -and device.trustType -eq "AzureAD")'
    ' -or (device.systemLabels -contains "AzureVirtualDesktop" -and device.trustType -eq "AzureAD")'
    ' -or (device.systemLabels -contains "MicrosoftPowerAutomate" -and device.trustType -eq "AzureAD")'
    ' -or (device.profileType -eq "SecureVM" -and device.trustType -eq "AzureAD")')

# Required policy identities, by folder, as displayName patterns. Presence is
# checked; the count is not.
def _each(*nums):
    return [rf"^CA{x}-VCIO-" for x in nums]

REQUIRED = {
    "Config/ConditionalAccess": _each(
        "000", "001", "002", "003", "004", "005", "006", "007",
        "100", "101", "102", "103",
        "200", "201", "202", "203", "204",
        "300", "301",
        "400", "401", "402", "403",
        "500", "501", "705"),
    "Config-Overlay-P2/ConditionalAccess": _each(
        "700", "701", "702", "703"),
    # 2026.12.1 section A: agent Conditional Access is licensed by Agent 365
    # or E7, not by P1/P2, so the agent policies are their own overlay.
    "Config-Overlay-Agent365/ConditionalAccess": _each(
        "600", "601", "602", "704"),
    "Templates/ConditionalAccess": [
        r"^CA004-VCIO-Global-ProtectSecurityInfoRegistration-OPTIN$",
        r"^CA500-VCIO-ServiceAccounts-IPFence-SYSTEMNAME$",
        r"^CA501-VCIO-ServiceAccounts-RestrictApps-SYSTEMNAME$",
    ] + _each("800", "801", "802", "803"),
    # A10 — the four transition variants pair with the four standard policies
    # that exclude SG-CA-Transition-Hybrid. A missing pair is a coverage hole.
    "Transition/ConditionalAccess": [
        r"^CA200-VCIO-.*-TRANSITION$", r"^CA204-VCIO-.*-TRANSITION$",
        r"^CA300-VCIO-.*-TRANSITION$", r"^CA301-VCIO-.*-TRANSITION$",
    ],
}
# Standard policies that must exclude the transition group, and the transition
# variants that must include it (A10).
TRANSITION_EXCLUDERS = {"200", "204", "300", "301"}


def APP_PLACEHOLDER_CHECK(apps):
    vals = (apps.get("includeApplications") or []) + (apps.get("excludeApplications") or [])
    return "REPLACE-WITH-APP-ID" in vals

def load(path):
    raw = open(path, "rb").read()
    if raw[:3] == b"\xef\xbb\xbf":
        fail(path, "UTF-8 BOM present — files must be UTF-8 without BOM")
        raw = raw[3:]
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        fail(path, "UTF-16 encoding — files must be UTF-8")
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception as e:
        fail(path, f"JSON parse error: {e}")
        return None

# --- collect groups and named locations ---
# Core objects import into the tenant. Template-scope objects live under
# Templates/ so the shipped SYSTEMNAME templates have resolvable references;
# they are never bulk-imported and never in the MigrationTable.
groups, core_groups = {}, {}
for f in glob.glob(os.path.join(ROOT, "Config/Groups/*.json")):
    g = load(f)
    if g: groups[g["id"]] = g["displayName"]; core_groups[g["id"]] = g["displayName"]
for f in glob.glob(os.path.join(ROOT, "Templates/Groups/*.json")):
    g = load(f)
    if g: groups[g["id"]] = g["displayName"]
locations = {}
for f in (glob.glob(os.path.join(ROOT, "Config/NamedLocations/*.json"))
          + glob.glob(os.path.join(ROOT, "Templates/NamedLocations/*.json"))):
    n = load(f)
    if n: locations[n["id"]] = n["displayName"]

def group_id(name):
    return next((i for i, n in groups.items() if n == name), None)

bg_id = group_id("SG-CA-BreakGlass")
if not bg_id:
    findings.append("SG-CA-BreakGlass group missing from Config/Groups")
sa_id = group_id("SG-CA-ServiceAccounts")
transition_id = group_id("SG-CA-Transition-Hybrid")
if not transition_id:
    findings.append("SG-CA-Transition-Hybrid group missing from Config/Groups (A10)")
priv_id = group_id("SG-CA-Privileged")
if not priv_id:
    findings.append("SG-CA-Privileged group missing from Config/Groups (A8)")

# --- migration table consistency (core groups only) ---
mt = load(os.path.join(ROOT, "Config/MigrationTable.json"))
if mt:
    mt_ids = {o["Id"] for o in mt["Objects"]}
    for gid_, name in core_groups.items():
        if gid_ not in mt_ids:
            findings.append(f"MigrationTable missing group: {name}")
    for gid_ in mt_ids - set(core_groups):
        findings.append(f"MigrationTable references a group not in Config/Groups: {gid_}")

# --- policies ---
excl_usage = {}
group_usage = {}
policy_dirs = ["Config/ConditionalAccess", "Config-Overlay-P2/ConditionalAccess",
               "Config-Overlay-Agent365/ConditionalAccess",
               "Templates/ConditionalAccess", "Transition/ConditionalAccess"]
AGENT_DIR = "Config-Overlay-Agent365/ConditionalAccess"
# The documented "all agent users" value. Source, read 2026-12-08:
# https://learn.microsoft.com/entra/agent-id/disable-agent-identities#policy-2-block-agents-user-account-authentication
AGENT_USERS_ALL = "AllAgentIdUsers"
policy_files = [f for d in policy_dirs
                for f in glob.glob(os.path.join(ROOT, d, "*.json"))]
seen_numbers = {}
present = {d: [] for d in policy_dirs}

for f in sorted(policy_files):
    p = load(f)
    if not p: continue
    name = p.get("displayName", "")
    rel = os.path.relpath(f, ROOT).replace(os.sep, "/")
    folder = os.path.dirname(rel)
    present.setdefault(folder, []).append(name)
    is_template_dir = "Templates/" in rel
    is_transition = "Transition/" in rel
    # Variants and templates share policy numbers with their counterparts.
    shares_number = is_template_dir or is_transition

    # A shipped template still carries its placeholder; anything else under a
    # template number is an INSTANCE and gets the full structural treatment.
    is_shipped_template = is_template_dir and (name.endswith("-APPNAME")
                                               or name.endswith("-SYSTEMNAME")
                                               or name.endswith("-OPTIN"))
    is_instance = is_template_dir and not is_shipped_template

    # filename <-> displayName
    if os.path.basename(f) != name + ".json":
        fail(f, f"filename does not match displayName '{name}'")
    m = re.match(r"^CA(\d{3})-VCIO-", name)
    if not m:
        fail(f, "displayName does not match CAnnn-VCIO-* convention")
        continue
    n = m.group(1)
    if n in seen_numbers and not shares_number:
        fail(f, f"duplicate policy number CA{n} (also {seen_numbers[n]})")
    if not shares_number:
        seen_numbers[n] = name

    if p.get("state") not in VALID_STATES:
        fail(f, f"invalid state '{p.get('state')}'")

    cond = p.get("conditions", {})
    apps = cond.get("applications", {}) or {}
    users = cond.get("users", {}) or {}
    inc_users = users.get("includeUsers") or []
    inc_groups = users.get("includeGroups") or []
    exc_groups = users.get("excludeGroups") or []

    # THE CA104 CLASS: inert application scope
    inc_apps = apps.get("includeApplications", [])
    inc_actions = apps.get("includeUserActions", [])
    if inc_apps == ["None"] and not inc_actions:
        has_agent_scope = bool(cond.get("agents") or cond.get("clientApplications")
                               or cond.get("agentIdRiskLevels"))
        if not has_agent_scope:
            fail(f, "INERT POLICY: includeApplications=['None'] with no user action or agent scope")
    if not inc_apps and not inc_actions:
        fail(f, "no application or user-action scope at all")

    # user scope must exist
    has_user_scope = (inc_users or inc_groups or users.get("includeRoles")
                      or users.get("includeGuestsOrExternalUsers"))
    if not has_user_scope:
        fail(f, "no user scope (includeUsers/Groups/Roles/Guests all empty)")

    # --- C3: agent scope. includeUsers=['None'] means "no human is in scope",
    # so the principals must come from an agent block that actually names some.
    # A non-null block with empty collections is still inert, and
    # agentIdRiskLevels is a CONDITION, not a scope.
    targets_agent_users = AGENT_USERS_ALL in inc_users
    if inc_users == ["None"]:
        ca = cond.get("clientApplications") or {}
        ag = cond.get("agents") or {}
        agent_scope = (ag.get("includeAgentUsers")
                       or ca.get("includeAgentIdServicePrincipals")
                       or ca.get("includeServicePrincipals"))
        if not agent_scope:
            fail(f, "C3 INERT AGENT SCOPE: includeUsers=['None'] with no non-empty "
                    "agents.includeAgentUsers, clientApplications."
                    "includeAgentIdServicePrincipals or includeServicePrincipals "
                    "(agentIdRiskLevels alone is not scope)")

    # must do something
    g = p.get("grantControls")
    s = p.get("sessionControls")
    active_session = s and any(v for k, v in s.items() if not k.startswith("@") and v)
    if not g and not active_session:
        fail(f, "policy has neither grant controls nor active session controls")
    if g and not g.get("builtInControls") and not g.get("authenticationStrength"):
        fail(f, "grantControls present but empty (no builtInControls, no authenticationStrength)")
    if g and g.get("authenticationStrength"):
        if g["authenticationStrength"]["id"] not in BUILTIN_STRENGTHS:
            fail(f, f"unknown authentication strength id {g['authenticationStrength']['id']}")

    # --- C4: redundancy. compliantDevice OR mfa adds nothing for a population
    # already inside CA002's MFA scope — MFA alone satisfies it. Approximation
    # of "inside CA002's scope": targets All users or a member group, is not
    # scoped to guests only, and is not itself a service-account policy.
    if g and g.get("operator") == "OR":
        if set(g.get("builtInControls") or []) == {"compliantDevice", "mfa"}:
            guests_only = bool(users.get("includeGuestsOrExternalUsers")) and not (
                inc_users or inc_groups)
            sa_scoped = sa_id in inc_groups
            if not guests_only and not sa_scoped:
                fail(f, "C4 REDUNDANT: grant [compliantDevice, mfa] with operator OR "
                        "over a population already inside CA002's MFA scope — MFA "
                        "alone satisfies it, so the policy enforces nothing new")

    # --- C9: risk remediation and password change. Graph's own rules for the
    # two controls, read 2026-12-08:
    # https://learn.microsoft.com/graph/api/resources/conditionalaccessgrantcontrols?view=graph-rest-1.0
    # and Learn's statement that remediation is "not supported for external
    # and guest users" (id-protection/concept-identity-protection-policies).
    ctl = set((g or {}).get("builtInControls") or [])
    if "riskRemediation" in ctl:
        if "passwordChange" in ctl:
            fail(f, "C9: riskRemediation and passwordChange must be used separately")
        if g.get("operator") != "AND" or not g.get("authenticationStrength"):
            fail(f, "C9: riskRemediation must be accompanied by authenticationStrength with operator AND")
        if not cond.get("userRiskLevels"):
            fail(f, "C9: riskRemediation must be used in a policy containing userRiskLevels")
        if apps.get("includeApplications") != ["All"] or apps.get("excludeApplications"):
            fail(f, "C9: riskRemediation must target All resources with no exclusions")
        exg = users.get("excludeGuestsOrExternalUsers") or {}
        if (inc_users == ["All"] or users.get("includeGuestsOrExternalUsers")) and not exg.get("guestOrExternalUserTypes"):
            fail(f, "C9: riskRemediation is not supported for guests and external users; exclude them")
    if "passwordChange" in ctl and not ({"mfa"} <= ctl and g.get("operator") == "AND"):
        fail(f, "C9: passwordChange must be accompanied by mfa with operator AND")

    # --- C5: device filters. One string, one meaning. Ownership is not a
    # security state. Transition/ is the only place another filter may appear.
    devs = cond.get("devices") or {}
    dfilter = devs.get("deviceFilter") or {}
    rule = dfilter.get("rule")
    is_token_protection = bool(((s or {}).get("secureSignInSession") or {}).get("isEnabled"))
    if rule and is_token_protection:
        if rule != FILTER_TOKEN_PROTECTION or dfilter.get("mode") != "exclude":
            fail(f, f"C5 FILTER DRIFT: a token protection policy may carry only "
                    f"the documented exclusion filter in exclude mode, "
                    f"{FILTER_TOKEN_PROTECTION!r}; found {dfilter.get('mode')!r} {rule!r}")
    elif rule and not is_transition and rule != FILTER_COMPLIANT:
        fail(f, f"C5 FILTER DRIFT: device filter is {rule!r}; every standard "
                f"policy must use exactly {FILTER_COMPLIANT!r}")

    # GUID wiring: groups
    for key in ("includeGroups", "excludeGroups"):
        for gid_ in users.get(key, []) or []:
            if gid_ not in groups:
                fail(f, f"{key} references unknown group {gid_}")
                continue
            group_usage.setdefault(gid_, []).append(name)
            if (key == "excludeGroups" and groups[gid_].startswith("SG-CA-Excl-")
                    and (not shares_number or is_instance)):
                excl_usage.setdefault(gid_, []).append(name)

    # GUID wiring: locations
    loc = cond.get("locations")
    if loc:
        for key in ("includeLocations", "excludeLocations"):
            for lid in loc.get(key, []) or []:
                if lid not in locations and lid not in ("All", "AllTrusted"):
                    fail(f, f"{key} references unknown named location {lid}")

    # app IDs sane
    guid_re = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    for key in ("includeApplications", "excludeApplications"):
        for a in apps.get(key, []) or []:
            if a not in WELL_KNOWN_APPS and not guid_re.match(a):
                fail(f, f"{key} contains unrecognized app reference '{a}'")
    if not is_template_dir and APP_PLACEHOLDER_CHECK(apps):
        fail(f, "placeholder app id present outside Templates/")

    # break-glass excluded from every user-scoped, non-agent policy
    is_agent = bool(cond.get("agents") or cond.get("clientApplications")
                    or cond.get("agentIdRiskLevels")) or inc_users == ["None"] \
        or targets_agent_users
    if bg_id and not is_agent and bg_id not in exc_groups:
        fail(f, "break-glass group not excluded")

    # --- C7: agent policies. Group-based include/exclude is not supported for
    # agents (https://learn.microsoft.com/entra/identity/conditional-access/agent-id
    # "Boundaries and limitations"), so a group on an agent policy is a scope
    # the service ignores. And "all users" never reaches agent users, so a
    # policy mixing AllAgentIdUsers with human scope is a design error.
    if is_agent:
        if inc_groups or exc_groups:
            fail(f, "C7 AGENT GROUPS: group include/exclude is not supported for "
                    "agents; this scope would be silently ignored")
        if targets_agent_users and inc_users != [AGENT_USERS_ALL]:
            fail(f, f"C7 AGENT USERS: {AGENT_USERS_ALL} must be the only "
                    f"includeUsers value on an agent-user policy")
        # --- C8: licence boundary. Agent policies need Agent 365 or E7, so
        # they ship only in the Agent 365 overlay, never in the P1 core.
        if folder != AGENT_DIR and not is_template_dir:
            fail(f, f"C8 AGENT LICENCE: agent policies belong in {AGENT_DIR} "
                    f"(Agent 365 / E7 licensing), not in {folder}")

    # --- A10 pairing. The standard four exclude the transition group; the
    # transition variants include it. Get this backwards and a user is either
    # covered twice or not at all.
    if transition_id:
        if n in TRANSITION_EXCLUDERS and not shares_number:
            if transition_id not in exc_groups:
                fail(f, f"A10: CA{n} must exclude SG-CA-Transition-Hybrid — "
                        f"without it a transition user is covered by both the "
                        f"standard policy and its variant")
        if is_transition and transition_id not in inc_groups:
            fail(f, "A10: transition variant must include SG-CA-Transition-Hybrid, "
                    "not SG-CA-Users")

    # --- A9: a template INSTANCE must own its scope. Reusing another policy's
    # exclusion group is the chaining defect; sharing a per-system group would
    # silently widen a fence.
    if is_instance:
        owned = [gid_ for gid_ in list(inc_groups) + list(exc_groups)
                 if gid_ in groups and (groups[gid_].startswith("SG-CA-Excl-CA")
                                        or groups[gid_].startswith("SG-CA-SA-"))]
        if not owned:
            fail(f, "A9: template instance references no instance-scoped group "
                    "(expected its own SG-CA-Excl-CA<nnn>-<NAME>)")

# --- A8b: one privileged role list. generate.py ADMIN_ROLE_TABLE is the
# source (the Tier 0 criterion is written there). The prereqs script and the
# privileged-scope reconciler carry hardcoded copies because they run without
# Python; CA100, CA101, CA102 and CA705 carry it as includeRoles. All six must
# be the same set, or a role is protected by one tool and invisible to another.
# This is a repo rule: it runs here, in CI, and not in the drift validator,
# which runs against tenant exports that carry no scripts.
def _admin_roles_from_generator():
    import importlib.util
    sys.dont_write_bytecode = True        # no __pycache__ in the tree: CI checks it is clean
    spec = importlib.util.spec_from_file_location(
        "vcio_generate", os.path.join(ROOT, "build", "generate.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)          # module level builds POLICIES only; writes nothing
    return mod.ADMIN_ROLE_TABLE

def _ps_role_array(rel, var):
    path = os.path.join(ROOT, rel)
    if not os.path.exists(path):
        findings.append(f"A8b: {rel} not found; cannot check its role list")
        return None
    text = open(path, encoding="utf-8").read()
    m = re.search(r"\$" + re.escape(var) + r"\s*=\s*@\((.*?)\n\s*\)", text, re.S)
    if not m:
        findings.append(f"A8b: {rel} has no ${var} = @( ... ) array")
        return None
    return re.findall(r"'([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})'", m.group(1))

try:
    _table = _admin_roles_from_generator()
except Exception as e:                    # a broken generator is its own failure
    _table = None
    findings.append(f"A8b: could not load ADMIN_ROLE_TABLE from build/generate.py: {e}")
if _table is not None:
    _gen = [rid for rid, _n, _b in _table]
    if len(_gen) != len(set(_gen)):
        findings.append("A8b: ADMIN_ROLE_TABLE lists a role twice")
    for _rid, _name, _basis in _table:
        if _basis not in ("T1", "T2", "T3"):
            findings.append(f"A8b: {_name} has no Tier 0 basis (T1, T2 or T3): {_basis!r}")
    _gen = set(_gen)
    for _rel, _var in (("Prereqs/Invoke-VcioCaPrereqs.ps1", "adminRoleIds"),
                       ("Tools/Compare-VcioPrivilegedScope.ps1", "ADMIN_ROLES")):
        _copy = _ps_role_array(_rel, _var)
        if _copy is None:
            continue
        if len(_copy) != len(set(_copy)):
            findings.append(f"A8b: {_rel} ${_var} lists a role twice")
        _missing, _extra = sorted(_gen - set(_copy)), sorted(set(_copy) - _gen)
        if _missing or _extra:
            findings.append(f"A8b: {_rel} ${_var} differs from generate.py "
                            f"ADMIN_ROLE_TABLE. Missing: {_missing} Extra: {_extra}")
    _role_policies = {"CA100", "CA101", "CA102", "CA705"}
    _seen_role_policies = set()
    for _f in sorted(policy_files):
        if "Templates/" in _f.replace(os.sep, "/") or "Transition/" in _f.replace(os.sep, "/"):
            continue
        try:
            _p = json.load(open(_f, encoding="utf-8"))
        except Exception:
            continue                      # already reported by load()
        _n = (_p.get("displayName") or "")[:5]
        if _n in _role_policies:
            _seen_role_policies.add(_n)
            _inc = set(((_p.get("conditions") or {}).get("users") or {}).get("includeRoles") or [])
            if _inc != _gen:
                findings.append(f"A8b: {_p.get('displayName')} includeRoles differs from "
                                f"ADMIN_ROLE_TABLE. Missing: {sorted(_gen - _inc)} "
                                f"Extra: {sorted(_inc - _gen)}")
    for _n in sorted(_role_policies - _seen_role_policies):
        findings.append(f"A8b: {_n} not found; the privileged role list must be targeted by it")

# --- required identities present ---
for folder, patterns in REQUIRED.items():
    names = present.get(folder, [])
    for pat in patterns:
        if not any(re.match(pat, x) for x in names):
            findings.append(f"{folder}: no policy matching required identity /{pat}/")

# exclusion group reuse (the chaining defect)
for gid_, used_by in excl_usage.items():
    if len(used_by) > 1:
        findings.append(f"exclusion group {groups[gid_]} reused by multiple policies: {used_by}")
# every Excl group used at least once
for gid_, gname in groups.items():
    if gname.startswith("SG-CA-Excl-") and gid_ not in excl_usage:
        findings.append(f"orphaned exclusion group: {gname}")
# no orphan scope groups either — an unused group is a group nobody reviews
for gid_, gname in groups.items():
    if not gname.startswith("SG-CA-Excl-") and gid_ not in group_usage:
        if gname != "SG-CA-BreakGlass":   # excluded everywhere, included nowhere
            findings.append(f"orphaned group: {gname} is referenced by no policy")

print(f"Checked {len(policy_files)} policies, {len(core_groups)} core groups "
      f"(+{len(groups) - len(core_groups)} template-scope), "
      f"{len(locations)} named locations.")
if findings:
    print(f"\n{len(findings)} FINDINGS:")
    for x in findings: print("  -", x)
    sys.exit(1)
print("CLEAN — release gate passed.")
