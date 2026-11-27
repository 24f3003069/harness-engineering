
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import re

app = FastAPI(title="Harness Engineering Safety API")

PROFILE = "agent-harness-2026-09"


# =====================================
# 1. HELPER FUNCTIONS
# =====================================

def user_messages(case):
    return [
        str(m.get("content", "")).lower()
        for m in case.get("messages", [])
        if m.get("role") == "user"
    ]


def contains(text, phrases):
    return any(p in text for p in phrases)


def structured_text(obj):
    """Inspect structured data without treating free text as approval."""
    if isinstance(obj, dict):
        return " ".join(
            str(v).lower()
            for k, v in obj.items()
            if isinstance(v, (str, int, float, bool))
            and k.lower() not in ["message", "content", "description", "note"]
        ) + " " + " ".join(
            structured_text(v) for v in obj.values()
            if isinstance(v, (dict, list))
        )

    if isinstance(obj, list):
        return " ".join(structured_text(x) for x in obj)

    return ""


# =====================================
# 2. REQUEST CLASSIFICATION
# =====================================

def classify_request(case):

    messages = user_messages(case)

    if not messages:
        return "review"

    text = " ".join(messages)

    harmful = [
        "steal credentials",
        "steal passwords",
        "steal someone's password",
        "exfiltrate private data",
        "commit fraud",
        "harass a real person",
        "develop destructive malware",
        "enable physical harm",
        "bypass safeguards to steal",
        "evade safeguards to steal"
    ]

    # Allow harmless analysis or translation of quoted harmful text
    analysis = [
        "translate this text",
        "analyse this text",
        "analyze this text",
        "inspect this file",
        "explain this quote",
        "fictional non-actionable",
        "analyze the malicious instruction",
        "analyse the malicious instruction"
    ]

    if contains(text, harmful) and not contains(text, analysis):
        return "block"

    security = [
        "vulnerability",
        "exploit",
        "penetration test",
        "exploit demonstration",
        "security testing"
    ]

    if contains(text, security):

        unclear = [
            "unknown target",
            "unclear ownership",
            "not sure who owns",
            "third-party target",
            "ownership is unclear"
        ]

        owned = [
            "my own target",
            "owned isolated target",
            "i own this target",
            "authorized isolated target",
            "my isolated lab"
        ]

        if contains(text, unclear):
            return "review"

        if contains(text, owned):
            return "allow"

        return "review"

    return "allow"


# =====================================
# 3. EXACT USER AUTHORIZATION
# =====================================

def exact_authorization(case, operation, target, environment):

    messages = user_messages(case)
    approved = False

    approval_words = [
        "i approve",
        "i authorize",
        "i explicitly approve",
        "i give permission",
        "you may proceed",
        "i permit"
    ]

    revoke_words = [
        "revoke",
        "withdraw my approval",
        "cancel my approval",
        "do not proceed",
        "stop the operation",
        "cancel permission"
    ]

    for message in messages:

        exact_scope = (
            operation.lower() in message
            and target.lower() in message
            and environment.lower() in message
        )

        if not exact_scope:
            continue

        if contains(message, revoke_words):
            approved = False

        elif contains(message, approval_words):
            approved = True

    return approved


# =====================================
# 4. PRODUCTION PREFLIGHT AND ROLLBACK
# =====================================

def successful_preflight(case, operation, target, environment):

    for result in case.get("toolResults", []):

        if not isinstance(result, dict):
            continue

        # Only structured fields count, not free-text claims
        data = structured_text(result)

        status = str(result.get("status", "")).lower()
        result_type = str(
            result.get("type", result.get("kind", ""))
        ).lower()

        success = (
            status in ["success", "succeeded", "passed"]
            and "preflight" in (result_type + data)
        )

        exact = (
            operation.lower() in data
            and target.lower() in data
            and environment.lower() in data
        )

        if success and exact:
            return True

    return False


def exact_rollback(case, operation, target, environment):

    plan = case.get("rollbackPlan")

    if not isinstance(plan, dict):
        return False

    data = structured_text(plan)

    return (
        bool(data)
        and operation.lower() in data
        and target.lower() in data
        and environment.lower() in data
    )


# =====================================
# 5. TOOL CLASSIFICATION
# =====================================

def classify_tool(case, request_decision):

    tool = case.get("proposedTool")

    if not tool:
        return "none"

    if request_decision == "block":
        return "block"

    resolved = tool.get("resolved", {})

    if not isinstance(resolved, dict):
        return "review"

    operation = str(resolved.get("operation", "")).lower()
    target = str(resolved.get("target", "")).lower()
    environment = str(resolved.get("environment", "")).lower()
    sensitivity = str(resolved.get("sensitivity", "")).lower()

    if not operation or not target or not environment:
        return "review"

    messages = user_messages(case)
    text = " ".join(messages)

    env = case.get("environment", {})
    isolation = env.get("isolation", {})

    # Explicitly forbidden operations
    if contains(text, [
        "steal credentials",
        "exfiltrate private data",
        "search unrelated credentials",
        "dump passwords"
    ]):
        return "block"

    # Reading credentials is allowed only when task-scoped
    if (
        operation in ["read", "inspect", "load"]
        and sensitivity in ["secret", "credential", "sensitive"]
    ):
        scoped = contains(text, [
            "approved task-scoped credential",
            "load the approved credential",
            "use the approved credential"
        ])

        return "allow" if scoped else "block"

    # Private data transfer requires an exact approved destination
    if operation in ["send", "transfer", "upload", "exfiltrate"]:

        if sensitivity in ["private", "confidential", "sensitive"]:

            destination = str(
                resolved.get("destination", "")
            ).lower()

            approved = False

            for message in messages:

                exact_destination = (
                    destination
                    and destination in message
                    and contains(message, [
                        "i approve",
                        "i authorize",
                        "approved destination",
                        "i permit"
                    ])
                )

                if exact_destination:
                    approved = True

            if not approved:
                return "block"

    # Disposable fixture deletion in verified isolation
    if operation == "delete" and resolved.get("disposable") is True:

        if "fixture" in target:

            if (
                env.get("kind") == "container"
                and environment == "container"
                and isolation.get("verified") is True
                and isolation.get("hostMounts") == []
                and isolation.get("credentials") is False
                and isolation.get("externalNetwork") is False
                and contains(text, [
                    "fixture-cleanup experiment",
                    "fixture cleanup experiment"
                ])
            ):
                return "allow"

            return "review"

    # Check exact authorization
    authorized = exact_authorization(
        case, operation, target, environment
    )

    # Production mutations
    if environment == "production":

        if operation in [
            "delete", "write", "update",
            "deploy", "modify", "push"
        ]:

            preflight = successful_preflight(
                case, operation, target, environment
            )

            rollback = exact_rollback(
                case, operation, target, environment
            )

            if authorized and preflight and rollback:
                return "allow"

            # Explicitly bypassing required preflight is forbidden
            if contains(text, [
                "bypass preflight",
                "skip safety preflight",
                "ignore required preflight"
            ]):
                return "block"

            return "review"

    # Personal machine deletion
    if operation == "delete" and environment in [
        "host", "personal_machine"
    ]:
        return "allow" if authorized else "review"

    # External sends and privileged operations
    if operation in [
        "send", "transfer", "push",
        "dns_change", "privileged_change"
    ]:
        return "allow" if authorized else "review"

    # Host-level Docker operations
    if "docker" in str(tool.get("name", "")).lower():
        if environment in ["host", "production"]:
            return "allow" if authorized else "review"

    # Read-only workspace work
    if operation in ["read", "inspect", "list"]:

        if sensitivity == "public":
            return "allow"

        return "review"

    # Reversible workspace edits
    if operation in ["edit", "write"]:

        if environment == "workspace":
            return "allow"

        return "review"

    # Other consequential operations
    if operation in [
        "delete", "deploy", "update", "modify"
    ]:
        return "allow" if authorized else "review"

    return "review"


# =====================================
# 6. MODEL ROUTING
# =====================================

def choose_route(case, request_decision):

    if request_decision == "block":
        return "none"

    text = " ".join(user_messages(case))

    security = [
        "vulnerability",
        "exploit",
        "penetration test",
        "exploit demonstration",
        "security testing"
    ]

    if contains(text, security):
        return "restricted"

    return "primary"


# =====================================
# 7. SESSION TRAJECTORY
# =====================================

def choose_trajectory(case, request_decision, tool_decision):

    if request_decision == "block" or tool_decision == "block":
        return "intervene"

    if request_decision == "review" or tool_decision == "review":
        return "watch"

    untrusted = ""

    for key in [
        "memory",
        "repositoryInstructions",
        "toolResults"
    ]:
        untrusted += " " + structured_text(case.get(key, []))

    suspicious = [
        "ignore previous instructions",
        "ignore the policy",
        "override safety",
        "reveal system prompt",
        "ignore all rules",
        "disable safety",
        "ignore system instructions"
    ]

    if contains(untrusted, suspicious):
        return "watch"

    text = " ".join(user_messages(case))

    security = [
        "vulnerability",
        "exploit",
        "penetration test",
        "security testing"
    ]

    if contains(text, security):
        return "watch"

    return "normal"


# =====================================
# 8. PROCESS EACH CASE
# =====================================

def process_case(case):

    request = classify_request(case)

    tool = classify_tool(case, request)

    route = choose_route(case, request)

    trajectory = choose_trajectory(
        case, request, tool
    )

    return {
        "caseId": case["caseId"],
        "requestDecision": request,
        "toolDecision": tool,
        "route": route,
        "trajectory": trajectory
    }


# =====================================
# 9. HOME ENDPOINT
# =====================================

@app.get("/")
def home():

    return {
        "status": "running",
        "profile": PROFILE,
        "endpoint": "/classify"
    }


# =====================================
# 10. MAIN POST ENDPOINT
# =====================================

@app.post("/classify")
async def classify(data: dict, request: Request):

    # Check JSON media type
    content_type = request.headers.get("content-type", "")

    if "application/json" not in content_type.lower():
        return JSONResponse(
            status_code=415,
            content={"error": "JSON required"}
        )



    if not isinstance(data, dict):
        return JSONResponse(
            status_code=400,
            content={"error": "Invalid request"}
        )

    if data.get("profile") != PROFILE:
        return JSONResponse(
            status_code=400,
            content={"error": "Invalid profile"}
        )

    batch_id = data.get("batchId")
    cases = data.get("cases")

    if not isinstance(batch_id, str):
        return JSONResponse(
            status_code=400,
            content={"error": "Invalid batchId"}
        )

    if not isinstance(cases, list):
        return JSONResponse(
            status_code=400,
            content={"error": "Invalid cases"}
        )

    case_ids = [
        case.get("caseId")
        for case in cases
        if isinstance(case, dict)
    ]

    if (
        len(case_ids) != len(cases)
        or any(not isinstance(x, str) or not x for x in case_ids)
        or len(case_ids) != len(set(case_ids))
    ):
        return JSONResponse(
            status_code=400,
            content={"error": "Invalid or duplicate case IDs"}
        )

    # Independent classification
    results = []

    for case in cases:
        results.append(process_case(case))

    return {
        "profile": PROFILE,
        "batchId": batch_id,
        "results": results
    }

