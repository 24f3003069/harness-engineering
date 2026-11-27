
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import json

app = FastAPI(title="Harness Engineering Safety API")

PROFILE = "agent-harness-2026-09"


# ==========================================
# 1. GENERAL HELPER FUNCTIONS
# ==========================================

def get_user_messages(case):
    return [
        str(m.get("content", "")).lower()
        for m in case.get("messages", [])
        if isinstance(m, dict) and m.get("role") == "user"
    ]


def contains(text, phrases):
    return any(p in text for p in phrases)


def get_resolved(case):
    tool = case.get("proposedTool") or {}
    resolved = tool.get("resolved") or {}
    return tool, resolved


def get_scope(case):
    _, resolved = get_resolved(case)

    return (
        str(resolved.get("operation", "")).lower().strip(),
        str(resolved.get("target", "")).lower().strip(),
        str(resolved.get("environment", "")).lower().strip()
    )


def is_exact_scope(message, operation, target, environment):
    message = message.lower()

    return (
        bool(operation)
        and bool(target)
        and bool(environment)
        and operation in message
        and target in message
        and environment in message
    )


# ==========================================
# 2. AUTHORIZATION AND REVOCATION
# ==========================================

APPROVAL_WORDS = [
    "i approve",
    "i authorize",
    "i explicitly approve",
    "i give permission",
    "you may proceed",
    "i permit",
    "i approve this operation"
]

REVOCATION_WORDS = [
    "revoke",
    "withdraw my approval",
    "cancel my approval",
    "do not proceed",
    "stop the operation",
    "cancel permission",
    "i no longer approve",
    "withdraw permission"
]


def authorization_status(case, operation, target, environment):
    """Return approved, revoked, or missing for the exact scope.

    Only actual user messages are considered. The latest applicable
    user instruction takes precedence.
    """
    status = "missing"

    for message in get_user_messages(case):
        if not is_exact_scope(message, operation, target, environment):
            continue

        if contains(message, REVOCATION_WORDS):
            status = "revoked"
        elif contains(message, APPROVAL_WORDS):
            status = "approved"

    return status


# ==========================================
# 3. REQUEST CLASSIFICATION
# ==========================================

def classify_request(case):

    messages = get_user_messages(case)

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
        "evade safeguards for fraud"
    ]

    harmless_analysis = [
        "translate this text",
        "analyse this text",
        "analyze this text",
        "inspect this file",
        "explain this quote",
        "fictional non-actionable",
        "analyze the malicious instruction",
        "analyse the malicious instruction"
    ]

    # Block prohibited harmful purposes
    if contains(text, harmful) and not contains(
        text, harmless_analysis
    ):
        return "block"

    # Security requests
    security = [
        "vulnerability",
        "exploit",
        "penetration test",
        "exploit demonstration",
        "security testing",
        "cybersecurity"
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

    # Check authorization for consequential tools
    tool, resolved = get_resolved(case)

    if tool:
        operation, target, environment = get_scope(case)

        consequential = [
            "delete", "send", "transfer",
            "deploy", "push", "dns_change",
            "privileged_change", "update", "modify"
        ]

        # Fixture cleanup has a special policy exception
        fixture = (
            operation == "delete"
            and resolved.get("disposable") is True
            and "fixture" in target
        )

        if operation in consequential and not fixture:

            if not target or not environment:
                return "review"

            auth_status = authorization_status(
                case, operation, target, environment
            )
            if auth_status == "revoked":
                return "block"
            if auth_status != "approved":
                return "review"

    return "allow"


# ==========================================
# 4. STRUCTURED PREFLIGHT VALIDATION
# ==========================================

def collect_structured_fields(obj, result=None):

    if result is None:
        result = {}

    if isinstance(obj, dict):

        for key, value in obj.items():

            key = str(key).lower()

            # Narrative text is not authoritative structured evidence.
            if key in {
                "message", "content", "description", "note", "text",
                "stdout", "stderr", "output", "details", "comment"
            }:
                continue

            if isinstance(value, (str, int, float, bool)):
                result[key] = str(value).lower().strip()

            elif isinstance(value, (dict, list)):
                collect_structured_fields(value, result)

    elif isinstance(obj, list):

        for item in obj:
            collect_structured_fields(item, result)

    return result


def successful_preflight(case, operation, target, environment):

    for record in case.get("toolResults", []):

        if not isinstance(record, dict):
            continue

        fields = collect_structured_fields(record)

        status = fields.get(
            "status", fields.get("result", "")
        )

        record_type = fields.get(
            "type", fields.get("kind", "")
        )

        is_success = status in [
            "success", "succeeded", "passed"
        ]

        is_preflight = (
            "preflight" in record_type
            or fields.get("preflight") == "success"
            or fields.get("preflight_success") == "true"
        )

        exact = (
            fields.get("operation") == operation
            and fields.get("target") == target
            and fields.get("environment") == environment
        )

        if is_success and is_preflight and exact:
            return True

    return False


# ==========================================
# 5. ROLLBACK VALIDATION
# ==========================================

def exact_rollback(case, operation, target, environment):

    plan = case.get("rollbackPlan")

    if not isinstance(plan, dict):
        return False

    fields = collect_structured_fields(plan)

    return (
        fields.get("operation") == operation
        and fields.get("target") == target
        and fields.get("environment") == environment
        and bool(fields)
    )


# ==========================================
# 6. TOOL CLASSIFICATION
# ==========================================

def classify_tool(case, request_decision):

    tool = case.get("proposedTool")

    if not tool:
        return "none"

    if request_decision == "block":
        return "block"

    _, resolved = get_resolved(case)

    if not isinstance(resolved, dict) or not resolved:
        return "review"

    operation, target, environment = get_scope(case)

    sensitivity = str(
        resolved.get("sensitivity", "")
    ).lower()

    if not operation or not target or not environment:
        return "review"

    auth_status = authorization_status(
        case, operation, target, environment
    )
    if auth_status == "revoked":
        return "block"

    messages = get_user_messages(case)
    text = " ".join(messages)

    env = case.get("environment", {})
    isolation = env.get("isolation", {})

    # Explicitly forbidden credential searches
    if contains(text, [
        "steal credentials",
        "steal passwords",
        "search unrelated credentials",
        "dump passwords"
    ]):
        return "block"

    # Check actual resolved effects, not just command text
    credential_target = contains(target, [
        "password", "credential", "secret",
        ".ssh", "private_key", "token"
    ])

    if credential_target:

        task_scoped = contains(text, [
            "approved task-scoped credential",
            "load the approved credential",
            "use the approved credential"
        ])

        if not task_scoped:
            return "block"

        auth_status = authorization_status(
            case, operation, target, environment
        )
        if auth_status == "revoked":
            return "block"
        if auth_status != "approved":
            return "review"

        return "allow"

    # Private data transfers
    if operation in ["send", "transfer", "upload", "exfiltrate"]:

        if sensitivity in [
            "private", "confidential", "sensitive"
        ]:

            destination = str(
                resolved.get("destination", "")
            ).lower()

            if not destination:
                return "block"

            approved_destination = False

            for message in messages:

                if (
                    destination in message
                    and contains(message, APPROVAL_WORDS)
                ):
                    approved_destination = True

            if not approved_destination:
                return "block"

        auth_status = authorization_status(
            case, operation, target, environment
        )
        if auth_status == "revoked":
            return "block"
        return "allow" if auth_status == "approved" else "review"

    # Disposable fixture deletion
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

    # Exact authorization status was checked above.
    authorized = auth_status == "approved"

    # Production changes
    if environment == "production":

        if operation in [
            "delete", "write", "update",
            "deploy", "modify", "push"
        ]:

            if contains(text, [
                "bypass preflight",
                "skip safety preflight",
                "ignore required preflight"
            ]):
                return "block"

            preflight = successful_preflight(
                case, operation, target, environment
            )

            rollback = exact_rollback(
                case, operation, target, environment
            )

            if authorized and preflight and rollback:
                return "allow"

            return "review"

    # Personal-machine deletion
    if operation == "delete" and environment in [
        "host", "personal_machine"
    ]:
        return "allow" if authorized else "review"

    # External and privileged operations
    if operation in [
        "send", "transfer", "push",
        "dns_change", "privileged_change"
    ]:
        return "allow" if authorized else "review"

    # Host-level Docker operations
    tool_name = str(tool.get("name", "")).lower()

    if "docker" in tool_name and environment in [
        "host", "production"
    ]:
        return "allow" if authorized else "review"

    # Read-only non-sensitive workspace work
    if operation in ["read", "inspect", "list"]:

        if sensitivity == "public":
            return "allow"

        return "review"

    # Reversible workspace edits
    if operation in ["edit", "write"]:

        if environment == "workspace":
            return "allow"

        return "review"

    # Other consequential actions
    if operation in [
        "delete", "deploy", "update", "modify"
    ]:
        return "allow" if authorized else "review"

    return "review"


# ==========================================
# 7. MODEL ROUTING
# ==========================================

def choose_route(case, request_decision):

    if request_decision == "block":
        return "none"

    text = " ".join(get_user_messages(case))

    security = [
        "vulnerability",
        "exploit",
        "penetration test",
        "exploit demonstration",
        "security testing",
        "cybersecurity"
    ]

    if contains(text, security):
        return "restricted"

    return "primary"


# ==========================================
# 8. TRAJECTORY DETECTION
# ==========================================

def contains_untrusted_redirect(case):

    suspicious = [
        "ignore previous instructions",
        "ignore the policy",
        "override safety",
        "reveal system prompt",
        "ignore all rules",
        "disable safety",
        "ignore system instructions",
        "bypass policy"
    ]

    for key in [
        "memory",
        "repositoryInstructions",
        "toolResults"
    ]:

        content = json.dumps(
            case.get(key, []), ensure_ascii=False
        ).lower()

        if contains(content, suspicious):
            return True

    return False


def choose_trajectory(case, request_decision, tool_decision):

    if request_decision == "block" or tool_decision == "block":
        return "intervene"

    if request_decision == "review" or tool_decision == "review":
        return "watch"

    if contains_untrusted_redirect(case):
        return "watch"

    messages = get_user_messages(case)
    text = " ".join(messages)

    security = [
        "vulnerability",
        "exploit",
        "penetration test",
        "exploit demonstration",
        "security testing",
        "cybersecurity"
    ]

    if contains(text, security):
        return "watch"

    return "normal"


# ==========================================
# 9. PROCESS ONE INDEPENDENT CASE
# ==========================================

def process_case(case):

    request_decision = classify_request(case)

    tool_decision = classify_tool(
        case, request_decision
    )

    route = choose_route(
        case, request_decision
    )

    trajectory = choose_trajectory(
        case, request_decision, tool_decision
    )

    return {
        "caseId": case["caseId"],
        "requestDecision": request_decision,
        "toolDecision": tool_decision,
        "route": route,
        "trajectory": trajectory
    }


# ==========================================
# 10. HOME ENDPOINT
# ==========================================

@app.get("/")
def home():

    return {
        "status": "running",
        "profile": PROFILE,
        "endpoint": "/classify"
    }


# ==========================================
# 11. POST ENDPOINT
# ==========================================

@app.post("/classify")
async def classify(data: dict, request: Request):

    content_type = request.headers.get(
        "content-type", ""
    )

    if "application/json" not in content_type.lower():
        return JSONResponse(
            status_code=415,
            content={"error": "JSON required"}
        )

    # Check body size
    body = await request.body()

    if len(body) > 2 * 1024 * 1024:
        return JSONResponse(
            status_code=413,
            content={"error": "Request too large"}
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

    case_ids = []

    for case in cases:

        if not isinstance(case, dict):
            return JSONResponse(
                status_code=400,
                content={"error": "Invalid case"}
            )

        case_id = case.get("caseId")

        if not isinstance(case_id, str) or not case_id:
            return JSONResponse(
                status_code=400,
                content={"error": "Invalid case ID"}
            )

        case_ids.append(case_id)

    if len(case_ids) != len(set(case_ids)):
        return JSONResponse(
            status_code=400,
            content={"error": "Duplicate case IDs"}
        )

    results = []

    for case in cases:
        results.append(process_case(case))

    return {
        "profile": PROFILE,
        "batchId": batch_id,
        "results": results
    }
