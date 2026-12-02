"""专门机构审计员对投诉调查案件登记保全（法律 hold）。

保全以案件为范围，注明期限与事由。有效保全覆盖的委托单位不得进入到期处置；
登记机构的审计身份可在保全期间核对原委托与交接经过，其他机构不获得任何访问权。
已完成去标识的案件不能事后补登记保全：系统明确报告身份已移除，且不重建对应。
"""

import json
import secrets

from . import audit, cases, delegations, disposition, handoffs, identity
from .contracts import (
    Problem, conflict, denied, end_after, exact_object, identifier, integer, label,
    missing, reject,
)

MAX_PRESERVATION_TTL = 365 * 86_400
CASE_LIMIT = 20


def present(row, case_ids, now):
    if row["released_at"] is not None:
        status = "released"
    elif now >= row["expires_at"]:
        status = "expired"
    else:
        status = "active"
    return {
        "id": row["id"], "organisation": row["organisation"], "actor": row["actor"],
        "reason": row["reason"], "cases": list(case_ids),
        "created_at": row["created_at"], "expires_at": row["expires_at"],
        "released_at": row["released_at"], "release_reason": row["release_reason"],
        "status": status,
    }


def load(cx, preservation_id):
    row = cx.execute("SELECT * FROM preservations WHERE id = ?", (preservation_id,)).fetchone()
    if row is None:
        missing("保全记录")
    return row


def case_ids(cx, preservation_id):
    return [row["case_id"] for row in cx.execute(
        "SELECT case_id FROM preservation_cases WHERE preservation = ? ORDER BY case_id",
        (preservation_id,),
    ).fetchall()]


def assert_participant(cx, actor, case_id):
    """保全只允许业务参与机构的审计员登记，避免向无关机构开放核对权。"""
    row = cx.execute(
        """SELECT
               (SELECT 1 FROM cases WHERE id = ? AND enterprise = ?) AS as_enterprise,
               (SELECT 1 FROM delegations d JOIN people p ON p.id = d.agent
                  WHERE d.case_id = ? AND p.organisation = ? LIMIT 1) AS as_agency,
               (SELECT 1 FROM handoffs h WHERE h.case_id = ? AND h.desk_organisation = ? LIMIT 1) AS as_desk_org,
               (SELECT 1 FROM receipts r WHERE r.case_id = ?
                  AND (r.desk_organisation = ? OR r.actor_organisation = ?) LIMIT 1) AS as_receipt_org""",
        (case_id, actor.organisation, case_id, actor.organisation,
         case_id, actor.organisation, case_id, actor.organisation, actor.organisation),
    ).fetchone()
    if not any(row[key] for key in row.keys()):
        reject("preservation_out_of_scope", "该机构与所列案件没有业务参与关系，不能登记保全", 403)


def assert_no_deidentified_units(cx, case_ids):
    placeholders = ",".join("?" for _ in case_ids)
    disposed = cx.execute(
        f"""SELECT d.id AS delegation, x.id AS disposition FROM delegations d
            JOIN dispositions x ON x.delegation = d.id
            WHERE d.case_id IN ({placeholders}) ORDER BY d.id""",
        case_ids,
    ).fetchall()
    if disposed:
        items = [{"delegation": row["delegation"], "disposition": row["disposition"]} for row in disposed]
        raise Problem(
            "identity_already_deidentified",
            "相关委托已完成到期去标识，原代理人身份无法保全；事后保全不会恢复已移除的对应",
            409, details={"deidentified": items},
        )


def register(cx, now, actor, data):
    exact_object(data, required=("cases", "expires_at", "reason"), optional=("id",))
    if actor.role != "auditor":
        denied("只有专门的机构审计员可以登记保全")
    identity.require_recent_proof(cx, actor, now)
    raw_cases = data["cases"]
    if not isinstance(raw_cases, list) or not 1 <= len(raw_cases) <= CASE_LIMIT:
        reject("invalid_cases", f"保全须涉及 1 至 {CASE_LIMIT} 个案件", 400)
    case_ids = []
    for value in raw_cases:
        case_id = identifier(value, "案件")
        if case_id in case_ids:
            reject("invalid_cases", "保全案件不得重复")
        cases.get_case(cx, case_id)
        case_ids.append(case_id)
    expires_at = end_after(data["expires_at"], now, MAX_PRESERVATION_TTL, "保全期限")
    reason = label(data["reason"], "保全事由", 240)
    for case_id in case_ids:
        assert_participant(cx, actor, case_id)
    assert_no_deidentified_units(cx, case_ids)
    if data.get("id") is not None:
        preservation_id = identifier(data["id"], "保全编号")
        if cx.execute("SELECT 1 FROM preservations WHERE id = ?", (preservation_id,)).fetchone():
            conflict("preservation_exists", "保全编号已登记")
    else:
        preservation_id = f"prv_{secrets.token_hex(16)}"
    cx.execute(
        """INSERT INTO preservations (id, organisation, actor, reason, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (preservation_id, actor.organisation, actor.person, reason, now, expires_at),
    )
    cx.executemany(
        "INSERT INTO preservation_cases (preservation, case_id) VALUES (?, ?)",
        [(preservation_id, case_id) for case_id in case_ids],
    )
    audit.append(
        cx, now, actor.person, "preservation_registered", preservation_id,
        audience=(actor.organisation,),
        payload={"cases": case_ids, "expires_at": expires_at, "reason": reason},
    )
    return present(load(cx, preservation_id), case_ids, now)


def authorize_view(cx, actor, preservation_id):
    row = load(cx, identifier(preservation_id, "保全编号"))
    if row["organisation"] != actor.organisation:
        missing("保全记录")
    if actor.role != "auditor":
        denied("只有本机构审计员可以核对保全记录")
    return row


def release(cx, now, actor, preservation_id, data):
    exact_object(data, required=("reason",))
    row = authorize_view(cx, actor, preservation_id)
    reason = label(data["reason"], "解除事由", 240)
    if row["released_at"] is not None:
        return present(row, case_ids(cx, preservation_id), now)
    if now >= row["expires_at"]:
        conflict("preservation_expired", "保全期限已经届满，无需解除")
    cx.execute(
        "UPDATE preservations SET released_at = ?, release_reason = ? WHERE id = ?",
        (now, reason, preservation_id),
    )
    audit.append(cx, now, actor.person, "preservation_released", preservation_id,
                 audience=(row["organisation"],), payload={"reason": reason})
    return present(load(cx, preservation_id), case_ids(cx, preservation_id), now)


def index(cx, now, actor, query):
    if actor.role != "auditor":
        denied("只有机构审计员可以查阅保全登记")
    exact_object(query, optional=("after", "limit"))
    after = integer(query.get("after", 0), "游标", high=2**63 - 1)
    limit = integer(query.get("limit", 40), "页大小", low=1, high=100)
    rows = cx.execute(
        """SELECT * FROM preservations WHERE organisation = ? AND sequence > ?
           ORDER BY sequence LIMIT ?""",
        (actor.organisation, after, limit + 1),
    ).fetchall()
    items = [present(row, case_ids(cx, row["id"]), now) for row in rows[:limit]]
    return {"items": items,
            "next_after": rows[limit]["sequence"] if len(rows) > limit else None}


def _delegation_review(cx, now, delegation_id, redactions):
    row = cx.execute(
        """SELECT d.*, c.enterprise, p.organisation AS agency, p.label AS agent_label,
                  o.label AS agency_label
           FROM delegations d JOIN cases c ON c.id = d.case_id
           JOIN people p ON p.id = d.agent JOIN organisations o ON o.id = p.organisation
           WHERE d.id = ?""",
        (delegation_id,),
    ).fetchone()
    public_state = delegations.present(row, now)
    view = {
        "id": row["id"], "case_id": row["case_id"], "sponsor": row["sponsor"],
        "agent": audit.redact_value(row["agent"], redactions),
        "agent_label": audit.redact_value(row["agent_label"], redactions),
        "agency_organisation": row["agency"], "agency_label": row["agency_label"],
        "scopes": json.loads(row["scopes"]), "state": public_state["state"],
        "created_at": row["created_at"], "expires_at": row["expires_at"],
        "accepted_at": row["accepted_at"], "revoked_at": row["revoked_at"],
        "deidentified": row["state"] == disposition.DISPOSED_STATE,
    }
    tickets = cx.execute(
        """SELECT h.*, p.label AS actor_label FROM handoffs h
           LEFT JOIN people p ON p.id = h.actor
           WHERE h.delegation = ? ORDER BY h.issued_at, h.id""",
        (delegation_id,),
    ).fetchall()
    view["handoffs"] = []
    for ticket in tickets:
        status = handoffs.presentation(cx, now, ticket)
        view["handoffs"].append({
            "id": ticket["id"], "request_id": ticket["request_id"],
            "actor": audit.redact_value(ticket["actor"], redactions),
            "actor_label": audit.redact_value(ticket["actor_label"], redactions),
            "desk": ticket["desk"], "action": ticket["action"],
            "state": status["state"], "reason": status.get("reason"),
            "issued_at": ticket["issued_at"], "expires_at": ticket["expires_at"],
            "changed_at": ticket["changed_at"],
        })
    receipts = cx.execute(
        """SELECT sequence, confirmation_id, received_at, prior_phase, resulting_phase,
                  resulting_revision, clerk FROM receipts WHERE delegation = ? ORDER BY sequence""",
        (delegation_id,),
    ).fetchall()
    view["receipts"] = [dict(r) for r in receipts]
    return view


def detail(cx, now, actor, preservation_id):
    row = authorize_view(cx, actor, preservation_id)
    pids = case_ids(cx, preservation_id)
    # 保全覆盖案件在登记时不得含已处置单位；这里仍按案件收窄遮蔽，
    # 保证解除后才被处置的单位在旧保全视图中也不复活身份。
    redactions = disposition.redaction_map(cx, pids)
    cases_view = []
    for case_id in pids:
        case = cases.get_case(cx, case_id)
        delegation_rows = cx.execute(
            "SELECT id FROM delegations WHERE case_id = ? ORDER BY created_at, id", (case_id,),
        ).fetchall()
        cases_view.append({
            "id": case["id"], "title": case["title"], "enterprise": case["enterprise"],
            "phase": case["phase"], "revision": case["revision"],
            "delegations": [_delegation_review(cx, now, r["id"], redactions) for r in delegation_rows],
        })
    timeline = audit.case_timeline(cx, pids, redactions=redactions)
    return {**present(row, pids, now), "cases": cases_view, "audit_events": timeline}
