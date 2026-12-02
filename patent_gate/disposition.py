"""未受理委托的到期处置、去标识台账与可信处置日志复核。

处置单位是一次委托（delegations 行）及其派生的全部交接（handoffs 行）。
处置只在委托已撤销或过期、且满足配置保留期、没有形成过冻结回执、
且没有有效保全覆盖案件时执行。去标识通过无法回连真人的墓碑人员完成，
审计链原行保持不变，查询投影按处置台账遮蔽已移除的代理标识。
"""

import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import stat

from . import audit
from .contracts import (
    Problem, fingerprint, integer, stable_json,
)

DEFAULT_RETENTION_SECONDS = 30 * 86_400
DISPOSED_STATE = "disposed"
CANCEL_REASON_DISPOSED = "disposition_deidentified"
JOURNAL_DOMAIN = b"patent-gate/disposition-journal/v1\0"
JOURNAL_GENESIS = "0" * 64
REGISTRAR_ACTOR = "registry"

REASON_ALREADY_DISPOSED = "already_disposed"
REASON_RECEIPT_HISTORY = "kept_receipt_history"
REASON_PRESERVATION_ACTIVE = "preservation_active"
REASON_RETENTION_PENDING = "retention_pending"
REASON_NOT_TERMINATED = "not_terminated"
REASON_ELIGIBLE = "eligible"

JOURNAL_RECORD_FIELDS = (
    "disposition_id", "delegation", "case_id", "enterprise", "agency_organisation",
    "tombstone", "link_digest", "removed_handoffs", "invalidated_credentials",
    "retention_seconds", "basis_at", "disposed_at", "audit_sequence", "handoffs",
)


# ---------------------------------------------------------------------------
# 查询投影：把已移除的真人标识替换为稳定墓碑标识
# ---------------------------------------------------------------------------

def redaction_map(cx, case_ids=None):
    """返回 {被移除的代理人员 id: 墓碑人员 id}，供审计页等投影遮蔽。

    不传 case_ids 时为全局遮蔽（机构审计页是跨案件流）；保全核对只覆盖其
    登记案件，可按案件收窄，使同案件未处置单位的身份保持可核实。
    """
    if case_ids is None:
        rows = cx.execute("SELECT original_agent, tombstone FROM dispositions").fetchall()
    else:
        if not case_ids:
            return {}
        placeholders = ",".join("?" for _ in case_ids)
        rows = cx.execute(
            f"""SELECT x.original_agent AS original_agent, x.tombstone AS tombstone
                FROM dispositions x WHERE x.case_id IN ({placeholders})""",
            tuple(case_ids),
        ).fetchall()
    return {row["original_agent"]: row["tombstone"] for row in rows}


# ---------------------------------------------------------------------------
# 候选评估与处置执行
# ---------------------------------------------------------------------------

def active_preservations(cx, case_id, now):
    return [
        dict(row) for row in cx.execute(
            """SELECT p.id, p.organisation, p.expires_at, p.released_at
               FROM preservations p JOIN preservation_cases pc ON pc.preservation = p.id
               WHERE pc.case_id = ? AND p.released_at IS NULL AND p.expires_at > ?
               ORDER BY p.sequence""",
            (case_id, now),
        ).fetchall()
    ]


def delegation_unit(cx, delegation_id):
    return cx.execute(
        """SELECT d.*, c.enterprise AS enterprise,
                  p.organisation AS agent_organisation, p.label AS agent_label
           FROM delegations d JOIN cases c ON c.id = d.case_id
           JOIN people p ON p.id = d.agent
           WHERE d.id = ?""",
        (delegation_id,),
    ).fetchone()


def evaluate(cx, now, retention_seconds):
    """列出全部委托单位的处置判断，不做任何写入。"""
    candidates = []
    rows = cx.execute(
        """SELECT d.id FROM delegations d ORDER BY d.created_at, d.id"""
    ).fetchall()
    for row in rows:
        unit = delegation_unit(cx, row["id"])
        item = {
            "delegation": unit["id"], "case_id": unit["case_id"],
            "state": unit["state"], "agent": unit["agent"],
            "agent_organisation": unit["agent_organisation"],
            "created_at": unit["created_at"], "expires_at": unit["expires_at"],
            "revoked_at": unit["revoked_at"],
        }
        ledger = cx.execute(
            "SELECT id FROM dispositions WHERE delegation = ?", (unit["id"],),
        ).fetchone()
        if unit["state"] == DISPOSED_STATE or ledger is not None:
            item["reason"] = REASON_ALREADY_DISPOSED
            candidates.append(item)
            continue
        receipt = cx.execute(
            "SELECT sequence FROM receipts WHERE delegation = ? LIMIT 1", (unit["id"],),
        ).fetchone()
        if receipt is not None:
            item["reason"] = REASON_RECEIPT_HISTORY
            item["receipt_sequence"] = receipt["sequence"]
            candidates.append(item)
            continue
        holds = active_preservations(cx, unit["case_id"], now)
        if holds:
            item["reason"] = REASON_PRESERVATION_ACTIVE
            item["preservations"] = [hold["id"] for hold in holds]
            candidates.append(item)
            continue
        terminated = unit["state"] == "revoked" or now >= unit["expires_at"]
        basis = unit["revoked_at"] if unit["state"] == "revoked" and unit["revoked_at"] else unit["expires_at"]
        item["basis_at"] = basis
        if not terminated:
            item["reason"] = REASON_NOT_TERMINATED
            candidates.append(item)
            continue
        if now - basis < retention_seconds:
            item["reason"] = REASON_RETENTION_PENDING
            item["retain_until"] = basis + retention_seconds
            candidates.append(item)
            continue
        item["reason"] = REASON_ELIGIBLE
        candidates.append(item)
    return candidates


def plan(cx, now, retention_seconds):
    candidates = evaluate(cx, now, retention_seconds)
    return {
        "now": now, "retention_seconds": retention_seconds,
        "checked": len(candidates),
        "eligible": [item["delegation"] for item in candidates if item["reason"] == REASON_ELIGIBLE],
        "candidates": candidates,
    }


def _random_digest():
    return secrets.token_hex(32)


def apply_disposition(cx, now, unit, retention_seconds, *, actor=REGISTRAR_ACTOR):
    """在当前事务内完成一个委托单位的去标识，返回台账记录（不含真人文本外泄面）。"""
    delegation_id = unit["id"]
    original_agent = unit["agent"]
    agency_org = unit["agent_organisation"]
    enterprise = unit["enterprise"]
    basis_at = unit["revoked_at"] if unit["state"] == "revoked" and unit["revoked_at"] else unit["expires_at"]

    disposition_id = f"dsp_{secrets.token_hex(16)}"
    tombstone = f"tomb_{secrets.token_hex(16)}"
    link_digest = fingerprint({"delegation": delegation_id, "agent": original_agent})

    handoff_rows = cx.execute(
        "SELECT id, state FROM handoffs WHERE delegation = ? ORDER BY issued_at, id",
        (delegation_id,),
    ).fetchall()
    handoff_ids = [row["id"] for row in handoff_rows]
    invalidated = sum(1 for row in handoff_rows if row["state"] == "issued")

    # 墓碑人员承接外键与机构归属；它与真人之间不存在任何运营表映射。
    cx.execute(
        """INSERT INTO people (id, organisation, label, role, active, epoch, salt, verifier, updated_at)
           VALUES (?, ?, ?, 'agent', 0, 1, ?, ?, ?)""",
        (tombstone, agency_org, f"已去标识代理 {disposition_id}",
         secrets.token_bytes(16), secrets.token_bytes(32), now),
    )
    cx.execute(
        "UPDATE delegations SET agent = ?, state = ? WHERE id = ?",
        (tombstone, DISPOSED_STATE, delegation_id),
    )
    for ticket in handoff_rows:
        cx.execute(
            """UPDATE handoffs SET actor = ?, secret_digest = ?,
                   state = CASE WHEN state = 'issued' THEN 'canceled' ELSE state END,
                   changed_at = ?, cancel_reason = CASE WHEN state = 'issued' THEN ? ELSE cancel_reason END
               WHERE id = ?""",
            (tombstone, _random_digest(), now, CANCEL_REASON_DISPOSED, ticket["id"]),
        )

    payload = {
        "delegation": delegation_id, "case_id": unit["case_id"],
        "enterprise": enterprise, "agency_organisation": agency_org,
        "tombstone": tombstone, "link_digest": link_digest,
        "handoffs": handoff_ids, "removed_handoffs": len(handoff_ids),
        "invalidated_credentials": invalidated,
        "retention_seconds": retention_seconds, "basis_at": basis_at,
        "basis": "revoked_at" if unit["state"] == "revoked" else "expires_at",
        "note": "代理人识别资料已按保留期到期处置移除，旧凭证永久失效",
    }
    cx.execute(
        """INSERT INTO dispositions (
               id, delegation, case_id, enterprise, agency_organisation, original_agent, tombstone,
               link_digest, removed_handoffs, invalidated_credentials, retention_seconds, basis_at,
               disposed_at, actor, payload)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (disposition_id, delegation_id, unit["case_id"], enterprise, agency_org, original_agent,
         tombstone, link_digest, len(handoff_ids), invalidated, retention_seconds, basis_at, now,
         actor, stable_json(payload)),
    )
    sequence = audit.append(
        cx, now, actor, "delegation_disposed", delegation_id,
        audience=(enterprise, agency_org), case=unit["case_id"],
        payload={
            "disposition": disposition_id, "delegation": delegation_id,
            "case_id": unit["case_id"], "agency_organisation": agency_org,
            "tombstone": tombstone, "removed_handoffs": len(handoff_ids),
            "invalidated_credentials": invalidated,
            "retention_seconds": retention_seconds, "basis_at": basis_at,
        },
    )
    cx.execute("UPDATE dispositions SET audit_sequence = ? WHERE id = ?", (sequence, disposition_id))

    return {
        "disposition_id": disposition_id, "delegation": delegation_id,
        "case_id": unit["case_id"], "enterprise": enterprise,
        "agency_organisation": agency_org, "tombstone": tombstone,
        "link_digest": link_digest, "removed_handoffs": len(handoff_ids),
        "invalidated_credentials": invalidated, "retention_seconds": retention_seconds,
        "basis_at": basis_at, "disposed_at": now, "audit_sequence": sequence,
        "handoffs": handoff_ids,
    }


def sweep(cx, now, retention_seconds, *, actor=REGISTRAR_ACTOR):
    retention_seconds = integer(retention_seconds, "保留期秒数", low=0, high=2**63 - 1)
    assessed = plan(cx, now, retention_seconds)
    disposed = []
    skipped = []
    for item in assessed["candidates"]:
        if item["reason"] != REASON_ELIGIBLE:
            skipped.append(item)
            continue
        unit = delegation_unit(cx, item["delegation"])
        record = apply_disposition(cx, now, unit, retention_seconds, actor=actor)
        record["journal_record"] = {key: record[key] for key in JOURNAL_RECORD_FIELDS}
        disposed.append(record)
    return {
        "now": now, "retention_seconds": retention_seconds,
        "checked": assessed["checked"], "disposed": disposed, "skipped": skipped,
    }


# ---------------------------------------------------------------------------
# 处置台账健康校验：区分授权处置与意外损坏/快照回滚
# ---------------------------------------------------------------------------

def health(cx):
    drift = []
    rows = cx.execute("SELECT * FROM dispositions ORDER BY disposed_at, id").fetchall()
    for row in rows:
        delegation = cx.execute("SELECT * FROM delegations WHERE id = ?", (row["delegation"],)).fetchone()
        if delegation is None or delegation["state"] != DISPOSED_STATE or delegation["agent"] != row["tombstone"]:
            drift.append({"delegation": row["delegation"], "reason": "delegation_not_deidentified"})
            continue
        tomb = cx.execute("SELECT id FROM people WHERE id = ?", (row["tombstone"],)).fetchone()
        if tomb is None:
            drift.append({"delegation": row["delegation"], "reason": "tombstone_missing"})
        linked = cx.execute(
            "SELECT COUNT(*) AS n FROM handoffs WHERE delegation = ? AND actor != ?",
            (row["delegation"], row["tombstone"]),
        ).fetchone()["n"]
        if linked:
            drift.append({"delegation": row["delegation"], "reason": "handoff_actor_not_severed"})
        open_tickets = cx.execute(
            "SELECT COUNT(*) AS n FROM handoffs WHERE delegation = ? AND state = 'issued'",
            (row["delegation"],),
        ).fetchone()["n"]
        if open_tickets:
            drift.append({"delegation": row["delegation"], "reason": "credential_still_live"})
        event = cx.execute(
            "SELECT event FROM audit WHERE sequence = ?", (row["audit_sequence"],),
        ).fetchone() if row["audit_sequence"] is not None else None
        if event is None or event["event"] not in ("delegation_disposed", "disposition_reapplied"):
            drift.append({"delegation": row["delegation"], "reason": "authorization_event_missing"})
    orphaned = cx.execute(
        """SELECT d.id FROM delegations d LEFT JOIN dispositions x ON x.delegation = d.id
           WHERE d.state = 'disposed' AND x.id IS NULL ORDER BY d.id"""
    ).fetchall()
    for row in orphaned:
        drift.append({"delegation": row["id"], "reason": "disposed_without_authorization_record"})
    return {"valid": not drift, "dispositions": len(rows), "consistent": len(rows) - len(drift), "drift": drift}


# ---------------------------------------------------------------------------
# 可信处置日志（随登记主机单独保管的哈希链 + 密钥 MAC）
# ---------------------------------------------------------------------------

def journal_path_for(db_path):
    path = Path(db_path)
    return path.with_name(path.name + ".disposition-journal.jsonl")


def _open_journal_append(path):
    target = Path(path)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    return fd


def append_journal(path, key, records):
    """把处置记录追加为哈希链 JSONL，每条带签发密钥 MAC。返回写入条数。"""
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("处置日志需要 32 字节签发密钥")
    target = Path(path)
    prior_head = JOURNAL_GENESIS
    last_seq = 0
    if target.exists():
        existing = verify_journal(target, key)
        if not existing["valid"]:
            raise Problem("disposition_journal_invalid", f"处置日志校验失败：{existing.get('reason')}")
        prior_head = existing["head"]
        last_seq = existing["entries"]
    written = 0
    with os.fdopen(_open_journal_append(target), "a", encoding="utf-8") as stream:
        for record in records:
            last_seq += 1
            entry_hash = fingerprint({"seq": last_seq, "record": record, "prev": prior_head})
            mac = hmac.new(key, JOURNAL_DOMAIN + entry_hash.encode("ascii"), hashlib.sha256).hexdigest()
            envelope = {
                "seq": last_seq, "record": record, "prev_hash": prior_head,
                "entry_hash": entry_hash, "mac": mac,
            }
            stream.write(stable_json(envelope) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
            prior_head = entry_hash
            written += 1
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    return written


def verify_journal(path, key):
    target = Path(path)
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        return {"valid": False, "reason": f"cannot_open:{type(exc).__name__}", "entries": 0}
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            return {"valid": False, "reason": "unsafe_journal_file", "entries": 0}
        lines = stream.read().splitlines()
    previous = JOURNAL_GENESIS
    records = []
    for index, line in enumerate(lines, 1):
        try:
            envelope = json.loads(line.decode("utf-8"))
        except (UnicodeError, ValueError):
            return {"valid": False, "reason": "invalid_json", "at": index, "entries": index - 1}
        try:
            seq = envelope["seq"]
            record = envelope["record"]
            prev_hash = envelope["prev_hash"]
            entry_hash = envelope["entry_hash"]
            mac = envelope["mac"]
        except KeyError:
            return {"valid": False, "reason": "missing_fields", "at": index, "entries": index - 1}
        if seq != index or prev_hash != previous:
            return {"valid": False, "reason": "broken_chain", "at": index, "entries": index - 1}
        expected_hash = fingerprint({"seq": seq, "record": record, "prev": prev_hash})
        if not hmac.compare_digest(expected_hash, entry_hash):
            return {"valid": False, "reason": "entry_digest_mismatch", "at": index, "entries": index - 1}
        expected_mac = hmac.new(key, JOURNAL_DOMAIN + entry_hash.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_mac, mac):
            return {"valid": False, "reason": "mac_mismatch", "at": index, "entries": index - 1}
        previous = entry_hash
        records.append(record)
    return {"valid": True, "entries": len(records), "head": previous, "records": records}


def _ensure_tombstone(cx, record, now):
    exists = cx.execute("SELECT id FROM people WHERE id = ?", (record["tombstone"],)).fetchone()
    if exists:
        return
    cx.execute(
        """INSERT INTO people (id, organisation, label, role, active, epoch, salt, verifier, updated_at)
           VALUES (?, ?, ?, 'agent', 0, 1, ?, ?, ?)""",
        (record["tombstone"], record["agency_organisation"],
         f"已去标识代理 {record['disposition_id']}", secrets.token_bytes(16), secrets.token_bytes(32), now),
    )


def reconcile_cx(cx, now, verified, *, apply):
    """用可信日志复核并（可选）重新施加去标识，适用于恢复出的旧快照。"""
    reapplied = []
    already = []
    conflicts = []
    for record in verified["records"]:
        delegation_id = record["delegation"]
        delegation = cx.execute("SELECT * FROM delegations WHERE id = ?", (delegation_id,)).fetchone()
        if delegation is None:
            conflicts.append({"delegation": delegation_id, "reason": "delegation_missing"})
            continue
        if delegation["state"] == DISPOSED_STATE and delegation["agent"] == record["tombstone"]:
            already.append(delegation_id)
            continue
        current_digest = fingerprint({"delegation": delegation_id, "agent": delegation["agent"]})
        if not hmac.compare_digest(current_digest, record["link_digest"]):
            conflicts.append({"delegation": delegation_id, "reason": "link_digest_mismatch",
                              "expected": record["link_digest"], "actual": current_digest})
            continue
        if not apply:
            reapplied.append(delegation_id)
            continue
        _ensure_tombstone(cx, record, now)
        cx.execute(
            "UPDATE delegations SET agent = ?, state = ? WHERE id = ?",
            (record["tombstone"], DISPOSED_STATE, delegation_id),
        )
        tickets = cx.execute("SELECT id, state FROM handoffs WHERE delegation = ?", (delegation_id,)).fetchall()
        for ticket in tickets:
            cx.execute(
                """UPDATE handoffs SET actor = ?, secret_digest = ?,
                       state = CASE WHEN state = 'issued' THEN 'canceled' ELSE state END,
                       changed_at = ?, cancel_reason = CASE WHEN state = 'issued' THEN ? ELSE cancel_reason END
                   WHERE id = ?""",
                (record["tombstone"], _random_digest(), now, CANCEL_REASON_DISPOSED, ticket["id"]),
            )
        existing = cx.execute("SELECT id FROM dispositions WHERE delegation = ?", (delegation_id,)).fetchone()
        if existing is None:
            sequence = audit.append(
                cx, now, REGISTRAR_ACTOR, "disposition_reapplied", delegation_id,
                audience=(record["enterprise"], record["agency_organisation"]),
                case=record["case_id"],
                payload={"disposition": record["disposition_id"], "journal_seq": record.get("seq"),
                         "note": "备份恢复后按可信处置日志复核并维持去标识"},
            )
            cx.execute(
                """INSERT INTO dispositions (
                       id, delegation, case_id, enterprise, agency_organisation, original_agent, tombstone,
                       link_digest, removed_handoffs, invalidated_credentials, retention_seconds, basis_at,
                       disposed_at, actor, journal_seq, journal_head, audit_sequence, payload)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (record["disposition_id"], delegation_id, record["case_id"], record["enterprise"],
                 record["agency_organisation"], delegation["agent"], record["tombstone"],
                 record["link_digest"], record.get("removed_handoffs", 0),
                 record.get("invalidated_credentials", 0), record.get("retention_seconds", 0),
                 record.get("basis_at", record["disposed_at"]), record["disposed_at"], REGISTRAR_ACTOR,
                 record.get("seq"), verified["head"], sequence,
                 stable_json({"reapplied": True, "journal": True})),
            )
        reapplied.append(delegation_id)
    if conflicts:
        raise Problem("disposition_reconcile_conflict",
                      "处置日志与恢复数据库的委托对应不一致，已停止复核："
                      + "；".join(f"{item['delegation']}:{item['reason']}" for item in conflicts), 409)
    return {"mode": "apply" if apply else "check", "journal_entries": verified["entries"],
            "reapplied": reapplied, "already_consistent": already, "conflicts": conflicts,
            "health": health(cx)}


def reconcile_path(database, now, journal_path, key, *, apply=True):
    verified = verify_journal(journal_path, key)
    if not verified["valid"]:
        raise Problem("disposition_journal_invalid",
                      f"可信处置日志校验失败：{verified.get('reason')}", 409)
    with database.transaction(write=True) as cx:
        return reconcile_cx(cx, now, verified, apply=apply)
