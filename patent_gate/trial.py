"""同一次试办：处置一项未受理委托、留下一项保全案件和一项受理回执案件，
并在重开备份后核对各自的查询边界与旧快照复核。

全部使用合成机构、人员、投诉事由和可推进的时钟，数据库与日志都在临时目录内。
"""

import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory

from . import disposition, evidence, recovery, registry
from .contracts import Problem, stable_json
from .demo import local_fixture
from .service import Service
from .storage import Database

TRIAL_REGION = "sample-county"
RETENTION_SECONDS = 86_400
REOPEN_PASSPHRASE = "reopened-synthetic-passphrase-007"
AUDITOR_PW = "trial-auditor-passphrase-007"
OUTSIDE_PW = "trial-outside-passphrase-007"
CENTER_AUDIT_PW = "trial-center-audit-pass-007"
DISP_AGENT_PW = "trial-disp-agent-passphrase-007"
HOLD_AGENT_PW = "trial-hold-agent-passphrase-007"


class Clock:
    def __init__(self, value=1_800_000_000):
        self.value = value

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += seconds


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def trial_roster():
    roster, passwords = local_fixture()
    roster["organisations"].append({"id": "outside-factory", "label": "外部合成工厂", "kind": "enterprise"})
    roster["people"].extend([
        {"id": "disp-agent", "organisation": "sample-agency", "label": "待处置单位代理员",
         "role": "agent", "password": DISP_AGENT_PW},
        {"id": "hold-agent", "organisation": "sample-agency", "label": "保全案件代理员",
         "role": "agent", "password": HOLD_AGENT_PW},
        {"id": "agency-audit", "organisation": "sample-agency", "label": "代理机构审计员",
         "role": "auditor", "password": AUDITOR_PW},
        {"id": "center-audit", "organisation": "sample-center", "label": "中心审计员",
         "role": "auditor", "password": CENTER_AUDIT_PW},
        {"id": "outside-audit", "organisation": "outside-factory", "label": "外部工厂审计员",
         "role": "auditor", "password": OUTSIDE_PW},
    ])
    passwords["disp-agent"] = DISP_AGENT_PW
    passwords["hold-agent"] = HOLD_AGENT_PW
    passwords["agency-audit"] = AUDITOR_PW
    passwords["center-audit"] = CENTER_AUDIT_PW
    passwords["outside-audit"] = OUTSIDE_PW
    return roster, passwords


def run():
    checks = []

    def check(name, condition, detail=""):
        checks.append({"name": name, "ok": bool(condition), "detail": str(detail)})
        if not condition:
            raise RuntimeError(f"试办检查未通过：{name} {detail}")

    def expect_code(code, call, *args, **kwargs):
        try:
            call(*args, **kwargs)
        except Problem as exc:
            check(f"拒绝码 {code}", exc.code == code, f"实际 {exc.code}: {exc.message}")
            return exc
        raise RuntimeError(f"预期拒绝 {code}，但操作成功")

    with TemporaryDirectory(prefix="patent-gate-trial-") as directory:
        root = Path(directory)
        clock = Clock()
        db_path = root / "trial.sqlite3"
        database = Database(db_path)
        database.initialize()
        key = secrets.token_bytes(32)
        service = Service(database, key, clock=clock)
        roster, passwords = trial_roster()
        service.roster(roster)
        journal_path = root / "trial.disposition-journal.jsonl"
        bundle_path = root / "receipt-bundle.json"
        early_path = root / "early-before-disposal.sqlite3"
        after_path = root / "after-disposal.sqlite3"
        reopened_path = root / "reopened-after.sqlite3"
        old_restored_path = root / "reopened-old-snapshot.sqlite3"
        bad_journal_path = root / "bad-journal.jsonl"

        def login(person, svc=None, pw=None, proof=True):
            svc = svc or service
            password = pw or passwords[person]
            session = svc.signin({"person": person, "password": password})
            token = session["session_token"]
            if proof:
                svc.recheck(token, {"password": password})
            return token

        t0 = clock()
        owner = login("factory-owner")
        factory_audit = login("factory-audit")
        agency_audit = login("agency-audit")
        outside_audit = login("outside-audit")
        center_audit = login("center-audit")
        disp_agent = login("disp-agent")
        hold_agent = login("hold-agent")
        receipt_agent = login("agency-agent")
        clerk = login("center-clerk")

        case_disposed = service.open_case(owner, {
            "id": "trial-disposed", "title": "合成投诉甲：材料未送到窗口",
            "region": TRIAL_REGION, "document_digest": digest("trial drawing A"),
        })
        case_preserved = service.open_case(owner, {
            "id": "trial-preserved", "title": "合成投诉乙：调查中的委托",
            "region": TRIAL_REGION, "document_digest": digest("trial drawing B"),
        })
        case_receipt = service.open_case(owner, {
            "id": "trial-receipt", "title": "合成丙：已受理回执历史",
            "region": TRIAL_REGION, "document_digest": digest("trial drawing C"),
        })

        # 单位一：撤销后满保留期、无回执、有一张未消费凭证 → 应被处置。
        grant_d = service.offer_delegation(owner, case_disposed["id"], {
            "id": "del-trial-disposed", "agent": "disp-agent", "scopes": ["precheck"],
            "expires_at": t0 + 1800,
        })
        service.accept_delegation(disp_agent, grant_d["id"], {})
        ticket_d = service.issue(disp_agent, {
            "request_id": "req-trial-disposed", "case_id": case_disposed["id"],
            "revision": 1, "desk": "file-window", "delegation": grant_d["id"],
        })
        service.recheck(owner, {"password": passwords["factory-owner"]})
        service.revoke_delegation(owner, grant_d["id"], {"reason": "合成试办：材料未送达，企业撤权"})

        # 单位二：投诉调查，企业审计员先登记有效保全 → 处置必须让路。
        grant_p = service.offer_delegation(owner, case_preserved["id"], {
            "id": "del-trial-preserved", "agent": "hold-agent", "scopes": ["precheck"],
            "expires_at": t0 + 3600,
        })
        service.accept_delegation(hold_agent, grant_p["id"], {})
        ticket_p = service.issue(hold_agent, {
            "request_id": "req-trial-preserved", "case_id": case_preserved["id"],
            "revision": 1, "desk": "file-window", "delegation": grant_p["id"],
        })
        preservation = service.register_preservation(factory_audit, {
            "id": "prv-trial-complaint", "cases": [case_preserved["id"]],
            "expires_at": t0 + 30 * 86_400,
            "reason": "合成投诉 pq-20261202-002 第007题：核对原人委托与交接经过",
        })
        check("保全登记为 active 且注明案件/期限/事由",
              preservation["status"] == "active" and preservation["cases"] == ["trial-preserved"]
              and preservation["expires_at"] == t0 + 30 * 86_400 and "投诉" in preservation["reason"],
              preservation)
        expect_code("preservation_out_of_scope", service.register_preservation, outside_audit, {
            "cases": [case_preserved["id"]], "expires_at": t0 + 86_400, "reason": "无关机构试图保全",
        })
        expect_code("not_found", service.preservation_get, outside_audit, "prv-trial-complaint", {})
        expect_code("not_found", service.preservation_get, center_audit, "prv-trial-complaint", {})

        # 单位三：已在窗口形成冻结回执 → 整项作为受理历史保留。
        grant_r = service.offer_delegation(owner, case_receipt["id"], {
            "id": "del-trial-receipt", "agent": "agency-agent", "scopes": ["precheck"],
            "expires_at": t0 + 1800,
        })
        service.accept_delegation(receipt_agent, grant_r["id"], {})
        ticket_r = service.issue(receipt_agent, {
            "request_id": "req-trial-receipt", "case_id": case_receipt["id"],
            "revision": 1, "desk": "file-window", "delegation": grant_r["id"],
        })
        receipt_r = service.redeem(clerk, "file-window", {
            "handoff_token": ticket_r["handoff_token"], "confirmation_id": "confirm-trial-receipt",
        })
        service.recheck(owner, {"password": passwords["factory-owner"]})
        service.revoke_delegation(owner, grant_r["id"], {"reason": "合成试办：已受理，委托终止"})

        # 处置前的旧快照（仍含单位一的真人对应）。
        early_snapshot = recovery.backup(database, early_path)
        check("处置前快照可独立核验", recovery.inspect(early_path)["audit"]["valid"], early_snapshot["sha256"])

        # 跨过配置保留期（1 天）再加余量；保全仍在 30 天期限内。
        clock.advance(RETENTION_SECONDS + 10_000)
        now = clock()
        plan = service.plan_disposal(retention_seconds=RETENTION_SECONDS, now=now)
        check("试判只选中单位一", plan["eligible"] == ["del-trial-disposed"], plan["eligible"])
        report = service.dispose_due(retention_seconds=RETENTION_SECONDS, now=now)
        written = disposition.append_journal(
            journal_path, key, [item["journal_record"] for item in report["disposed"]],
        )
        reasons = {item["delegation"]: item["reason"] for item in report["skipped"]}
        check("单位一完成处置", [item["delegation"] for item in report["disposed"]] == ["del-trial-disposed"],
              report["disposed"])
        check("单位二因有效保全跳过",
              reasons.get("del-trial-preserved") == "preservation_active"
              and report["skipped"][[i["delegation"] for i in report["skipped"]].index(
                  "del-trial-preserved")]["preservations"] == ["prv-trial-complaint"], reasons)
        check("单位三因冻结回执保留", reasons.get("del-trial-receipt") == "kept_receipt_history", reasons)
        check("处置日志写入一条且链/MAC 有效", written == 1
              and disposition.verify_journal(journal_path, key)["valid"])
        live_health = service.inspect()
        check("处置后审计链与台账校验通过",
              live_health["audit"]["valid"] and live_health["dispositions"]["valid"]
              and live_health["dispositions"]["dispositions"] == 1, live_health)

        # 时钟跳变后旧会话过期，重新登录各身份核对查询边界。
        owner2 = login("factory-owner")
        factory_audit2 = login("factory-audit")
        agency_audit2 = login("agency-audit")
        outside_audit2 = login("outside-audit")
        clerk2 = login("center-clerk")
        disp_agent2 = login("disp-agent")

        disposed_grant = service.delegations_for_case(owner2, case_disposed["id"], {})[0]
        check("普通案件授权列表只呈现墓碑标识",
              disposed_grant["state"] == "disposed"
              and disposed_grant["agent"].startswith("tomb_")
              and disposed_grant["agent"] != "disp-agent"
              and "disp-agent" not in stable_json(disposed_grant), disposed_grant)

        owner_audit = service.audit_index(owner2, {"limit": 100})["items"]
        owner_audit_blob = stable_json(owner_audit)
        check("企业审计页无法拼回被移除代理关系",
              "disp-agent" not in owner_audit_blob
              and any(e["event"] == "delegation_disposed" for e in owner_audit),
              [e["event"] for e in owner_audit])
        masked_offer = next(e for e in owner_audit if e["event"] == "delegation_offered"
                            and e["subject"] == "del-trial-disposed")
        check("审计页旧授权事件中的 agent 已遮蔽为同一墓碑",
              masked_offer["payload"]["agent"] == disposed_grant["agent"], masked_offer["payload"])

        handoff_view = service.handoff_status(owner2, ticket_d["id"], {})
        check("凭证查阅显示永久取消且不含真人标识",
              handoff_view["state"] == "canceled"
              and handoff_view["reason"] == "disposition_deidentified"
              and "disp-agent" not in stable_json(handoff_view), handoff_view)

        redeem_error = expect_code(
            "not_found", service.redeem, clerk2, "file-window",
            {"handoff_token": ticket_d["handoff_token"], "confirmation_id": "confirm-after-dispose"},
        )
        check("旧凭证令牌已不可兑付（摘要已清除或状态终止）",
              redeem_error.code in {"not_found", "handoff_unavailable"}, redeem_error.code)

        check("被处置代理账号本身仍可登录但失去案件访问",
              service.signin({"person": "disp-agent", "password": DISP_AGENT_PW})["person"]
              == "disp-agent")
        expect_code("not_found", service.look_up_case, disp_agent2, case_disposed["id"], {})

        agency_audit_events = service.audit_index(agency_audit2, {"limit": 100})["items"]
        agency_blob = stable_json(agency_audit_events)
        check("代理机构审计页可见处置事件但看不到被移除真人对应",
              "disp-agent" not in agency_blob
              and any(e["event"] == "delegation_disposed" for e in agency_audit_events),
              [e["event"] for e in agency_audit_events])
        expect_code("not_found", service.preservation_get, agency_audit2, "prv-trial-complaint", {})

        review = service.preservation_get(factory_audit2, "prv-trial-complaint", {})
        preserved_delegation = review["cases"][0]["delegations"][0]
        check("保全期间本机构审计员可核对原人委托与交接经过",
              review["status"] == "active"
              and preserved_delegation["id"] == "del-trial-preserved"
              and preserved_delegation["agent"] == "hold-agent"
              and preserved_delegation["handoffs"][0]["actor"] == "hold-agent"
              and "hold-agent" in stable_json(review["audit_events"]),
              {"status": review["status"], "agent": preserved_delegation["agent"]})
        expect_code("not_found", service.preservation_get, outside_audit2, "prv-trial-complaint", {})

        late = expect_code(
            "identity_already_deidentified", service.register_preservation, factory_audit2, {
                "id": "prv-late-disposed", "cases": [case_disposed["id"]],
                "expires_at": now + 86_400, "reason": "处置后才补登记保全",
            },
        )
        check("事后保全报告已去标识且不携带映射",
              late.details and late.details["deidentified"][0]["delegation"] == "del-trial-disposed",
              late.details)
        with database.transaction() as cx:
            check("事后保全未写入任何记录",
                  cx.execute("SELECT COUNT(*) AS n FROM preservations WHERE id='prv-late-disposed'")
                  .fetchone()["n"] == 0
                  and cx.execute("SELECT COUNT(*) AS n FROM preservation_cases WHERE case_id='trial-disposed'")
                  .fetchone()["n"] == 0)

        receipt_items = service.receipt_index(owner2, {"case": case_receipt["id"]})["items"]
        check("回执案件原样保留且仍指向原代理",
              len(receipt_items) == 1 and receipt_items[0] == receipt_r
              and receipt_items[0]["actor"] == "agency-agent", receipt_items)
        bundle = service.export_receipts(owner2, {
            "start": t0 - 86_400, "end": now + 86_400, "case": case_receipt["id"],
        })
        bundle_path.write_text(stable_json(bundle), encoding="utf-8")
        verified_bundle = evidence.verify(key, registry.manifest(bundle_path))
        check("实际受理回执包按原字节签名核对通过",
              verified_bundle == {"valid": True, "organisation": "sample-factory", "receipt_count": 1}
              and bundle["bundle"]["receipts"][0] == receipt_r, verified_bundle)

        # 处置后的备份：重开后应维持全部边界。
        after_snapshot = recovery.backup(database, after_path)
        recovery.restore(after_path, reopened_path, now=now)
        reopened = Service(Database(reopened_path), key, clock=clock)
        for person in ("factory-owner", "factory-audit", "agency-audit"):
            reopened.activation("person", person, True)
            reopened.reset(person, REOPEN_PASSPHRASE)

        def reopen_login(person):
            session = reopened.signin({"person": person, "password": REOPEN_PASSPHRASE})
            token = session["session_token"]
            reopened.recheck(token, {"password": REOPEN_PASSPHRASE})
            return token

        ro = reopen_login("factory-owner")
        ra = reopen_login("factory-audit")
        raa = reopen_login("agency-audit")
        reopened_grant = reopened.delegations_for_case(ro, case_disposed["id"], {})[0]
        reopened_audit_blob = stable_json(reopened.audit_index(ro, {"limit": 100})["items"])
        check("重开处置后备份：去标识结果维持",
              reopened_grant["state"] == "disposed" and reopened_grant["agent"].startswith("tomb_")
              and "disp-agent" not in reopened_audit_blob, reopened_grant)
        reopened_review = reopened.preservation_get(ra, "prv-trial-complaint", {})
        check("重开处置后备份：保全案件仍可由本机构审计核对原身份",
              reopened_review["status"] == "active"
              and reopened_review["cases"][0]["delegations"][0]["agent"] == "hold-agent",
              reopened_review["status"])
        reopened_receipts = reopened.receipt_index(ro, {"case": case_receipt["id"]})["items"]
        check("重开处置后备份：冻结回执仍按原记录可读",
              reopened_receipts == [receipt_r], reopened_receipts)
        check("重开处置后备份：审计链与台账有效",
              reopened.inspect()["audit"]["valid"] and reopened.inspect()["dispositions"]["valid"])
        check("重开处置后备份：代理机构审计页仍无被移除真人对应",
              "disp-agent" not in stable_json(reopened.audit_index(raa, {"limit": 100})["items"]))

        # 旧快照恢复：文件里确实仍是原对应；用可信日志复核后重新施加去标识。
        recovery.restore(early_path, old_restored_path, now=now + 100)
        raw = sqlite3.connect(old_restored_path)
        raw.row_factory = sqlite3.Row
        raw_link = raw.execute(
            "SELECT agent, state FROM delegations WHERE id = 'del-trial-disposed'"
        ).fetchone()
        raw.close()
        check("旧快照归档本身仍含当时的代理对应（可独立核验）",
              raw_link["agent"] == "disp-agent" and raw_link["state"] == "revoked", dict(raw_link))
        reconcile_report = disposition.reconcile_path(
            Database(old_restored_path), now + 100, journal_path, key, apply=True,
        )
        check("可信处置日志复核并重新施加去标识",
              reconcile_report["reapplied"] == ["del-trial-disposed"]
              and reconcile_report["health"]["valid"], reconcile_report)
        old_service = Service(Database(old_restored_path), key, clock=clock)
        old_service.activation("person", "factory-owner", True)
        old_service.reset("factory-owner", REOPEN_PASSPHRASE)
        old_token = old_service.signin({"person": "factory-owner", "password": REOPEN_PASSPHRASE})["session_token"]
        old_service.recheck(old_token, {"password": REOPEN_PASSPHRASE})
        old_grant = old_service.delegations_for_case(old_token, case_disposed["id"], {})[0]
        old_audit_blob = stable_json(old_service.audit_index(old_token, {"limit": 100})["items"])
        check("旧快照经复核重开后：已移除对应不会复活",
              old_grant["state"] == "disposed" and old_grant["agent"].startswith("tomb_")
              and "disp-agent" not in old_audit_blob
              and old_service.inspect()["audit"]["valid"]
              and old_service.inspect()["dispositions"]["valid"], old_grant)
        check("处置前快照文件字节摘要保持不变",
              recovery.inspect(early_path)["sha256"] == early_snapshot["sha256"])

        # 日志被篡改时复核必须拒绝，且不产生写入。
        lines = journal_path.read_text(encoding="utf-8").splitlines()
        envelope = json.loads(lines[0])
        envelope["mac"] = "0" * 64
        bad_journal_path.write_text(stable_json(envelope) + "\n", encoding="utf-8")
        os.chmod(bad_journal_path, 0o600)
        bad_verify = disposition.verify_journal(bad_journal_path, key)
        check("篡改日志可被校验识别", not bad_verify["valid"] and bad_verify["reason"] == "mac_mismatch",
              bad_verify)
        expect_code("disposition_journal_invalid", disposition.reconcile_path,
                    Database(old_restored_path), now + 100, bad_journal_path, key, apply=True)

        return {
            "ok": True,
            "check_count": len(checks),
            "checks": checks,
            "summary": {
                "disposed": ["del-trial-disposed"],
                "preserved": ["del-trial-preserved"],
                "receipt_history": ["del-trial-receipt"],
                "retention_seconds": RETENTION_SECONDS,
                "journal_entries": 1,
                "artifacts_dir": str(directory),
            },
        }
