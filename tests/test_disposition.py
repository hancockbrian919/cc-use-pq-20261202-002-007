"""第 007 题：未受理委托到期处置、机构保全、查阅边界与备份恢复核验。"""

import contextlib
import io
import json
import os
import sqlite3

import http.client
from threading import Thread

from patent_gate import audit, disposition, evidence, identity, recovery, trial
from patent_gate.contracts import Problem
from patent_gate.http import Server
from patent_gate.__main__ import main as cli_main
from patent_gate.service import Service
from patent_gate.storage import Database
from support import Scenario

RETENTION = 3_600
HOLD_PW = "test-hold-agent-passphrase-007"
OUTSIDE_PW = "test-outside-audit-passphrase-007"
REOPEN_PW = "test-reopened-passphrase-007"


class DispositionContract(Scenario):
    def login_as(self, principal, password):
        session = self.service.signin({"person": principal, "password": password})
        token = session["session_token"]
        self.service.recheck(token, {"password": password})
        return token

    def add_people(self, people, organisations=()):
        self.service.roster({
            "version": 1, "organisations": list(organisations), "people": people, "desks": [],
        })

    def hold_roster(self):
        self.add_people([
            {"id": "hold-agent", "organisation": "sample-agency", "label": "保全代理员",
             "role": "agent", "password": HOLD_PW},
            {"id": "probe-audit", "organisation": "probe-factory", "label": "探测机构审计员",
             "role": "auditor", "password": OUTSIDE_PW},
        ], organisations=[
            {"id": "probe-factory", "label": "探测工厂", "kind": "enterprise"},
        ])

    def dispose_one(self, *, grant="grant-primary", retention=RETENTION, advance=None):
        if advance is not None:
            self.clock.advance(advance)
        return self.service.dispose_due(retention_seconds=retention)

    def test_due_disposition_deidentifies_unit_and_permanently_kills_credentials(self):
        owner, agent, clerk = self.owner(), self.agent(), self.clerk()
        self.case(owner)
        grant = self.grant(owner, agent, grant="disp-grant", seconds=1800)
        ticket = self.issue(agent, request="req-disp", grant=grant["id"])
        token = ticket["handoff_token"]
        self.service.revoke_delegation(owner, grant["id"], {"reason": "材料未送达窗口"})
        self.clock.advance(RETENTION + 1)

        report = self.service.dispose_due(retention_seconds=RETENTION)
        self.assertEqual([item["delegation"] for item in report["disposed"]], ["disp-grant"])
        self.assertEqual(report["skipped"], [])

        with self.db.transaction() as cx:
            row = cx.execute("SELECT * FROM delegations WHERE id='disp-grant'").fetchone()
            self.assertEqual(row["state"], "disposed")
            self.assertNotEqual(row["agent"], "agency-agent")
            self.assertTrue(row["agent"].startswith("tomb_"))
            ticket_row = cx.execute("SELECT * FROM handoffs WHERE id=?", (ticket["id"],)).fetchone()
            self.assertEqual(ticket_row["actor"], row["agent"])
            self.assertEqual(ticket_row["state"], "canceled")
            self.assertEqual(ticket_row["cancel_reason"], "disposition_deidentified")
            self.assertNotEqual(ticket_row["secret_digest"], identity.secret_digest(token))
            # 台账保存授权依据，但任何业务表都不存在墓碑到真人的映射。
            ledger = cx.execute("SELECT * FROM dispositions WHERE delegation='disp-grant'").fetchone()
            self.assertEqual(ledger["original_agent"], "agency-agent")
            self.assertEqual(ledger["tombstone"], row["agent"])

        owner2 = self.owner()
        listing = self.service.delegations_for_case(owner2, "case-alpha", {})
        self.assertEqual(listing[0]["state"], "disposed")
        self.assertEqual(listing[0]["agent"], row["agent"])
        self.assertNotIn("agency-agent", json.dumps(listing, ensure_ascii=False))

        audit_token = self.signin("factory-audit")
        events = self.service.audit_index(audit_token, {"limit": 100})["items"]
        blob = json.dumps(events, ensure_ascii=False)
        self.assertNotIn("agency-agent", blob)
        self.assertIn("delegation_disposed", [e["event"] for e in events])
        masked = next(e for e in events if e["event"] == "delegation_offered"
                      and e["subject"] == "disp-grant")
        self.assertEqual(masked["payload"]["agent"], row["agent"])
        self.assertEqual(masked["actor"], "factory-owner")  # 撤权/发案人不是被移除对象

        status = self.service.handoff_status(owner2, ticket["id"], {})
        self.assertEqual((status["state"], status["reason"]),
                         ("canceled", "disposition_deidentified"))
        self.assertNotIn("handoff_token", status)

        # 处置终态不可被重复撤权改写。
        again_revoked = self.service.revoke_delegation(
            owner2, "disp-grant", {"reason": "处置后重复撤权"})
        self.assertEqual(again_revoked["state"], "disposed")
        with self.db.transaction() as cx:
            self.assertEqual(cx.execute(
                "SELECT COUNT(*) AS n FROM audit WHERE event='delegation_revoked' AND subject='disp-grant'"
            ).fetchone()["n"], 1)

        clerk2 = self.clerk()
        self.error("not_found", self.confirm, clerk2, ticket, confirmation="confirm-after-dispose")
        agent2 = self.agent()
        self.error("not_found", self.service.look_up_case, agent2, "case-alpha", {})
        # 工作清单同样不能拼回关系：被处置代理的机构工作清单为空，
        # 企业工作清单只含案件与窗口，不含代理人员标识。
        self.assertEqual(self.service.agency_cases(agent2, {})["items"], [])
        enterprise_work = self.service.enterprise_cases(owner2, {})["items"]
        self.assertEqual([item["id"] for item in enterprise_work], ["case-alpha"])
        self.assertNotIn("agency-agent", json.dumps(enterprise_work, ensure_ascii=False))

        health = self.service.inspect()
        self.assertTrue(health["audit"]["valid"])
        self.assertTrue(health["dispositions"]["valid"])
        self.assertEqual(health["dispositions"]["dispositions"], 1)

    def test_disposition_requires_termination_and_full_retention(self):
        owner = self.owner()
        self.case(owner)
        offered = self.grant(owner, grant="grant-offered", seconds=1800)
        self.assertEqual(offered["state"], "offered")
        plan = self.service.plan_disposal(retention_seconds=RETENTION)
        candidate = next(c for c in plan["candidates"] if c["delegation"] == "grant-offered")
        self.assertEqual(candidate["reason"], "not_terminated")
        self.assertEqual(plan["eligible"], [])

        self.clock.advance(1801)  # 越过 expires_at
        plan = self.service.plan_disposal(retention_seconds=RETENTION)
        candidate = next(c for c in plan["candidates"] if c["delegation"] == "grant-offered")
        self.assertEqual(candidate["reason"], "retention_pending")
        self.assertEqual(candidate["retain_until"], 1_800_000_000 + 1800 + RETENTION)

        self.clock.advance(RETENTION)  # 恰好满保留期（左闭右开判断为 >=）
        plan = self.service.plan_disposal(retention_seconds=RETENTION)
        self.assertEqual(plan["eligible"], ["grant-offered"])
        report = self.service.dispose_due(retention_seconds=RETENTION)
        self.assertEqual([d["delegation"] for d in report["disposed"]], ["grant-offered"])

    def test_receipt_backed_unit_is_kept_as_acceptance_history_and_bundle_still_verifies(self):
        owner, agent, clerk = self.owner(), self.agent(), self.clerk()
        self.case(owner)
        grant = self.grant(owner, agent, grant="grant-receipt", scopes=("precheck",))
        ticket = self.issue(agent, request="req-receipt", grant=grant["id"])
        receipt = self.confirm(clerk, ticket, confirmation="confirm-kept")
        self.service.revoke_delegation(owner, grant["id"], {"reason": "已受理"})
        self.clock.advance(RETENTION + 1)

        report = self.service.dispose_due(retention_seconds=RETENTION)
        self.assertEqual(report["disposed"], [])
        skipped = report["skipped"][0]
        self.assertEqual(skipped["reason"], "kept_receipt_history")
        self.assertEqual(skipped["receipt_sequence"], receipt["sequence"])
        with self.db.transaction() as cx:
            self.assertEqual(cx.execute("SELECT COUNT(*) AS n FROM dispositions").fetchone()["n"], 0)
            self.assertEqual(
                cx.execute("SELECT agent, state FROM delegations WHERE id='grant-receipt'").fetchone()["agent"],
                "agency-agent")

        owner2 = self.owner()
        self.assertEqual(self.service.receipt(owner2, receipt["sequence"], {}), receipt)
        signed = self.service.export_receipts(owner2, {
            "start": self.clock() - 2 * 86_400, "end": self.clock() + 2 * 86_400,
            "case": "case-alpha",
        })
        self.assertEqual(evidence.verify(self.key, signed),
                         {"valid": True, "organisation": "sample-factory", "receipt_count": 1})
        self.assertEqual(signed["bundle"]["receipts"][0], receipt)
        self.assertTrue(self.service.inspect()["audit"]["valid"])

    def test_active_preservation_blocks_disposition_and_release_reopens_the_gate(self):
        self.hold_roster()
        owner = self.owner()
        hold = self.login_as("hold-agent", HOLD_PW)
        factory_audit = self.signin("factory-audit")
        self.case(owner)
        offered = self.service.offer_delegation(owner, "case-alpha", {
            "id": "grant-hold", "agent": "hold-agent", "scopes": ["precheck"],
            "expires_at": self.clock() + 7_200,
        })
        self.service.accept_delegation(hold, offered["id"], {})
        ticket = self.service.issue(hold, {
            "request_id": "req-hold", "case_id": "case-alpha", "revision": 1,
            "desk": "file-window", "delegation": "grant-hold",
        })
        preservation = self.service.register_preservation(factory_audit, {
            "id": "prv-hold-1", "cases": ["case-alpha"],
            "expires_at": self.clock() + 10 * 86_400, "reason": "合成投诉调查保全",
        })
        self.assertEqual(preservation["status"], "active")

        self.service.recheck(owner, {"password": self.passwords["factory-owner"]})
        self.service.revoke_delegation(owner, "grant-hold", {"reason": "投诉调查期间撤权"})
        self.clock.advance(RETENTION + 1)

        report = self.service.dispose_due(retention_seconds=RETENTION)
        self.assertEqual(report["disposed"], [])
        blocked = report["skipped"][0]
        self.assertEqual(blocked["reason"], "preservation_active")
        self.assertEqual(blocked["preservations"], ["prv-hold-1"])

        fa = self.signin("factory-audit")
        review = self.service.preservation_get(fa, "prv-hold-1", {})
        delegation_view = review["cases"][0]["delegations"][0]
        self.assertEqual(delegation_view["agent"], "hold-agent")
        self.assertEqual(delegation_view["handoffs"][0]["actor"], "hold-agent")
        self.assertIn("hold-agent", json.dumps(review["audit_events"], ensure_ascii=False))

        probe = self.login_as("probe-audit", OUTSIDE_PW)
        self.error("preservation_out_of_scope", self.service.register_preservation, probe, {
            "cases": ["case-alpha"], "expires_at": self.clock() + 86_400, "reason": "无关机构",
        })
        self.error("not_found", self.service.preservation_get, probe, "prv-hold-1", {})
        center_audit = self.signin("center-audit")
        self.error("not_found", self.service.preservation_get, center_audit, "prv-hold-1", {})
        clerk = self.clerk()
        self.error("forbidden", self.service.register_preservation, clerk, {
            "cases": ["case-alpha"], "expires_at": self.clock() + 86_400, "reason": "经办人不能保全",
        })

        released = self.service.release_preservation(fa, "prv-hold-1", {"reason": "调查结束解除"})
        self.assertEqual(released["status"], "released")
        self.assertEqual(self.service.release_preservation(fa, "prv-hold-1", {"reason": "重复解除"}),
                         released)

        report = self.service.dispose_due(retention_seconds=RETENTION)
        self.assertEqual([d["delegation"] for d in report["disposed"]], ["grant-hold"])

        later_review = self.service.preservation_get(fa, "prv-hold-1", {})
        blob = json.dumps(later_review, ensure_ascii=False)
        self.assertNotIn("hold-agent", blob)
        self.assertTrue(later_review["cases"][0]["delegations"][0]["deidentified"])

    def test_expired_preservation_also_unblocks_disposition(self):
        self.hold_roster()
        owner = self.owner()
        hold = self.login_as("hold-agent", HOLD_PW)
        audit_token = self.signin("factory-audit")
        self.case(owner)
        grant = self.service.offer_delegation(owner, "case-alpha", {
            "id": "grant-hold-exp", "agent": "hold-agent", "scopes": ["precheck"],
            "expires_at": self.clock() + 7_200,
        })
        self.service.accept_delegation(hold, grant["id"], {})
        self.service.register_preservation(audit_token, {
            "id": "prv-hold-exp", "cases": ["case-alpha"],
            "expires_at": self.clock() + 100, "reason": "短期保全",
        })
        self.service.revoke_delegation(owner, "grant-hold-exp", {"reason": "撤权"})
        self.clock.advance(200)  # 保全与保留期都已届满
        report = self.service.dispose_due(retention_seconds=10)
        self.assertEqual([d["delegation"] for d in report["disposed"]], ["grant-hold-exp"])
        pres = self.service.preservation_get(self.signin("factory-audit"), "prv-hold-exp", {})
        self.assertEqual(pres["status"], "expired")

    def test_late_preservation_after_deidentification_is_explicitly_refused(self):
        owner, agent = self.owner(), self.agent()
        self.case(owner)
        grant = self.grant(owner, agent, grant="grant-late", seconds=1800)
        self.service.revoke_delegation(owner, grant["id"], {"reason": "撤权"})
        self.clock.advance(RETENTION + 1)
        self.service.dispose_due(retention_seconds=RETENTION)

        audit_token = self.signin("factory-audit")
        error = self.error("identity_already_deidentified", self.service.register_preservation,
                           audit_token, {
                               "id": "prv-late", "cases": ["case-alpha"],
                               "expires_at": self.clock() + 86_400, "reason": "事后补保全",
                           })
        self.assertTrue(error.details["deidentified"][0]["delegation"] == "grant-late")
        with self.db.transaction() as cx:
            self.assertEqual(cx.execute("SELECT COUNT(*) AS n FROM preservations").fetchone()["n"], 0)
            self.assertEqual(cx.execute("SELECT COUNT(*) AS n FROM preservation_cases").fetchone()["n"], 0)

        # 批量中混入已处置案件时整批拒绝，不产生部分保全。
        owner = self.owner()  # 时钟已前进，旧会话过期，重新登录
        self.case(owner, "case-bravo")
        self.grant(owner, grant="grant-bravo", case="case-bravo")
        self.error("identity_already_deidentified", self.service.register_preservation, audit_token, {
            "id": "prv-batch", "cases": ["case-alpha", "case-bravo"],
            "expires_at": self.clock() + 86_400, "reason": "混合批量",
        })
        with self.db.transaction() as cx:
            self.assertEqual(cx.execute("SELECT COUNT(*) AS n FROM preservations").fetchone()["n"], 0)

    def test_journal_chain_reconciles_an_old_snapshot_and_detects_tampering(self):
        owner, agent, clerk = self.owner(), self.agent(), self.clerk()
        self.case(owner)
        grant = self.grant(owner, agent, grant="grant-journal", seconds=1800)
        ticket = self.issue(agent, request="req-journal", grant=grant["id"])
        self.service.revoke_delegation(owner, grant["id"], {"reason": "撤权"})
        early = self.root / "early.sqlite3"
        recovery.backup(self.db, early)

        self.clock.advance(RETENTION + 1)
        report = self.service.dispose_due(retention_seconds=RETENTION)
        journal = self.root / "journal.jsonl"
        written = disposition.append_journal(
            journal, self.key, [d["journal_record"] for d in report["disposed"]])
        self.assertEqual(written, 1)
        verified = disposition.verify_journal(journal, self.key)
        self.assertTrue(verified["valid"])
        self.assertEqual(verified["entries"], 1)

        restored = self.root / "old-restored.sqlite3"
        recovery.restore(early, restored, now=self.clock())
        raw = sqlite3.connect(restored)
        raw.row_factory = sqlite3.Row
        self.assertEqual(raw.execute(
            "SELECT agent FROM delegations WHERE id='grant-journal'").fetchone()["agent"],
            "agency-agent")
        raw.close()

        target = Database(restored)
        result = disposition.reconcile_path(target, self.clock(), journal, self.key, apply=True)
        self.assertEqual(result["reapplied"], ["grant-journal"])
        self.assertTrue(result["health"]["valid"])
        again = disposition.reconcile_path(target, self.clock(), journal, self.key, apply=True)
        self.assertEqual(again["already_consistent"], ["grant-journal"])
        self.assertEqual(again["reapplied"], [])

        # 恢复时直接携带日志也能完成复核。
        restored2 = self.root / "old-restored-2.sqlite3"
        report2 = recovery.restore(early, restored2, now=self.clock(),
                                   disposition_journal=journal, key=self.key)
        self.assertEqual(report2["disposition_reconciliation"]["reapplied"], ["grant-journal"])

        bad = self.root / "bad.jsonl"
        envelope = json.loads(journal.read_text(encoding="utf-8").splitlines()[0])
        envelope["mac"] = "0" * 64
        bad.write_text(json.dumps(envelope) + "\n", encoding="utf-8")
        os.chmod(bad, 0o600)
        self.assertFalse(disposition.verify_journal(bad, self.key)["valid"])
        self.error("disposition_journal_invalid", disposition.reconcile_path,
                   target, self.clock(), bad, self.key, apply=True)

    def test_backup_after_disposition_reopens_with_all_boundaries(self):
        owner, agent = self.owner(), self.agent()
        self.case(owner)
        grant = self.grant(owner, agent, grant="grant-reopen", seconds=1800)
        ticket = self.issue(agent, request="req-reopen", grant=grant["id"])
        self.service.revoke_delegation(owner, grant["id"], {"reason": "撤权"})
        self.clock.advance(RETENTION + 1)
        self.service.dispose_due(retention_seconds=RETENTION)
        backup = self.root / "after.sqlite3"
        recovery.backup(self.db, backup)
        reopened_path = self.root / "reopened.sqlite3"
        recovery.restore(backup, reopened_path, now=self.clock())

        reopened = Service(Database(reopened_path), self.key, clock=self.clock)
        reopened.activation("person", "factory-owner", True)
        reopened.reset("factory-owner", REOPEN_PW)
        token = reopened.signin({"person": "factory-owner", "password": REOPEN_PW})["session_token"]
        reopened.recheck(token, {"password": REOPEN_PW})
        listing = reopened.delegations_for_case(token, "case-alpha", {})[0]
        self.assertEqual(listing["state"], "disposed")
        self.assertTrue(listing["agent"].startswith("tomb_"))
        events = reopened.audit_index(token, {"limit": 100})["items"]
        self.assertNotIn("agency-agent", json.dumps(events, ensure_ascii=False))
        self.assertTrue(reopened.inspect()["audit"]["valid"])
        self.assertTrue(reopened.inspect()["dispositions"]["valid"])
        status = reopened.handoff_status(token, ticket["id"], {})
        self.assertEqual(status["state"], "canceled")

    def test_inspect_distinguishes_authorized_disposition_from_damage(self):
        owner, agent = self.owner(), self.agent()
        self.case(owner)
        grant = self.grant(owner, agent, grant="grant-damage", seconds=1800)
        self.service.revoke_delegation(owner, grant["id"], {"reason": "撤权"})
        self.clock.advance(RETENTION + 1)
        self.service.dispose_due(retention_seconds=RETENTION)
        self.assertTrue(self.service.inspect()["dispositions"]["valid"])

        # 模拟意外损坏/错误回滚：业务表的真人对应被改回，但处置台账与审计链仍在。
        with self.db.transaction(write=True) as cx:
            cx.execute("UPDATE delegations SET agent='agency-agent' WHERE id='grant-damage'")
        with self.db.transaction() as cx:
            health = disposition.health(cx)
            chain = audit.verify(cx)
        self.assertFalse(health["valid"])
        self.assertEqual(health["drift"][0]["reason"], "delegation_not_deidentified")
        self.assertTrue(chain["valid"])
        self.assertFalse(self.service.inspect()["dispositions"]["valid"])

    def test_cli_dispose_and_reconcile_commands(self):
        owner, agent = self.owner(), self.agent()
        self.case(owner)
        grant = self.grant(owner, agent, grant="grant-cli", seconds=1800)
        self.service.revoke_delegation(owner, grant["id"], {"reason": "CLI 撤权"})
        key_path = self.root / "cli.signer"
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, self.key)
        os.close(fd)
        journal = self.root / "cli-journal.jsonl"
        argv = ["--db", str(self.db.path), "--key", str(key_path), "--journal", str(journal),
                "dispose", "--retention-days", "0", "--now", str(self.clock())]
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            rc = cli_main(argv)
        self.assertEqual(rc, 0)
        output = json.loads(buffer.getvalue())
        self.assertEqual(len(output["disposed"]), 1)
        self.assertEqual(output["disposed"][0]["delegation"], "grant-cli")
        self.assertEqual(output["journal_entries_appended"], 1)
        self.assertTrue(journal.exists())

        check_argv = ["--db", str(self.db.path), "--key", str(key_path), "--journal", str(journal),
                      "reconcile-dispositions", "--check"]
        buffer2 = io.StringIO()
        with contextlib.redirect_stdout(buffer2):
            rc2 = cli_main(check_argv)
        self.assertEqual(rc2, 0)
        report = json.loads(buffer2.getvalue())
        self.assertEqual(report["mode"], "check")
        self.assertEqual(report["already_consistent"], ["grant-cli"])

    def test_http_preservation_routes_enforce_auditor_and_org_boundary(self):
        self.case(self.owner())
        token = self.signin("factory-audit")
        server = Server(0, self.service)
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        worker.start()
        self.addCleanup(self._stop_server, server, worker)
        port = server.server_port

        def wire(method, path, *, token=None, body=None):
            headers = {"Content-Type": "application/json"}
            if token:
                headers["Authorization"] = f"Bearer {token}"
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                conn.request(method, path, body=json.dumps(body).encode() if body is not None else None,
                             headers=headers)
                response = conn.getresponse()
                raw = response.read()
                return response.status, json.loads(raw) if raw else {}
            finally:
                conn.close()

        status, body = wire("POST", "/v1/preservations", body={
            "id": "prv-http-1", "cases": ["case-alpha"],
            "expires_at": self.clock() + 86_400, "reason": "HTTP 保全登记",
        }, token=token)
        self.assertEqual(status, 201, body)
        self.assertEqual(body["data"]["status"], "active")

        status, body = wire("GET", "/v1/preservations", token=token)
        self.assertEqual(status, 200)
        self.assertEqual([item["id"] for item in body["data"]["items"]], ["prv-http-1"])

        status, body = wire("GET", "/v1/preservations/prv-http-1", token=token)
        self.assertEqual(status, 200)
        self.assertEqual(body["data"]["id"], "prv-http-1")
        self.assertEqual([case["id"] for case in body["data"]["cases"]], ["case-alpha"])
        self.assertEqual(body["data"]["status"], "active")

        status, body = wire("POST", "/v1/preservations/prv-http-1/release",
                            body={"reason": "HTTP 解除"}, token=token)
        self.assertEqual(status, 200)
        self.assertEqual(body["data"]["status"], "released")

        status, body = wire("POST", "/v1/preservations", body={
            "cases": ["case-alpha"], "expires_at": self.clock() + 86_400, "reason": "无凭据",
        })
        self.assertEqual(status, 401)
        clerk = self.clerk()
        status, body = wire("POST", "/v1/preservations", token=clerk, body={
            "cases": ["case-alpha"], "expires_at": self.clock() + 86_400, "reason": "经办人",
        })
        self.assertEqual(status, 403)
        self.assertEqual(body["error"]["code"], "forbidden")

    @staticmethod
    def _stop_server(server, worker):
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)

    def test_single_trial_runs_all_observable_boundaries(self):
        report = trial.run()
        self.assertTrue(report["ok"], [c for c in report["checks"] if not c["ok"]])
        self.assertGreaterEqual(report["check_count"], 30)
        self.assertEqual(report["summary"]["disposed"], ["del-trial-disposed"])
        self.assertEqual(report["summary"]["preserved"], ["del-trial-preserved"])
        self.assertEqual(report["summary"]["receipt_history"], ["del-trial-receipt"])
