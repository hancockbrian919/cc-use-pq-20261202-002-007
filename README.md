# 快维案件身份交接台

企业负责人登记案件和材料摘要，可以直接办理，也可以向指定代理员发出限时授权。代理员核验自己的口令并接受授权后，才能按选定的服务范围签发交接凭证。窗口经办人重新核验口令后在凭证指定窗口确认。案件状态、凭证的兑付结果、冻结回执与审计事件在同一事务内写入。材料正文由提交方线下保管，服务只接收 SHA-256 摘要。

系统内的预审、调解、审务转交是合成场景采用的办理顺序。服务运行在本机回环地址，信任本机登记员及数据库所在主机的文件权限。Python 3.11 以上及其 SQLite 3.35 以上可运行，无须安装第三方包。

## 启动与维护

```sh
python3 -m unittest discover -s tests -v
python3 -m compileall -q patent_gate tests
python3 -m patent_gate demo
python3 -m patent_gate trial
python3 -m patent_gate init
python3 -m patent_gate create-key
python3 -m patent_gate serve
```

演示会生成一组临时的企业、代理机构和受理窗口，完成三个阶段的交接并输出案件、回执及审计校验结果。`trial` 是第 007 题的同一次合成试办：在同一临时库中观察一项未受理委托被到期处置、一项被有效保全留下、一项因冻结回执留下，以及处置后备份与处置前旧快照重开后的各自查询边界（39 项检查全部通过才返回成功）。本机服务默认监听 `127.0.0.1:8053`。通过主命令的 `--db` 和 `--key` 为不同实例指定独立路径，`--journal` 指定可信处置日志（默认与数据库同目录的 `<数据库名>.disposition-journal.jsonl`）。签发密钥须与数据库分开保管，回执包核对和签发请求重试均使用生成时的同一密钥；处置日志的哈希链 MAC 也使用该密钥。

登记员可用 `import-roster` 导入权限为 `0600` 的本地 JSON 文件。文件含 `version`（值为 1）、`organisations`、`people`、`desks`，三个集合均为数组。机构项使用 `id`、`label` 和 `kind`。人员项使用 `id`、`label`、`organisation`、`role` 和初始 `password`，文件导入后交由登记员按本机凭据流程处理。窗口项使用 `id`、`label`、`organisation`、`region` 和 `action`。一份名册任何一项失败会整体回滚。

| 机构种类 | 可登记的岗位 |
| --- | --- |
| 企业 `enterprise` | 负责人 `controller`、审计员 `auditor` |
| 代理机构 `agency` | 负责人、代理员 `agent`、审计员 |
| 服务机构 `service` | 负责人、窗口经办人 `clerk`、审计员 |

同一服务机构的有效经办人可在本机构有效窗口确认。窗口按地区与办理种类登记。种类为预审 `precheck`、调解 `mediation` 和审务转交 `court_referral`。标识为 3 至 64 位小写字符，首位为英文字母，其余允许英文字母、数字、下划线和连字符。接口时间使用 UTC Unix 秒。期限采用左闭右开区间。

登记员可通过 `activation` 暂停或启用机构、人员、窗口。暂停机构或窗口会永久取消相关的在途凭证，重新启用后需重新签发。停用人员和重置口令会使旧会话和绑定它的凭证失效。用 `session-history` 查看身份历史，用 `cleanup` 移除过期的认证失败计数，用 `inspect` 离线检查审计链。审计链可识别断链和单条内容变动，其信任边界为本机登记主机和安全保存的历史副本。

登记员用 `dispose` 执行未受理委托的到期处置（`--retention-days` 配置撤销/过期后的保留期，默认 30 天；`--dry-run` 只输出判断；`--now` 供合成时钟复核），用 `reconcile-dispositions` 以可信处置日志复核并维持去标识结果（`--check` 只读）。`inspect` 与 `serve` 的启动前校验除审计链外还包含处置台账健康检查，能把授权处置与业务表漂移（疑似意外损坏或旧快照回滚）区分开；`inspect` 在台账漂移时以退出码 3 报告。

## 办理规则

- 会话有效期为一小时。授权确认、关键凭证操作和回执导出要求本会话在最近三分钟内核验口令。连续核验失败会暂时冻结同一身份的核验，窗口确认及签发操作使用已认证的各自会话。
- 授权针对一个案件、一个实名代理员及明确的办理种类，最长三十天。企业负责人撤权后，代理员失去对当前案件的查询和办理权，仍能查看此前本人办理的冻结回执。
- 新签发的单次凭证有效期上限十分钟，还受签发会话与代理授权期限约束。凭证绑定签发人和会话、材料版本、窗口及办理种类。开始下一阶段、材料更新或主动结案都会使旧版本凭证无法兑付。
- 同一人可以在原会话内按原请求编号重试签发。请求内容必须相同。若已用、过期或失效，重试只返回状态。窗口在相同经办身份、窗口、确认编号和凭证下重试，会取得同一冻结回执。
- 回执记录当时的提交主体、经办主体、受理材料与阶段前后版本。企业和窗口机构的负责人或审计员按各自机构边界查看，代理员和窗口经办人只能查看本人形成的回执。机构的审计可见范围也按事发时的业务参与机构固定。

## 未受理记录的到期处置与保全

材料没有送到窗口的委托可能停留在 `offered`（代理员未确认）或 `active` 但从未兑付凭证，事后留下已撤销或已过期的记录。第 007 题为登记员增加以「一次委托及其派生交接」为单位的到期处置能力，全部判断在同一事务内完成并写入哈希审计链。

处置进入条件（按顺序判断）：

1. 委托已撤销（`state='revoked'`）或已过期（当前时间达到 `expires_at`，含未确认的 `offered`）；
2. 自撤销时间（或到期时间）起满配置保留期，默认 30 天，CLI 可用 `--retention-days` 调整，服务层以秒传入；
3. 该委托没有形成过任何冻结回执（`receipts.delegation` 命中即整项作为受理历史永久保留，不做去标识，回执包仍用原密钥按原字节核对）；
4. 覆盖其案件的有效保全不存在（保全未解除且未到期）。

满足条件后处置执行：把委托的代理标识与派生交接的签发人改指到本次处置生成的、与真人无运营映射的墓碑人员（`tomb_…`，归属原代理机构、停用、随机口令材料），委托进入终态 `disposed`；派生交接中尚未消费的 `issued` 凭证一律置为 `canceled`（原因 `disposition_deidentified`）并清除凭证摘要，旧令牌此后既匹配不到摘要也过不了状态校验；处置台账 `dispositions` 记录授权依据、保留期、移除摘要 `link_digest`、墓碑与审计事件序号；审计追加 `delegation_disposed`，受众固定为案件企业与代理机构，载荷只含处置编号、墓碑和计数，不含真人标识。

处置后的查阅边界：企业与代理机构仍能在案件授权列表和机构审计页看到委托编号、`disposed` 状态与合规处置事件；普通案件历史、凭证查阅、工作清单和审计页的投影统一按处置台账把已移除的真人标识（含审计事件的 `actor`、`subject` 与载荷中的同值字符串）替换为同一墓碑。审计链原始行不可改、哈希校验照常通过；遮蔽只发生在查询投影层。被处置代理的账号本身不删除（可能还有其他委托），但失去对该案件的一切业务访问。

保全由与案件有业务参与关系（案件企业、委托代理所属机构、交接窗口机构或回执参与机构）的机构审计员登记，须在最近三分钟内核验口令，注明涉及的案件（至多 20 个）、期限（至多 365 天）和事由；登记追加 `preservation_registered` 审计事件，受众仅登记机构。有效保全期间，处置扫描对该案件的委托返回 `preservation_active` 并跳过；审计员可通过 `GET /v1/preservations/{id}` 核对覆盖案件的原委托、派生交接、回执与完整审计经过（身份保留可核实），同机构其他审计员可见本机构保全，其他机构的审计身份查询详情得到 404、登记保全得到 `preservation_out_of_scope`，不会因保全获得新访问权。保全可由本机构审计员提前解除（`release`，追加 `preservation_released`），或到期自动失效；之后下一次处置扫描才重新判断。

两种相遇顺序都有明确结局：保全在先且有效 → 记录原样保留、身份可由本机构审计核对；处置在先 → 事后对相关案件登记保全返回 `409 identity_already_deidentified`，错误 `details.deidentified` 列出已处置委托与处置编号，系统不写入保全、不重建任何对应。对已含处置单位的案件批量登记会整批拒绝。

可信处置日志 `<数据库名>.disposition-journal.jsonl` 是独立于数据库的哈希链 JSONL，每条记录含处置字段、前一条哈希和用签发密钥计算的 HMAC；`dispose` 成功后追加。`reconcile-dispositions`（或 `restore --disposition-journal`）先校验日志链与 MAC，再对恢复出的数据库逐条复核：若委托已是对应墓碑则记为一致；若恢复的是处置前旧快照（委托仍指向真人）且 `link_digest` 与日志相符，则重建墓碑、重新施加全部去标识并追加 `disposition_reapplied` 审计事件；摘要不符则以 `disposition_reconcile_conflict` 拒绝，绝不覆盖。日志被篡改以 `disposition_journal_invalid` 报告。处置后备份恢复时台账本身随快照保留，复核为幂等。`inspect`/`verify-backup` 输出的 `dispositions` 健康段列出 `delegation_not_deidentified`、`handoff_actor_not_severed`、`credential_still_live`、`authorization_event_missing`、`disposed_without_authorization_record` 等漂移原因，与审计链断链（`broken_chain`/`digest_mismatch` 等）并列，从而区分授权处置与意外损坏。

## HTTP 接口

请求和响应使用 UTF-8 JSON。会话凭据通过 `Authorization` 请求头的 Bearer 方式提供。身份成功结果位于 `data`，拒绝位于 `error` 并包含稳定错误代码与说明。需要正文的操作统一使用 POST 和 `application/json`。

| 方法与路径 | 业务参数 |
| --- | --- |
| POST `/v1/session` | `person`、`password` |
| GET `/v1/session`，GET `/v1/sessions` | 当前会话、本人活动会话 |
| POST `/v1/session/recheck`，`/v1/session/signout` | 口令复核使用 `password`，离开使用空对象 |
| POST `/v1/sessions/retire`，`/v1/session/password` | 本人会话 `id`，或 `current_password` 与 `new_password` |
| GET `/v1/desks` | 地区 `region` |
| POST `/v1/cases` | `id`、`title`、`region`、`document_digest` |
| GET `/v1/cases/{案件}` | 查看有权访问的案件 |
| POST `/v1/cases/{案件}/material`，`/v1/cases/{案件}/close` | 当前 `revision`，更新材料另传 `document_digest` |
| GET `/v1/work/enterprise`，`/v1/work/agency`，`/v1/work/desks` | 分页 `after`、`limit`，案件清单可筛 `phase` |
| POST `/v1/cases/{案件}/delegations` | `id`、`agent`、`scopes`、`expires_at` |
| GET `/v1/cases/{案件}/delegations`，`/v1/delegations/inbox` | 查看案件授权或待确认邀请，待确认支持 `after`、`limit` |
| POST `/v1/delegations/{授权}/accept`，`/v1/delegations/{授权}/revoke` | 确认用空对象，撤销需传 `reason` |
| POST `/v1/handoffs` | `request_id`、`case_id`、`desk`、`revision`，受托人另传 `delegation` |
| GET `/v1/handoffs/{凭证}`，POST `/v1/handoffs/{凭证}/cancel` | 查询或主动取消，取消使用空对象 |
| POST `/v1/desks/{窗口}/receive` | `confirmation_id`、`handoff_token` |
| GET `/v1/receipts`，GET `/v1/receipts/{回执编号}` | 可见回执支持 `after`、`limit`、`case` 和 `action` |
| POST `/v1/receipts/export` | `start`、`end`，可选 `case`、`action` |
| GET `/v1/audit` | 机构审计事件的 `after`、`limit` |
| POST `/v1/preservations` | 审计员登记保全：`cases`（1–20 个案件）、`expires_at`、`reason`，可选 `id`；需最近口令核验 |
| GET `/v1/preservations` | 本机构审计员的保全登记，整数游标 `after`、`limit` |
| GET `/v1/preservations/{保全}` | 保全详情与覆盖案件的委托、交接、回执及审计经过（按边界遮蔽） |
| POST `/v1/preservations/{保全}/release` | 审计员解除保全：`reason`；需最近口令核验 |

分页返回 `items` 和 `next_after`。导出的回执包使用左闭右开的时间范围，最长 31 天，每份最多 250 条。范围过大会返回明确拒绝，以便缩短时间或按案件导出。在本机用原签发密钥运行 `verify-bundle` 验证回执包签名。

## 窗口终端

运行 `python3 -m patent_gate.desk_client --help` 查看可用命令。客户端可登录、重新核验口令、登记案件、签发和接收凭证，以及查询身份和回执。为每个操作者选择独立的会话文件。口令由终端交互输入。签发结果中的凭证写入独占文件，标准输出只显示凭证状态。若会话或凭证文件已存在，客户端会保留该文件并要求选择新的路径。

## 备份和恢复

`backup` 可将活动数据库备份至新的本机文件，`verify-backup` 核对数据库结构、引用、审计链、处置台账健康和文件摘要。恢复从归档文件生成新的数据库文件，保留案件与冻结回执，同时作废归档中所有旧会话、待确认或已生效的代理授权及在途凭证。人员身份须经登记员重新核对、重置口令及启用，企业须重新授予所需代理权。原快照仍可独立核验。

第 007 题的去标识结果随处置后备份保留；恢复后登记员可用可信处置日志复核：`python3 -m patent_gate --db <恢复库> --key <密钥> --journal <处置日志> reconcile-dispositions`（`--check` 只读），或在恢复时一步完成：`python3 -m patent_gate --key <密钥> restore <快照> <新库> --disposition-journal <处置日志>`。即使恢复的是处置前的旧快照，复核也会依据日志中的 `link_digest` 与墓碑标识重新施加去标识，旧快照里的真人对应不会在重新对外服务的数据库中复活；日志链或 MAC 被破坏、日志与恢复库的委托对应不一致时复核拒绝写入。`trial` 命令会自动演示「处置后备份重开」与「处置前旧快照恢复后复核」两条路径的查询边界。
