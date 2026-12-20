# OIDC 会话绑定与精确撤权实现方案

**本仓实现已完成，待接入方联调与受控启用。** 基线为 `user-center` develop 的 `bd514f9`。本文定义身份提供方及通用接入客户端需要交付的能力，首个接入方为 `lp-server`。

> **评审修订记录（2026-12-19）：**
> 1. 明确下一个 MySQL 迁移为 `021_oidc_session_binding.sql`；`iam_sessions.oidc_sid` 必须可为 `NULL`，保证未绑定会话在唯一索引下共存。
> 2. 明确 `event_outbox` 增加 `target_client_id` / `target_service_owner` 路由列；`PendingEventsForClient`、`DueDeliveries`、`deliver` 与 `RetryDelivery` 四处均须按 `event_type + schema_version`、客户端授权范围 `oidc_client_ids` 和 `service_owner` 精确核验，且 `*` 与裸 `session.revoked` 不匹配 `session.revoked@2` 与 `oidc.grant.revoked`。
> 3. 补全会话撤销收口范围：覆盖 `auth.go`（`Logout`、`evictExcessSessions`、`ResetPassword`）、`oidc_consent.go`（`Logout`）、`session.go`（`RevokeOwn`、`RevokeOthers`）、`user.go`（`ChangePassword`、`ConfirmAdminEmailChange`、`SetStatus`、`Archive`、`ResetMFA`、`RevokeUserSessions`）、`security.go`（`refreshCredentialSessions`）、`integration.go`（`RevokeSession`）。统一通过 biz 层共享事务助手先锁用户行、条件更新 `iam_sessions`、撤销关联 `oidc_grants` 与刷新令牌、写审计与 Outbox，绝不反向锁 `oidc_clients`。
> 4. 复用现有 `committedError` 模式处理刷新令牌重放：事务内撤销刷新族、`oidc_grants` 并写入 `oidc.grant.revoked` Outbox 事件后必须先提交，再返回 `invalid_grant`。
> 5. 明确 `ValidateOIDCSession`、`UserInfo` 与 `Token` 的回退不降级规则：只要 `client.session_bound == true` **或** 令牌/授权记录本身携带 `sid` / `grant_ref`，均强制按绑定规则复核来源会话与授权记录。
> 6. `RevokeConsent` 除删除同意外，同步作废该用户与客户端之间的待同意请求（`oidc_consent_requests`）、未兑换授权码（`oidc_authorization_codes`）、活跃 `oidc_grants` 与刷新令牌，并发布 `oidc.grant.revoked`。
> 7. 第 4 节再认证（Step-up 操作挑战）保持独立排期，本期交付精确撤权、受控 `ValidateOIDCSession` 与版本化 Outbox 路由。

### 本仓实施记录（2026-12-20）

- 已实现迁移 021、管理端配置、按客户端绑定、受控 gRPC 校验、撤销事务和版本化投递。管理权限与载荷见[接口契约](../api.md#63-会话绑定与撤权)。
- 同意请求保留来源会话与发起时的策略，防止同账号换浏览器接续或策略回退丢失绑定。授权保存签发时的服务归属。保留当前浏览器的凭据变更只按旧授权引用通知该浏览器，避免延迟通知使新授权失效。
- 仓内已覆盖 SQLite、MySQL 存量迁移与并发、HTTP、gRPC 和管理端。生产容量、灾备恢复演练及接入方业务长连接与历史补读待验收。跨应用操作挑战仍独立排期。

## 1. 已确认的行为

用户在门户退出、发起 OIDC 退出，或由本人、管理员、受控集成客户端撤销会话后，该上游会话派生的业务会话必须失效。同一上游会话可以派生 A、B 两端会话，两端均须失效。同账号从其他上游会话登录的设备保留权限。撤回单个 OIDC 客户端的授权只影响该客户端命中的授权。

`user-center` 是上游会话和授权的权威来源。撤销事务提交后，从主库发起的新校验必须拒绝对应会话和授权。Outbox 按至少一次投递，由接入方持久化本地撤权、停止长连接和拒绝补读。上游退出响应以本地事务提交为准，签发服务不等待回调送达。

实施前，授权码和刷新链绑定 `client_id`、用户和身份版本，缺少来源浏览器会话。门户退出及部分会话撤销入口直接修改 `iam_sessions`，不同入口的 `session.revoked` 载荷也不一致。`userinfo` 主要依据账号状态、身份版本和客户端状态，无法按浏览器会话精确拒绝。 [OIDC 签发与校验](../../internal/biz/oidc.go) · [门户退出](../../internal/biz/auth.go) · [本人撤销](../../internal/biz/session.go) · [管理员撤销](../../internal/biz/user.go)

| 设计选项 | 取舍 | 建议 |
|---|---|---|
| 沿用 Outbox，增加受控 gRPC 在线校验 | 复用接入凭据、重试及管理员补投。接入方需实现状态查询和事件消费。 | 首期采用。在线校验负责提交后的拒绝，事件负责本地收敛。 |
| 增加标准 OIDC Back-Channel Logout | 标准 RP 可复用已有监听器。单凭异步登出通知无法覆盖提交后、通知抵达前的鉴权，并且仍需解决授权范围和恢复对账。 | 有通用 RP 需求时另立协议验收。 |
| 按 OIDC 客户端启用会话绑定或全量切换 | 按客户端启用可控制存量重登范围，也允许独立评估原有 `offline_access` 策略。全量切换会让所有存量 OIDC 客户端同时承担行为变化。 | 建议新增通用 `session_bound` 客户端策略，首轮仅启用已获准的接入登记。 |

协议依据见 [OIDC Back-Channel Logout 的会话标识契约](https://openid.net/specs/openid-connect-backchannel-1_0.html) 和 [OAuth 2.0 安全实践中的刷新令牌规则](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2)。

## 2. 领域模型与签发路径

| 数据 | 建议变更 | 约束 |
|---|---|---|
| `oidc_clients` | 新增 `session_bound`（默认 `FALSE`），由现有 OIDC 客户端管理入口按权限、版本和审计写入。 | 缺省沿用现有客户端策略。启用后拒绝校验和刷新无绑定的旧凭据。已签发的绑定凭据始终按绑定规则复核，配置回退不会取消绑定。 |
| `iam_sessions` | 新增唯一、可空的 `oidc_sid`（默认 `NULL`），在首个绑定授权发起时按会话行锁惰性分配。 | 同一来源浏览器会话的 A/B 共享 `sid`，不同浏览器会话不同。Cookie、令牌哈希及原始内部会话编号不出现在 OIDC 凭据或 Webhook 中。 |
| `oidc_consent_requests`、`oidc_authorization_codes` | 保存来源会话内部 ID（`session_id`）。 | 同意页加载及提交都要求当前门户会话与发起时一致。旧挂起记录或授权码缺来源时，启用绑定的客户端必须重新授权。 |
| 新增 `oidc_grants` | 主键 `grant_ref`，保存内部会话 ID、`client_id`、用户 ID、签发身份版本、授权 scope、`created_at`、`expires_at`、`revoked_at`。索引覆盖按会话撤销、按用户和客户端撤销、到期清理。 | 每次成功兑换产生独立授权，即使没有申请刷新令牌。新刷新记录沿用现有 `family_id` 存储对应的 `grant_ref`，整个轮换链保持同一引用。 |
| `integration_clients`、`event_outbox` | 接入客户端新增明确的 `oidc_client_ids` 授权范围。`event_outbox` 新增 `target_client_id` 与 `target_service_owner` 路由列。 | 写入、RPC 查询、初次投递、消费扫描（`PendingEventsForClient`/`DueDeliveries`）和管理员补投（`RetryDelivery`）均核对获准范围与归属。现有事件订阅的通配符 `*` 不授予精确撤权事件访问权限。 |

`sid` 用于关联上游浏览器会话，`grant_ref` 用于关联某个客户端的一次授权，`jti` 只标识一枚 JWT。共享 `sid` 允许不同获准客户端关联来自同一个浏览器会话的登录，因此跨所有者开放前须评审关联范围。首批 A/B 登记使用同一获准所有者。

1. **登录和同意。** `AuthorizeRequest` 在事务内重新读取用户、浏览器会话及客户端状态后分配或复用 `oidc_sid`。直接签发码与暂存同意请求共用绑定校验。`ConsentPrompt` 和提交同意均核对来源会话。同用户换会话后须重新发起授权。
2. **兑换。** `Token` 在事务里按现有规则校验客户端、回跳、授权码和 PKCE，并复核来源会话的绝对/空闲期、撤销状态、所属用户及身份版本。成功时创建授权记录，在 Access Token 上加 `sid`、`grant_ref`，在 ID Token 上加 `sid`。授权码消费、授权记录和初始刷新记录同事务提交，令牌只在提交后返回。
3. **使用和续期。** 绑定客户端的 `UserInfo` 与内部 RPC 共用授权有效性判断。沿用 `offline_access` 申请、scope 收缩和现有刷新轮换。绑定策略下，浏览器会话退出、过期或失效时刷新一并拒绝，即使原授权包含 `offline_access`。续期保留 `grant_ref`，不延长原授权或浏览器会话的绝对期限。识别刷新重用时，在现有令牌族撤销事务内撤销授权记录并发布精确事件，提交后再返回 `invalid_grant`。请求和校验都不延长门户空闲期。

保持平台 schema 存放 OIDC、会话和 Outbox 的现有布局。生产通过下一个 MySQL 迁移，SQLite 开发和测试同步更新 GORM 模型。清理到期或匿名化用户数据时，同时处理授权记录与引用，刷新重用和事件对账所需记录按保留策略保留。 [平台 schema 布局](../tenancy.md) · [现有 OIDC DDL](../../migrations/mysql/003_oidc.sql) · [令牌族字段](../../migrations/mysql/004_oidc_identity_version.sql) · [存储实现](../../internal/data/oidc_repo.go)

## 3. 撤销入口、提交顺序与 Outbox

| 撤权来源 | 撤销范围和事件 |
|---|---|
| 门户退出、OIDC 退出、本人指定会话、撤销其他会话、管理员多选/全部、内部 gRPC 撤销、超限自动踢出 | 获取本次实际撤销的会话，条件写入 `revoked_at`，使这些会话派生的授权和刷新链失效。按受影响的 OIDC 客户端发布 `session.revoked` v2。OIDC 退出的目标来自已认证的门户会话，延续现有回跳精确白名单。 |
| 撤回用户对某个客户端的同意、检测到某条刷新链被重用 | 仅撤销实际命中的 `grant_ref`。撤回同意还应作废该用户与客户端间待同意请求及未兑换授权码，避免旧流程在撤回后重新建立授权。按客户端发布 `oidc.grant.revoked`。刷新重用必须复用 `committedError` 模式先提交撤销和 Outbox 事件，再返回 `invalid_grant`。 |
| 改密、重置密码、MFA/Passkey 变更、停用、归档、匿名化 | 复用现有同事务的身份版本或状态事件。旧版本授权保持失效，重新启用只接受重新签发的授权。涉及批量撤销会话的入口（含 `bootstrap`、`ResetPassword`、`ChangePassword`、`ConfirmAdminEmailChange`、`SetStatus`、`Archive`、`ResetMFA`、`refreshCredentialSessions`）复用同一撤销入口，清理前先保全必要撤权事件。自然到期由在线校验判定。 |

**竞态与幂等。** 在 biz 层收敛会话撤销操作，复用 repo、审计和 Outbox。同一事务内按实际状态变化决定事件，重复提交已撤销对象不重复产生事件。授权类写路径统一按客户端、用户、浏览器会话、凭据/授权行顺序获取锁，先定位目标再在锁内复读及条件更新。会话撤销从用户行开始，按稳定顺序锁定会话和授权，已持用户锁的调用不反向获取客户端锁。MySQL 使用 `FOR UPDATE` 或条件更新加受影响行数判定。审计或 Outbox 写入失败时回滚业务事务。Redis 中的 Step-up 状态在提交后清理，安全判定以数据库状态为准。

**事件契约。** 延续现有事件信封、请求头和签名方式。内部路由元数据用于精确限制订阅方。每趟投递校验目标 `client_id` 当前归属与事件记录一致，且在接入客户端授权范围内。建议在现有 `event_subscriptions` 支持显式订阅 `session.revoked@2`。原事件名订阅和通配符沿用 v1 行为，精确事件仅投给订阅对应事件及版本的获准客户端。`oidc.grant.revoked` 也须明确订阅并核对同样的授权范围。旧版本缺少会话引用时，消费方进入对账，不能把缺失引用默认为撤销全账号。

| 事件 | payload 字段 |
|---|---|
| `session.revoked` v2 | `user_id`、`client_id`、非空 `session_refs`、`cause`。批量按体积限制拆分为独立事件，每个事件只含该客户端受影响的会话。 |
| `oidc.grant.revoked` v1 | `user_id`、`client_id`、非空 `grant_refs`、`cause`。授权撤销后重新同意签发新引用，旧事件只命中旧引用。 |

数字 ID、版本在载荷中以十进制字符串传输。签名覆盖原始事件体，由 `event_id` 支持幂等。`aggregate_revision` 不作为会话撤销的全局水位。投递失败沿用现有退避和管理员重试。审计与监控记录操作、结果与积压，禁止记录 Cookie、原始授权码、Token、哈希、再认证材料或直接用会话引用作指标标签。 [现有事件与签名](../architecture.md#8-outbox-与接入客户端) · [Outbox 数据实现](../../internal/data/misc_repo.go)

## 4. 内部校验与可独立排期的再认证

**`IntegrationService.ValidateOIDCSession`。** 请求传 `client_id`、`sub`、`sid`、`grant_ref`、`identity_version`。这些值由已验证上游 JWT 的服务提取。调用方凭据继续走现有 gRPC 拦截器和方法白名单，再校验显式的 OIDC 客户端授权范围及 `service_owner`。主库同一快照核对客户端、账号安全限制、浏览器会话及授权记录，响应只返回有效性，依赖故障返回 `Unavailable`。无效或不匹配的引用返回 `active=false`，无权访问该客户端返回 `PermissionDenied`。接入方按拒绝处理未知状态，不能沿用旧的正向结果。

**对账。** 接入方先创建订阅，再拿本地已知会话引用逐项调用校验，按事件重叠区间对照结果。初版复用单条校验，实际容量不足时再评审受限批量接口。基线之后的增量使用现有 Outbox。`lp-server` 的本地会话、WSS 和回放逻辑由接入方负责。 [现有内部 gRPC 契约](../api.md#7-内部-grpc) · [gRPC 鉴权拦截器](../../internal/server/grpc.go)

**再认证独立交付。** 现有 Step-up 仅给门户会话写短时状态。建议接入方通过受控 RPC 登记一次性操作挑战，绑定应用、授权、待执行操作和业务会话，由用户在门户中完成当前再认证策略。门户按登记回调将短时不透明证明交回，使用响应体或表单 POST。接入方经 gRPC 兑换，核对 `sub`、`sid`、`client_id`、`grant_ref`、身份版本、操作和幂等键，原子消费证明。证明只保存摘要。每次兑换先复核当前授权。同键同参重试可读取已提交的校验结果，不得授权不同操作。身份版本变更或撤销后旧证明无效。这项能力供需要再认证的业务操作复用，精确撤权可先验收。 [现有再认证状态](../../internal/biz/security.go)

## 5. 实施与迁移顺序

1. **迁移与数据层。** 新增字段、模型和授权存储，先保持策略缺省值。编写 MySQL 存量升级和 SQLite 功能测试，核对查询索引和过期数据清理。
2. **签发与权威校验。** 接好授权、同意、兑换、刷新、`UserInfo` 和内部 RPC。实现接入客户端绑定范围和协议生成。先用新增测试客户端验收，核对现有客户端行为。
3. **事务撤销与事件投递。** 按撤销入口清单统一调用 biz 层共享逻辑。补精确事件路由、批量条件更新、审计与回滚用例。同步更新 [接口](../api.md)、[数据模型](../data-model.md)、[部署运维](../operations.md) 和相关 OpenAPI/Proto。
4. **受控启用和回退。** 所有签发、同意、刷新、校验和事件 worker 完成升级后，再建立接入登记、订阅并启用客户端会话绑定。已启用客户端的存量码、刷新链和无会话绑定 Access Token 重新走授权。门户会话可在仍有效时建立新绑定。接入方切换时撤销无可信映射的旧业务会话。应用回滚前先冻结受影响客户端的签发、刷新与状态校验，保留迁移字段及撤权记录。数据库从旧备份恢复时先拒绝受影响范围的旧凭据，核对提交后的撤权证据和 Outbox。水位无法核实时，撤销受影响范围的门户会话和授权、作废未兑换授权码和待同意请求，要求重登后再恢复流量。 [现有备份恢复约定](../operations.md#71-恢复会带回会话不会带回-redis实测结论)
5. **再认证。** 精确撤权和接入权限验收后，可独立交付操作证明协议及测试。两仓业务联调仍以已签核的再认证契约为准。

## 6. 评审验收

| 用例 | 通过标准 |
|---|---|
| 绑定、作用范围 | 同一来源会话签发 A/B 两端授权，另一设备及其他用户作为对照。门户退出、OIDC 退出、本人/管理员/gRPC 撤销、自动踢出逐项验证。提交后在线查询立即失效，两端收到正确事件，对照组继续有效。 |
| 授权撤回、过期和新授权 | 只撤回 A，同一会话的 B 保持有效。旧同意请求、旧授权码及旧刷新令牌均被拒，重新同意生成新 `grant_ref`。回放旧事件不影响新授权。绝对/空闲过期和停用再启用均有拒绝旧授权用例。 |
| 并发和中断 | 用真实 MySQL 并发执行授权码兑换、刷新、退出、撤回授权和批量撤销。撤销先提交时后续操作被拒，签发先提交时随后撤权能够命中。模拟 Outbox 或审计落库失败，业务写一起回滚。刷新重用的授权撤销提交后返回错误。 |
| 接入权限与数据面 | 用两个不同所有者、同所有者但未获准的客户端和过期凭据验证拒绝。无关客户端即使订阅 `*` 也收不到精确撤权事件。停用接入客户端、撤回其绑定及管理员补投均重新验证许可。 |
| 旧版本、投递和恢复 | 验证未启用客户端的现有流程，已启用客户端的旧无绑定凭据拒绝。模拟突然断开、延迟、重复、补投和恢复旧快照，校验拒绝及持久化事件可对账。线上容量按实际活动会话、内部校验 QPS 和 MySQL 主库延迟取证。 |
| 单独交付的再认证 | 验证跨应用、主体、授权、会话、操作、版本、过期和重放均拒绝，同键同参可确认既有结果，远端调用收不到原始门户凭据或认证因素。 |

实现后运行 `make api`、`make wire`、`go build ./...`、`go vet ./...`、`go test ./...`，并对会话、OIDC、集成与存储包补 race 和真实 MySQL 用例。管理端如涉及前端改动，再跑 Web 测试和登记流程。仓库用例通过后，由首个接入方验收正常请求、旧凭据拒绝、历史补读和长连接断开。

评审已通过。会话绑定按 OIDC 客户端启用，启用后无绑定的旧凭据重新授权。首批共享 `sid` 的 A/B 应用使用同一获准的服务归属。精确撤权订阅 `session.revoked@2` 与 `oidc.grant.revoked`。跨应用再认证单独排期。正式接入登记、回调验收和逐客户端启用记录在对应环境的实施回执中。
