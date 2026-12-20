# API 契约

契约来源：`api/usercenter/v1/*.proto`，生成物包括 `*.pb.go`、`*_grpc.pb.go`、`*_http.pb.go` 与根目录 `openapi.yaml`。前端类型从 OpenAPI 生成，不手写第二套响应结构。

## 0. OpenAPI 边界

`openapi.yaml` 由 proto 经 `protoc-gen-openapi` 生成，只覆盖 ProtoJSON 接口。以下内容不在生成物中，以本文为准：

- Cookie/CSRF 安全方案（`uc_session`、`uc_csrf`、`X-CSRF-Token`），见 §2；
- OAuth start/callback 与 OIDC discovery/JWKS/authorize/token/userinfo/logout 等 raw route；
- CSV 导出下载（平台与组织审计），见 §5 与 §V2.4。

这些路由由 `internal/server/http.go` / `internal/server/oidc.go` 直接注册，不是 proto HTTP 规则，因此 `openapi.yaml` 没有对应的 `securitySchemes` 或 path。前端类型生成只依赖 JSON API，不受影响；若要把 OpenAPI 作为对外契约发布，需要补生成后处理或更换生成器，不能手改生成物（`make api` 会覆盖）。

## 1. 通用约定

- 前缀：`/api/v1`；公开认证在 `/api/v1/auth/*`。
- JSON：ProtoJSON，`snake_case`；保留空集合与 false，拒绝未知字段；枚举使用小写字符串（`enabled`、`disabled`、`archived`、`allow`、`deny`）。
- ID、revision、计数：十进制字符串。前端不得先转 `Number` 再转回字符串。
- 时间：RFC 3339 UTC（例：`2026-11-02T08:00:00Z`）。
- 成功：资源对象直接返回；列表 `{items, meta:{next_page_token,total_size}}`。
- 失败：使用 HTTP 状态码，响应体 `{code, reason, message, metadata}`；不再使用 HTTP 200 + `success=false`。
- 分页：`page_size` 默认 20、上限 100；`page_token` 不透明并绑定筛选条件。
- 并发：敏感写操作必须携带 `expected_revision`；策略写操作携带 `expected_policy_revision`；冲突返回 409 + `current_revision` / `current_policy_revision`。
- 审计：管理写操作必须携带非空 `reason`（≤512 字符），不自动填充默认理由；缺失时返回 400 `VALIDATION_FAILED`。高风险操作要求近期 Step-up。
- 请求大小：JSON 请求体最多 1 MiB，超限返回 413。更新掩码逐字段匹配，未列入掩码的字段保持不变。

## 2. Cookie 与 CSRF

| Cookie | 属性 | 用途 |
|---|---|---|
| `uc_session` | HttpOnly, SameSite=Lax, Secure（生产） | 浏览器会话 |
| `uc_csrf` | 非 HttpOnly, SameSite=Lax | 双提交 CSRF 令牌 |

所有 `POST`/`PATCH`/`PUT`/`DELETE` 到 `/api/v1` 的请求必须带 `X-CSRF-Token`，其值等于 `uc_csrf` Cookie。首次访问 `GET /api/v1/auth/context` 会下发 Cookie。`Authorization: Bearer` 不用于浏览器接口。

## 3. 认证流程

```text
GET  /auth/context                      → 注册开关、提供方、csrf_token、密码策略
POST /auth/registration-challenges      {email} → {challenge_id, expires_at}
POST /auth/register                     {username,email,password,code,challenge_id,terms_version}
POST /auth/login                        {username,password} → authenticated | mfa_required
POST /auth/mfa/complete                 {challenge_id,code} → authenticated + Set-Cookie
POST /auth/logout                       撤销当前会话 + 清 Cookie
POST /auth/password-reset-challenges     {identifier} → 统一响应，不泄露账号是否存在
POST /auth/password-reset                {challenge_id,code,new_password}
GET  /auth/providers/{provider}/start    ?mode=login|bind|verify → 302 到提供方
GET  /auth/providers/{provider}/callback ?state&code → 302 / Set-Cookie
```

登录成功后，服务端设置 Cookie，响应不返回 bearer token。需要第二因素时，登录接口先返回短期 challenge，完成验证后才建立会话。`LoginReply.password_change_required` 要求先改密码，`mfa_enrollment_required` 要求管理员绑定 TOTP 或 Passkey。
密码和 Passkey 登录的 `remember` 决定会话 Cookie 是否保留到会话到期。两种 Cookie 都受同一服务端有效期和空闲超时约束。

自助密码重置只向当前已验证的邮箱发送验证码。管理员发起的密码重置和激活可使用管理员为账号指定的邮箱。密码重置挑战绑定签发时的邮箱和身份版本。

OAuth 使用单次 `state`（Redis）与 HttpOnly state Cookie，`mode=bind` 必须已登录。回调只接受服务端交换，未绑定身份会返回 `OAUTH_NOT_BOUND`。OAuth 登录重定向到 `/login?mfa_challenge=...` 完成已有的 TOTP 或 Passkey 第二因素。Passkey 挑战使用重定向的 URL fragment 传给 SPA。禁用提供方后，登录入口和待处理的回调均会拒绝。

纯 OAuth 账号可用 `mode=verify` 重新认证已经绑定的外部身份。state 绑定当前用户、会话和身份版本，回调 subject 必须仍属于当前用户；成功后服务端保存 5 分钟主认证证明。该证明允许设置首个本地密码或开始 MFA 设置，不替代已经启用的第二因素。已有 MFA 时，先完成 `/me/security:verify`，再设置首个本地密码。证明不返回给浏览器，跨会话、过期、身份变更及 state 重放均被拒绝。

## 4. 本人接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/me` | 本人资料（含邮箱、角色、MFA 状态） |
| PATCH | `/me` | `display_name`、`update_mask`、`expected_revision` |
| POST | `/me/password:change` | 当前密码 + 新密码；成功后其他会话撤销 |
| POST | `/me/email-challenges` | 新邮箱 + 当前密码；验证码发往新邮箱 |
| POST | `/me/email:confirm` | 完成换绑；提升身份版本 |
| GET | `/auth/providers/{provider}/start` | 第三方登录/绑定入口（`?mode=bind` 需登录） |
| GET | `/auth/providers/{provider}/callback` | 服务端 code 交换、绑定或建立会话 |
| GET | `/me/external-identities` | 绑定列表（subject 脱敏） |
| DELETE | `/me/external-identities/{id}` | 不能移除最后一种登录方式；要求 Step-up |
| GET | `/me/security` | `mfa_enabled` 表示已绑定 TOTP 或 Passkey，`totp_enabled` 表示已完成 TOTP 绑定。另返回密码可用性、剩余恢复码数量和 Step-up 状态。 |
| POST | `/me/mfa:setup` | 当前密码 → 一次性 secret + otpauth URI |
| POST | `/me/mfa:confirm` | 首个 TOTP → 返回 8 个恢复码（仅本次） |
| POST | `/me/mfa:disable` | 密码 + TOTP/恢复码 |
| POST | `/me/mfa/recovery-codes:rotate` | 密码 + TOTP → 新恢复码 |
| POST | `/me/security:verify` | 校验当前密码或近期 OAuth 主认证证明。已启用 TOTP 时还需动态码或恢复码。仅绑定 Passkey 时通过 WebAuthn 断言完成 Step-up。证明有效期为 5 分钟。 |
| GET | `/me/sessions` | 本人会话，不返回令牌 |
| DELETE | `/me/sessions/{id}` | 撤销本人会话 |
| POST | `/me/sessions:revoke-others` | 撤销除当前外全部会话 |
| GET/PUT | `/me/session-roles` | 查看/切换激活角色（动态互斥） |
| GET | `/me/authorization` | 当前权限投影 + 菜单键 + 版本 |
| GET | `/me/security-events` | 本人登录/安全事件 |

## 5. 管理用户接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/admin/overview` | 受 `identity.user.list` 范围约束的统计 |
| GET | `/admin/users` | `keyword/status/role_id/mfa_enabled/page_size/page_token` |
| POST | `/admin/users` | 仅创建默认 `member`；其他角色走独立分配；设置初始密码另需 credential.update + Step-up；禁止 balance/group |
| GET | `/admin/users/{id}` | 核心资料 + 角色 + MFA 状态 |
| PATCH | `/admin/users/{id}` | 仅资料字段；CAS + reason |
| POST | `/admin/users/{id}:set-status` | enabled/disabled；禁用会撤销全部会话 |
| POST | `/admin/users/{id}:archive` | 归档；要求 Step-up；root 受保护 |
| POST | `/admin/users/{id}/password-reset-requests` | 发送重置链接；不返回密码 |
| POST | `/admin/users/{id}/mfa:reset` | 要求 Step-up；提升身份版本 |
| POST | `/admin/users/{id}/email-changes` | 新邮箱变更挑战；要求 Step-up；验证码发往新邮箱 |
| POST | `/admin/users/{id}/email-changes:confirm` | 校验验证码、更新邮箱、撤销该用户会话 |
| GET | `/admin/users/{id}/sessions` | 范围受限的会话读取 |
| POST | `/admin/users/{id}/sessions:revoke` | 指定或全部撤销，写审计 |
| GET | `/admin/users/{id}/effective-permissions` | 角色、继承、Scope、拒绝解释 |
| POST | `/admin/users:export` | 生成 CSV；字段白名单 |
| GET | `/admin/exports/{id}` | 只能访问有权限的任务 |
| GET | `/admin/exports/{id}/download` | 再次验证当前会话、任务归属、权限版本与授权有效期 |

用户管理创建/更新/启停/归档及安全动作必须携带 `expected_policy_revision`；操作已有用户还需 `expected_revision`。非 root 管理员不能变更 root 凭据、邮箱或 MFA。接入客户端轮换和停用也要求目标 revision。

邮箱仅在调用者拥有 `identity.user.contact.read` 时返回；否则列表与详情中的邮箱为空字符串。邮箱关键词检索还要求完整范围的联系方式读取权限，避免通过筛选推断被隐藏的邮箱。前端遮罩不是安全边界。

## 6. IAM 接口

| 接口族 | 路径 |
|---|---|
| 资源/权限 | `GET /admin/iam/resources`；`/admin/iam/permissions` list/get/create/patch；`{id}:set-status`、`{id}:archive`、`{id}/references` |
| 角色 | `/admin/iam/roles` list/create/get/patch；`{id}:copy`、`{id}:set-status`、`{id}:archive`、`{id}/members` |
| 角色关系 | `GET/PUT /admin/iam/roles/{id}/permissions`、`/inheritance`；`POST /admin/iam/roles/{id}:preview` |
| 分配 | `GET /admin/users/{id}/roles`；`GET /admin/iam/assignments`（用户/角色/状态筛选）；`POST /admin/iam/assignments`；`{id}:revoke`；`assignments:batch-preview`、`assignments:batch-assign`（≤100，整批原子） |
| 委派 | `GET/POST /admin/iam/delegations`；`PATCH /{id}`；`POST /{id}:revoke`（目标角色、用户范围、assign/revoke、有效期；V1 列表不分页） |
| 约束 | `GET/POST /admin/iam/constraints`；`PATCH/DELETE /admin/iam/constraints/{id}` |
| 菜单 | `GET/POST /admin/iam/menus`；`PATCH /admin/iam/menus/{id}`；`{id}:archive` |
| 解释/模拟 | `POST /admin/iam/authorization:explain`、`authorization:simulate`；`resource_id` 非空时返回 400，资源级解释需在资源 owner 执行 |

所有 IAM 管理写必须携带 `reason` 与 `expected_policy_revision`，修改/复制/撤销已有资源还需其 `expected_revision`；角色/分配/约束变更要求 Step-up。

## 6.1 组织、部门、成员与组织域 IAM（V2.2 / V2.3）

| 接口 | 说明 |
|---|---|
| `GET/POST /api/v1/orgs` | 我的组织 / 创建组织（创建者为 owner） |
| `GET/PATCH /api/v1/orgs/{id}`；`{id}:archive` | 组织详情/改名/归档；归档要求 owner 或平台管理员 |
| `GET/POST /api/v1/orgs/{id}/members` | 成员列表/添加（用户名或邮箱、角色、部门） |
| `PATCH/DELETE /api/v1/orgs/{id}/members/{user_id}` | 修改角色/部门、移除；要求当前 revision |
| `POST /api/v1/orgs/{id}/members:leave` | 主动退出；最后一名 owner 不能退出 |
| `/api/v1/orgs/{id}/departments*` | 部门列表/创建/修改/归档；禁止父子成环 |
| `GET /api/v1/admin/organizations`；`{id}:archive` | 平台 root/admin 查看/归档全部组织 |

组织角色规则：

- `owner` 可管理成员与部门、授予/撤销 owner；最后一名 owner 不能被降级、移除或退出。
- `admin` 可管理 member、添加 admin，但不能修改 owner 或其他 admin。
- `member` 只读组织与部门；成员列表中的邮箱对普通 member 隐藏。
- 平台 `root/admin` 对组织拥有 `platform` 角色，可查看与归档全部组织。
- 组织归档、成员添加/角色变更/移除和平台归档要求近期 Step-up（MFA）；成员退出、创建组织与部门维护不要求 Step-up。
- 组织角色与平台 IAM 角色相互独立；组织域 IAM 在 `organization:{id}` 上下文求值，平台角色不会获得组织内权限。

组织域 IAM（V2.3）：

| 接口 | 说明 |
|---|---|
| `GET /api/v1/orgs/{id}/iam/roles` | 本组织角色（含内置 `org_owner/org_admin/org_member`）与 Grant |
| `GET /api/v1/orgs/{id}/iam/permissions` | 可授予的组织域权限目录（`context_types` 含 `organization`） |
| `POST /api/v1/orgs/{id}/iam/roles` | 创建自定义角色（`org_` 前缀保留；仅 allow；scope 受权限支持范围约束） |
| `PATCH /api/v1/orgs/{id}/iam/roles/{role_id}` | 修改名称/描述；要求 `expected_revision` |
| `PUT /api/v1/orgs/{id}/iam/roles/{role_id}/permissions` | 覆盖角色 Grant；要求 `expected_revision` |
| `POST /api/v1/orgs/{id}/iam/roles/{role_id}:archive` | 归档自定义角色；仍被分配时返回 `ORGANIZATION_ROLE_IN_USE` |
| `GET /api/v1/orgs/{id}/iam/assignments` | 本组织授权列表（含成员、角色、来源、有效期） |
| `POST /api/v1/orgs/{id}/iam/assignments` | 给本组织成员分配自定义角色；内置角色必须经成员角色接口调整 |
| `DELETE /api/v1/orgs/{id}/iam/assignments/{assignment_id}` | 撤销授权；`expected_revision`、`reason` 走 query |
| `GET /api/v1/orgs/{id}/audits` | 本组织审计（`action`/`from`/`to`/`offset`/`page_size`） |

租户隔离语义：

- `{id}` 是唯一租户选择器，请求体不能覆盖；其他组织的角色/分配/事件 ID 一律按不存在处理。
- 组织操作要求有效成员身份；平台 `root/admin` 保留显式覆盖，用于治理与支持。
- 自定义角色不能授予平台权限（`identity.*`、`iam.*`、`settings.*` 等），内置角色不可修改或归档。
- 组织审计只返回 `organization_id` 匹配的事件；平台审计仍保留全量可见性。
- 创建/修改/归档角色、分配/撤销角色与成员增改删要求近期 Step-up。

## 6.2 OIDC Provider（V2）

标准授权码 + PKCE 流程：

```text
GET  /.well-known/openid-configuration   issuer、端点、支持的 scope/算法
GET  /oidc/jwks                          RSA 公钥（kid）
GET  /oidc/authorize                     需浏览器会话；redirect_uri 必须精确注册
POST /oidc/token                         authorization_code / refresh_token
GET  /oidc/userinfo                      Bearer access token
```

- 支持 `openid profile email offline_access`；`offline_access` 才返回 refresh token。
- PKCE 仅支持 `S256`；public client 强制 PKCE。
- ID/access token 使用 RS256；`kid` 对应 JWKS。生产必须通过 `OIDC_SIGNING_KEY_PATH`/`OIDC_SIGNING_KEY_PEM` 提供稳定 RSA 私钥，否则重启后 token 失效。
- 客户端管理：`GET/POST /admin/oidc-clients`、`PATCH /{id}`、`{id}:rotate-secret`、`{id}:disable`；密钥只返回一次。
- 交互式同意（V2.4）：无有效同意时 `/oidc/authorize` 302 到 `/consent?handle=<opaque>`；`prompt=consent` 强制重新征询，`prompt=none` 且缺少同意时返回 `interaction_required`。`/me/oidc-consents` 可列出与撤销。

### 6.3 会话绑定与撤权

- OIDC 客户端创建和更新支持 `session_bound`，默认关闭。PATCH 省略时保留当前策略，显式传 `false` 可关闭。开启后拒绝未绑定的旧码、刷新令牌和 Access Token。已绑定的凭据始终校验来源会话和授权，即使随后关闭策略。
- 同意页只能由发起授权的浏览器会话读取和提交。没有可信来源的历史同意页需要重新授权。绑定时同一浏览器的多个应用共享 `sid`。每次兑换生成独立 `grant_ref`，无需 `offline_access`。Access Token 携带两者及十进制字符串 `identity_version`，ID Token 仅新增 `sid`。
- 刷新保留原授权，不能扩大 scope 或延长原授权和来源会话的绝对期限。授权、同意、刷新、UserInfo 和在线校验均不续门户空闲期。来源会话过期或被撤销时，UserInfo 返回 HTTP 401，兑换和刷新返回 HTTP 400 `invalid_grant`。
- 撤回应用同意会终止该用户在该应用的待同意请求、未用码、授权和刷新链。刷新重放会终止该次授权及整条刷新链。其他设备或应用按实际命中范围处理。

## 7. 内部 gRPC

`IntegrationService` 仅注册在 `:9090`，不注册浏览器 HTTP 方法。调用方必须携带数据库接入客户端的 `authorization: Bearer <client_id.secret>`；凭据状态/有效期/方法白名单逐次校验。旧 `USER_CENTER_INTEGRATION_TOKEN` 旁路已移除。

| RPC | 语义 |
|---|---|
| `ValidateSession` | 校验原始会话令牌、应用、身份版本、状态、有效期；application_code 必填且等于签发值（V1 为 user-center） |
| `ValidateOIDCSession` | 从已验证的 Access Token 提取 `client_id`、`sub`、`identity_version`、`sid`、`grant_ref`，五项均为字符串。仅返回 `active` 布尔值 |
| `ValidateSubject` | 只读用户启停与身份版本，供调用方组合本地凭据状态 |
| `GetUser` / `BatchGetUsers` | 最小核心资料，批量 ≤100 |
| `GetSessionAuthorization` | 校验应用后，仅返回调用方 service_owner 拥有资源的权限投影 + 菜单键 |
| `GetResourceAuthorization` | execution_point 等于 operation；提供真实 owner_user_id/resource_id；调用方匹配资源 owner；返回该对象最小范围与 valid_until |
| `RevokeSession` | 携带 session_token 用户证明与 reason，只撤销同用户/同应用会话；审计与撤销同事务 |

### 7.1 校验范围与明确订阅

通过 `/api/v1/admin/integration-clients` 创建或更新接入客户端，`allowed_methods` 加入 `ValidateOIDCSession`，`oidc_client_ids` 填同一 `service_owner` 下的 OIDC 客户端公开 ID。更新会整体替换授权范围，空列表或省略会清空。无效或过期机器凭据返回 `Unauthenticated`，缺少方法许可、目标不在清单中或归属不符返回 `PermissionDenied`，依赖故障返回 `Unavailable`。账号受限、版本错误、会话或授权无效、引用不匹配时返回 `active=false`。调用方仅在本次校验成功且为真时放行。

| `event_subscriptions` 显式订阅 | 事件类型与版本 | `payload` |
|---|---|---|
| `session.revoked@2` | `session.revoked` v2 | `user_id`、`client_id`、非空 `session_refs`（即 sid）、`cause` |
| `oidc.grant.revoked` 或 `oidc.grant.revoked@1` | `oidc.grant.revoked` v1 | `user_id`、`client_id`、非空 `grant_refs`、`cause` |

每个事件仅覆盖一个目标客户端，每批最多 100 个引用。`*` 和裸 `session.revoked` 都不覆盖这两类精确事件。v1 会话撤销不含内部会话编号，缺少引用时按已知授权逐条对账，不能据此退出整个账号。签名、重试和幂等见[架构说明](architecture.md#8-outbox-与接入客户端)。

## 8. 错误码

| HTTP | reason | 前端行为 |
|---|---|---|
| 400 | `VALIDATION_FAILED`、`CHALLENGE_INVALID` | 字段提示；挑战失败不区分账号存在性 |
| 401 | `UNAUTHENTICATED`、`SESSION_REVOKED`、`INVALID_CREDENTIALS` | 清缓存并登录 |
| 403 | `PERMISSION_DENIED`、`PROTECTED_ACCOUNT`、`ROOT_PROTECTED` | 明确无权；不降级为旧角色模式 |
| 403 | `STEP_UP_REQUIRED`、`MFA_ENROLLMENT_REQUIRED`、`PASSWORD_CHANGE_REQUIRED` | 进入验证/改密流程 |
| 403 | `DELEGATION_REQUIRED` | 当前角色未被委派覆盖该目标/动作 |
| 404 | `USER_NOT_FOUND`、`RESOURCE_NOT_FOUND` | 无权获知存在性的对象统一不存在 |
| 409 | `REVISION_CONFLICT`、`USERNAME_EXISTS`、`ROLE_CONSTRAINT_VIOLATION`、`POLICY_CONFLICT`、`OAUTH_NOT_BOUND`、`OAUTH_ALREADY_BOUND` | 回读、展示差异、重新提交 |
| 401 | `INTEGRATION_AUTH_FAILED`（gRPC 映射为 Unauthenticated） | 检查接入客户端凭据、允许方法与有效期 |
| 429 | `RATE_LIMITED`、`MFA_LOCKED` | 使用 Retry-After/倒计时，不高速重试 |
| 503 | `DEPENDENCY_UNAVAILABLE`、`AUTHORIZATION_UNAVAILABLE` | 显示服务异常并保持拒绝，不显示空权限 |

## 9. 示例

```json
{
  "id": "12345",
  "username": "demo.user",
  "display_name": "演示用户",
  "email": "demo@example.com",
  "email_verified": true,
  "status": "enabled",
  "revision": "8",
  "identity_version": "4",
  "created_at": "2026-11-02T08:00:00Z",
  "mfa_enabled": false,
  "roles": [{"id": "3", "code": "member", "name": "普通成员"}]
}
```

```json
{
  "code": 409,
  "reason": "REVISION_CONFLICT",
  "message": "数据已被更新，请刷新后重试",
  "metadata": {"request_id": "req_example", "current_revision": "9", "conflict_type": "target"}
}
```

## V2.4 新增契约（W1–W3）

### OIDC 同意与登出

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/.well-known/openid-configuration` | 新增 `end_session_endpoint` |
| GET/POST | `/oidc/logout` | `id_token_hint`、`client_id`、`post_logout_redirect_uri`、`state`；白名单精确匹配；无论回跳是否被接受都先撤销本地会话并清 Cookie，失败返回错误页（不回跳） |
| GET | `/api/v1/me/oidc-requests/{handle}` | 同意页展示：客户端名、请求 scopes、已授予 scopes、回调 host、有效期 |
| POST | `/api/v1/me/oidc-requests/{handle}:decide` | `{approve, remember}`；返回 `redirect_url`。handle 一次性消费、绑定用户 |
| GET/DELETE | `/api/v1/me/oidc-consents` / `/{client_id}` | 列出/撤销已记住的同意 |

`/oidc/authorize` 现在在无有效同意时 302 到 `/consent?handle=<opaque>`；`prompt=consent` 强制重新征询，`prompt=none` 且缺少同意时返回 `interaction_required`。OIDC 客户端新增 `post_logout_redirect_uris` 字段（创建/更新均可写，最多 10 个，必须为 HTTPS 或 localhost HTTP）。

### 组织与企业化

| 方法 | 路径 | 说明 |
|---|---|---|
| POST/GET | `/api/v1/orgs/{id}/invitations` | 发起（需 `organization.member.manage` + Step-up + `reason`）与列出邀请（需 `organization.member.manage`，因为包含被邀请人邮箱） |
| DELETE | `/api/v1/orgs/{id}/invitations/{invitation_id}` | 撤销；`expected_revision`、`reason` 走 query |
| POST | `/api/v1/orgs/invitations:accept` | 登录态下凭邮件令牌接受；邮箱不匹配统一 404 |
| GET | `/api/v1/orgs/{id}/iam/authorization:explain` | `user_id`、`operation`；只用本租户事实，复用 `authorization.Evaluate` |
| POST | `/api/v1/orgs/{id}/audits:export` | 复用平台导出任务；返回 `ExportJob` |
| GET | `/api/v1/orgs/{id}/audits/exports/{export_id}/download` | 与平台下载共用同一流式通道，任务行带 `organization_id` |

组织事件类型见 [架构 §8.1](architecture.md)。邀请有效期默认 72 小时，可用 `ORG_INVITATION_TTL_HOURS`（1–720）配置；单组织待接受邀请上限 50。邀请列表包含被邀请人邮箱，因此与创建/撤销同要求 `organization.member.manage`。接受邀请始终要求账户邮箱已验证；若部署关闭了注册邮箱验证，被邀请人需先走改邮箱验证流程。

### 集成面与治理

| 方法 | 路径 / RPC | 说明 |
|---|---|---|
| gRPC | `IntegrationService.Authenticate` | `app_id/username/password/request_id` → `authenticated` 或 `mfa_required`；会话 audience 绑定接入客户端 `code` |
| gRPC | `IntegrationService.CompleteMFA` | 单次消费挑战；挑战绑定应用与身份版本 |
| GET | `/api/v1/admin/audits/{id}`（前端路由） | 详情页 `/admin/audits/:id`，返回列表保留筛选 |
| GET | `/api/v1/admin/settings/providers` | 只读：启用状态、凭据来源（env）、是否已配置、回调地址、所需环境变量；不回显凭据 |
| GET/PATCH | `/api/v1/admin/settings/organization` | 配额开关、每用户上限（1–1000）、是否统计归档组织 |
| POST | `/api/v1/me/username:update` | `username/current_password/expected_revision/reason`；Step-up 必填 |
| POST | `/api/v1/admin/iam/assignments:preview` | 单条预览：复用批量预览计算，返回将获得的权限、deny、scope、有效期与拒绝原因 |

### 已明确的决策

- **凭据来源单一化**：外部 provider 凭据只从环境变量读取（`OAUTH_GITHUB_*` / `OAUTH_GOOGLE_*`），不入库、不回显；`/admin/settings/providers` 只做只读可视化与启停，启停仍走 `/admin/settings/auth` 的 `providers` 字段（写审计并推进 policy revision）。若未来入库，需要加密、轮换与审计设计，并先移除环境变量来源，避免两处同时生效。
- **用户名只能自助修改**：`UpdateUsername` 只暴露在 `/api/v1/me`，管理端没有改名 RPC，避免审计主体歧义。规则（格式、归一化、保留字）与注册路径共用同一函数。
- **组织配额默认关闭**：开启后每用户默认 5 个（可配 1–1000），平台管理员（root/admin）豁免；归档组织默认不计入。
- `ExchangeLegacySession` 仍在当前 API 范围之外。WebAuthn/Passkey、个人信息保留清理、企业目录同步和组织级 SoD 已实现。独立 schema 的存量切换通过运维 CLI 执行。[个人信息保留与清理](operations.md#个人信息保留与清理v24-r14) · [租户切换](tenancy.md#4-启用与-cutover) · [SCIM 端点与凭据](scim.md)

### 组织委派 API

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/api/v1/orgs/{id}/iam/delegations` | `organization.iam.constraint.read`（owner + admin） | 列出本组织委派，平台委派与其他租户不可见 |
| POST | `/api/v1/orgs/{id}/iam/delegations` | `organization.iam.constraint.manage`（仅 owner）+ Step-up | 创建；管理/目标角色必须同属本组织且 active，授权上限不得超过创建者在本组织持有的能力 |
| PATCH | `/api/v1/orgs/{id}/iam/delegations/{delegation_id}` | 同上 | 只能改动作、目标用户范围、授权上限与有效期；角色不可变 |
| POST | `/api/v1/orgs/{id}/iam/delegations/{delegation_id}:revoke` | 同上 | 软失效，已授出的分配不回滚 |

所有写操作强制 `reason`，并要求 `expected_revision`（更新/撤销）与 `expected_policy_revision` 两道 CAS；路径 `{id}` 是唯一租户选择器，请求体没有上下文字段，跨租户 id 一律按 `RESOURCE_NOT_FOUND` 处理。平台管理员按 D7 没有组织委派入口。

### SCIM 与企业目录同步

`/scim/v2/*` 协议端点、SCIM 凭据管理、企业目录同步源与同步运行记录的完整契约分别见 [SCIM 文档](scim.md) 与 [目录同步文档](directory-sync.md)；管理端 RPC 同时收录在 `openapi.yaml`（`SCIMAdminService` / `DirectoryAdminService`）。原始 SCIM 协议端点不在 OpenAPI 中。

**凭据来源单一化决策的更新**：原有约定是外部 provider 凭据只从环境变量读取、不入库。目录同步按该条自带的前置落地了加密入库（`SecretBox` / AES-GCM）、轮换与审计，且不使用 OAuth provider 的环境变量凭据，因此不存在两处同时生效。OAuth 登录 provider 仍维持只读配置 + 环境变量凭据。

## V2.4 W4/W5 契约

### R13 WebAuthn / Passkey（第二因素 + 无密码登录）

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/v1/me/webauthn/credentials:challenge` | 注册挑战，需当前密码；返回 challenge/rp_id/已存在凭据 ID |
| POST | `/api/v1/me/webauthn/credentials:confirm` | 校验 attestation none、clientDataJSON（type/origin/challenge）、rpIdHash、COSE 公钥 |
| GET | `/api/v1/me/webauthn/credentials` | 凭据列表（不含公钥） |
| POST | `/api/v1/me/webauthn/credentials/{id}:delete` | 删除；无 TOTP 且仅剩一枚凭据时返回 `LAST_SECOND_FACTOR` |
| POST | `/api/v1/me/webauthn/assertions:challenge` | Step-up 断言挑战 |
| POST | `/api/v1/me/webauthn/assertions:verify` | 验签 + 计数器单调 + Step-up（与 TOTP 同等效力） |
| POST | `/api/v1/auth/passkey/login:begin` | 公开；用户名或邮箱换取可发现凭据的断言挑战，`allow_credential_ids` 为空 |
| POST | `/api/v1/auth/passkey/login:complete` | 公开；验签后签发会话；仍启用 TOTP 时返回 `mfa_required` + challenge |

账号绑定 Passkey 后，密码登录的 `LoginReply.webauthn` 会携带挑战。`/api/v1/auth/mfa/complete` 可使用 `credential_id/authenticator_data/client_data_json/signature` 完成验证。无密码登录使用 `passkey/login:begin` 和 `:complete`，需要可发现凭据和认证器的用户验证。挑战一次性消费，无效断言统一返回 `CHALLENGE_INVALID`。`sign_count` 回退返回 `WEBAUTHN_SIGN_COUNT_REGRESSION` 并写告警审计。

### R14 个人信息保留与清理

无 HTTP 接口，由 `cmd/retention` 执行（见 [运维手册](operations.md)）。默认保留期 365 天，dry-run 默认开启，`legal hold` 例外，审计与事件只保留不可逆 `user_id`。

## 开发版管理接口变更

| 接口 | 契约 |
|---|---|
| POST /api/v1/admin/users | User.activation_status 仅在创建响应中有业务含义。sent 表示通道接受，failed 表示发送失败但用户已创建，not_requested 表示未要求发送。未设置初始密码时必须提供激活邮箱 |
| POST /api/v1/admin/event-deliveries/{event_id}/subscribers/{subscriber_id}:retry | reason 和 expected_revision 必填。后者为列表 attempts 的十进制字符串。仅允许当前 retrying，状态或次数变化返回 409 DELIVERY_NOT_RETRYABLE |
| POST /api/v1/admin/iam/assignments:preview 和 :batch-preview | 可选 starts_at，RFC3339，缺省为当前时间。预览考虑整批容量，提交仍在事务内复核 |
| POST /api/v1/admin/iam/roles/{id}:preview | affected_user_count 统计当前直接持有与经有效子角色继承的潜在影响人数，同一用户只计一次 |
| GET /api/v1/me/authorization 与 GetSessionAuthorization | 相同操作和效果可以有多条 scope，只有三字段完全相同才去重 |
| GET /api/v1/me、/me/security 与用户详情 | 因素状态读取失败返回 503，不能解释为未绑定 |
| POST /api/v1/orgs | 隔离环境等待建库时返回 409 TENANT_SCHEMA_PENDING，原创建人保留同一 code 重试 |
| 用户和审计导出 | 超过 100000 行返回参数错误。读取角色失败不能产生 ready 任务。下载期为 24 小时，清理后任务状态 expired |
| GET /api/v1/orgs/{id}/audits | 使用 offset 与 page_size，返回 total。安全事件和导出列表使用 next_page_token，不承诺全量总数 |
