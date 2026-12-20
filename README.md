# User Center（统一用户中心）

从 [`micro-one-api`](https://github.com/mengbin92/micro-one-api) 抽离出来的独立用户中心。它拥有账号、凭据、邮箱验证、MFA、会话和平台 IAM 权限治理，拥有自己的 MySQL 数据库、Redis 命名空间、邮件适配器和前端 SPA，可独立完成注册、登录、用户管理、密码恢复、MFA、会话撤销、角色授权与审计。

> **📣 最新发布 v0.14.0（2026-12-20）**。新增 OIDC 会话绑定、在线校验与精确撤权。MySQL 升级需补齐平台迁移至 021，完成全量升级后可逐应用开启绑定。[发布说明](docs/releases/release-v0.14.0.md) · [变更记录](CHANGELOG.md)

> **开发分支升级提示**　启动前执行平台迁移至 020。已启用物理隔离的实例须核对注册表，首次切换请按[停写及核验步骤](docs/tenancy.md)操作。人工重试投递需要从当前列表携带尝试次数。完整说明见[接口文档](docs/api.md)和[运维手册](docs/operations.md)。

## 目录

- [快速开始](#快速开始)
- [架构](#架构)
- [仓库结构](#仓库结构)
- [认证与安全模型](#认证与安全模型)
- [权限模型](#权限模型)
- [API 概览](#api-概览)
- [实现范围与已知差异](#实现范围与已知差异)
- [测试](#测试)
- [部署](#部署)
- [操作视频](#操作视频)
- [文档](#文档)

## 快速开始

### 本地 SQLite（无需 MySQL/Redis）

```bash
cd user-center

# 1. 建表 + 写入权限目录（SQLite 使用 AutoMigrate + SeedCatalog）
go run ./cmd/migrate -config configs/config.dev.yaml

# 2. 创建最高治理账号（离线命令，不接受 HTTP 万能口令）
go run ./cmd/admin-rescue -config configs/config.dev.yaml \
  -action bootstrap -username root \
  -password 'ChangeMe-12345' -email root@example.com

# 3. 启动 HTTP :8080 / gRPC :9090
go run ./cmd/user-center -config configs/config.dev.yaml
# 管理员默认被要求绑定 MFA：登录后先到 /account/security 完成 TOTP，
# 否则 /admin/* 返回 403 MFA_ENROLLMENT_REQUIRED。

# 4. 前端（另一个终端）
cd web && npm install && npm run dev   # http://localhost:5173
```

首次请求 `GET /api/v1/auth/context` 会下发 CSRF Cookie。浏览器端从 `uc_csrf` Cookie 读取令牌并在所有写请求中发送 `X-CSRF-Token`；会话只存在于 HttpOnly 的 `uc_session` Cookie 中。

### MySQL（生产形态）

```bash
cp configs/config.yaml configs/config.local.yaml   # 修改 DSN，勿提交真实密钥
export SESSION_SECRET="$(openssl rand -base64 48)"
export CSRF_SECRET="$(openssl rand -base64 48)"
export MFA_ENCRYPTION_KEY="$(openssl rand -base64 48)"
go run ./cmd/migrate -config configs/config.local.yaml
go run ./cmd/admin-rescue -config configs/config.local.yaml \
  -action bootstrap -username root -password '...' -email root@example.com
go run ./cmd/user-center -config configs/config.local.yaml
```

生产环境可用环境变量覆盖配置：`DB_DSN`、`REDIS_ADDR`、`SESSION_SECRET`、`CSRF_SECRET`、`MFA_ENCRYPTION_KEY`、`COOKIE_SECURE`、`COOKIE_DOMAIN`、`PUBLIC_BASE_URL` 等，详见 `internal/config/config.go`。内部 gRPC 使用数据库管理的接入客户端凭据。

## 架构

```mermaid
flowchart TB
    U[用户 / 管理员浏览器] --> EDGE[HTTPS 反向代理]
    EDGE --> SPA[React SPA]
    EDGE --> API[HTTP /api/v1]
    API --> MW[RequestID / CSRF / Session / 限流]
    MW --> SVC[service: DTO ↔ DO]
    SVC --> BIZ[biz: 用例 + 仓储接口 + 授权决策]
    BIZ --> DATA[data: MySQL / Redis / 邮件 / Outbox]
    DATA --> DB[(usercenter MySQL)]
    DATA --> REDIS[(Redis 挑战 / 限流 / Step-up)]
    CALLER[受信调用方 / 资源 owner] --> RPC[gRPC :9090]
    RPC --> BIZ
    DATA --> OUTBOX[(event_outbox)]
```

- **一个模块化的 Kratos 进程**：HTTP 与 gRPC 调用同一用例层，gRPC 不绕过任何校验。
- **分层契约**：`service` 只做 DTO ↔ DO；`biz` 拥有 DO、用例、仓储接口与决策；`data` 实现仓储与 PO。`cmd` 负责 Wire 装配。
- **独立数据权**：`users` 只保留身份字段；密码、MFA、外部身份、会话、IAM、审计各自成表；业务数据不进入用户中心。

## 仓库结构

```text
api/usercenter/v1/        auth / me / admin / iam / audit / settings / integration / integration_admin proto
cmd/user-center/          主服务（HTTP + gRPC + SPA）
cmd/migrate/              MySQL 版本化迁移 + 权限目录种子
cmd/admin-rescue/         离线 root 初始化 / 凭据恢复
cmd/import-legacy/        离线用户快照导入（dry-run / apply）
internal/conf/            配置 proto
internal/config/          配置加载 + 环境变量覆盖
internal/server/          HTTP/gRPC 装配、中间件、CSV 下载、SPA
internal/service/         DTO ↔ DO
internal/biz/             用例、端口、授权决策、审计、Outbox
internal/data/            GORM PO/仓储、Redis、邮件、种子
internal/wiring/          Wire ProviderSet 与 CLI 组装
domain/authorization/     纯授权类型、Scope 求交、决策、继承图
platform/httpx/           传输元数据契约
pkg/jsonx/                统一 JSON（sonic ConfigStd 语义）
pkg/totp/                 RFC 6238 TOTP
pkg/aesgcm/               AES-GCM
migrations/mysql/         版本化 DDL（001 起）
configs/                  无真实密钥的配置样例
deployments/docker-compose/
web/                      React 19 + TypeScript + Vite + Tailwind SPA
docs/                     架构 / API / 数据模型 / 迁移 / 运维 / 安全
scripts/                  开发与检查脚本
```

`pkg/jsonx`、`pkg/totp`、`pkg/aesgcm` 从 `micro-one-api` 按 MIT 许可证复制并独立维护；用户中心核心代码**不 import 原仓库**。

## 认证与安全模型

| 项 | 实现 |
|---|---|
| 浏览器会话 | 32 字节随机不透明令牌；DB 只存 SHA-256；HttpOnly + SameSite=Lax Cookie；服务端权威校验状态、身份版本、过期与空闲超时 |
| CSRF | 双提交 Cookie：非 HttpOnly 的 `uc_csrf` + 写请求 `X-CSRF-Token`；中间件对全部 `/api/v1` 非安全方法强制校验 |
| 密码 | bcrypt；最小字符数可配置（默认 10），最多 72 字节；修改密码后提升 `identity_version` 并撤销其他会话 |
| MFA | TOTP（RFC 6238）+ 8 个一次性恢复码；秘钥 AES-GCM 加密；`last_step` 防重放；5 次失败锁定 5 分钟 |
| Passkey | WebAuthn 通行密钥可作第二因素，也可**无密码登录**：公开 begin/complete 断言、防枚举诱饵、挑战单次消费、签名计数器克隆检测；已启用 TOTP 的账号仍须第二因素 |
| Step-up | 高风险操作要求近期主认证 + 第二因素验证，证明绑定当前 session 与身份版本、5 分钟过期 |
| 邮箱 | 注册/换绑使用一次性验证码；验证码 HMAC 后存 Redis（无 Redis 时内存），单次消费 + 数据库完成记录幂等 |
| 审计 | 所有敏感写入在业务事务内写 `iam_audit_events`；登录与安全事件写 `security_events`；CSV 导出重新校验权限与范围 |
| 授权 | 权限目录 + 角色继承 + 分配边界 + 有效期 + 显式 deny + 职责分离约束；决策由服务端根据 DB 事实实时计算，客户端只消费投影 |

## 权限模型

- **Scope**：`all`、`self`、`user_ids`。授权关系 = 角色 Grant Scope ∩ 分配 Boundary；显式 deny 优先。
- **会话角色**：登录时默认激活全部有效分配；用户可在 `/me/session-roles` 切换到已分配角色的子集，切换时重新执行互斥约束。
- **数据范围**：管理员列表/详情/导出/会话接口同时执行操作权限与目标用户范围检查；受限管理员不会因分页或导出看到范围外用户。
- **职责分离**：`mutual_exclusion`（互斥角色）与 `max_roles`（角色数量）在分配和会话激活时分别校验。
- **内置角色**：`root`（受保护，拥有全部权限）、`admin`（账号与权限治理）、`member`（默认注册角色，仅本人范围）。

## API 概览

统一前缀 `/api/v1`，JSON 使用 `snake_case`，ID / revision 以十进制字符串输出。

| 接口族 | 路径 |
|---|---|
| 公开认证 | `/auth/context`、`/auth/registration-challenges`、`/auth/register`、`/auth/login`、`/auth/mfa/complete`、`/auth/passkey/login:begin`、`/auth/passkey/login:complete`、`/auth/logout`、`/auth/password-reset-challenges`、`/auth/password-reset` |
| 第三方登录 | `GET /auth/providers/{provider}/start`、`GET /auth/providers/{provider}/callback`（GitHub / Google；绑定使用 `?mode=bind`） |
| 本人 | `/me`、`/me/password:change`、`/me/email-challenges`、`/me/email:confirm`、`/me/security`、`/me/mfa:*`、`/me/sessions`、`/me/session-roles`、`/me/authorization`、`/me/security-events` |
| 用户管理 | `/admin/overview`、`/admin/users`、`/admin/users/{id}`、`{id}:set-status`、`{id}:archive`、`{id}/password-reset-requests`、`{id}/mfa:reset`、`{id}/email-changes*`、`{id}/sessions*`、`{id}/effective-permissions`、`/admin/users:export`、`/admin/exports/{id}`、`/admin/exports/{id}/download` |
| IAM | `/admin/iam/resources`、`permissions*`、`roles*`、`assignments*`（含列表）、`delegations*`、`constraints*`、`menus*`、`authorization:explain`、`authorization:simulate` |
| 接入服务 | `/admin/integration-clients*`、`/admin/event-deliveries*` |
| OIDC Provider | `/.well-known/openid-configuration`、`/oidc/jwks`、`/oidc/authorize`、`/oidc/token`、`/oidc/userinfo`；管理端 `/admin/oidc-clients*` |
| 组织 | `/api/v1/orgs`、`/orgs/{id}`、`/members*`、`/departments*`、`/iam/roles*`、`/iam/assignments*`、`/audits`；管理端 `/admin/organizations` |
| 审计 / 配置 | `/admin/audits*`、`/admin/settings/auth`、`/admin/settings/email` |
| 内部 gRPC | `ValidateSession`、`ValidateOIDCSession`、`ValidateSubject`、`GetUser`、`BatchGetUsers`、`GetSessionAuthorization`、`GetResourceAuthorization`、`RevokeSession` |

完整契约见 [`openapi.yaml`](openapi.yaml) 与 `api/usercenter/v1/*.proto`。错误使用 HTTP 状态 + 稳定 `reason`（`REVISION_CONFLICT`、`STEP_UP_REQUIRED`、`PERMISSION_DENIED` 等），详见 [docs/api.md](docs/api.md)。

## 实现范围与已知差异

**v0.14.0 · OIDC 会话绑定**　管理端可按应用开启来源会话绑定，并为同归属接入客户端配置在线校验与精确撤权事件。默认关闭，启用后旧的未绑定凭据需要重新授权。参见[接口契约](docs/api.md#7-内部-grpc)与[启用和回退](docs/operations.md#12-oidc-会话绑定)。

**已实现（V1）**：用户生命周期（创建/资料/启停/归档）、密码与邮箱变更、管理员邮箱变更、强制首次改密、TOTP + 恢复码、管理员强制 MFA、Step-up、会话治理、角色/会话角色、权限目录、角色继承、授权分配（含列表与批量，事务内整批拒绝）、委派、职责分离、菜单投影、授权解释/模拟、审计与导出、认证配置、GitHub/Google 登录与绑定、接入客户端管理、gRPC 客户端鉴权、Outbox Webhook 投递、`cmd/import-legacy` 离线导入。

**v0.13.0** 支持使用可发现的 Passkey 免密码登录。认证器须完成设备身份验证，配置了 TOTP 的账号仍须完成第二步。[发布说明](docs/releases/release-v0.13.0.md)

**V2 已交付**：
- v0.7.0：Prometheus 指标（独立回环监听）、7 条 SLO 告警规则、慢请求日志与全链路 `request_id`、MySQL 负载基线与索引审计、CI 的 MySQL/生成物/compose 门禁；`admin` 列表单请求 SELECT 92 → 20。
- v0.3.0：标准 OIDC Provider（discovery/JWKS/authorization code + PKCE/token/userinfo/refresh）、OIDC 客户端管理与 RSA 签名密钥配置。
- v0.4.0：组织、部门与成员管理；owner/admin/member 组织角色；最后 owner 保护；平台管理员组织目录与归档；成员邮箱按角色脱敏。
- v0.5.0：组织域 IAM（`organization:{id}` 上下文、内置/自定义组织角色、组织内授权分配与权限目录）与多租户隔离（上下文查询、租户审计、跨租户拒绝）；存量组织自动回填。
- v0.6.1：第二轮完整 code review 修复——组织提权、登出会话残留、邀请竞态与 PII、OIDC 应用白名单误清空、consent revision、并发改名 500；无迁移。
- v0.6.0 W4/W5：WebAuthn/Passkey 第二因素与个人信息保留清理 CLI；V2.4 全量统一发 `v0.6.0`（MINOR），分波次明细见发布说明与波次附记。
- v0.6.0 W1/W2：OIDC 交互式同意页与 RP-initiated logout；组织邀请与接受、组织域授权解释、租户审计导出、组织域事件进 Outbox。
- v0.6.0 W3：内部 gRPC `Authenticate`/`CompleteMFA`、审计详情页、身份提供方配置页、用户名修改、单条分配预览、组织创建配额。
- v0.5.2：全项目审查修复——改密门禁覆盖组织路由、用户列表批量授权查询、组织域并发与隔离加固、`reason` 强制、Webhook 回调限制、迁移可恢复。

**仍延后（V2 后续里程碑）**：排期、验收标准与明确不做的项见 [V2.4 路线图](docs/roadmap-v2.4.md)。

- **无待办**：V2.6 四项能力已全部交付；SCIM 2.0 供给、企业目录同步、租户物理隔离与组织级 SoD 均已落地（约束 + 委派 CRUD + 界面），R13/R14 已实现，见下；
- OAuth 真实提供方沙箱验收：代码与本地 fake provider 测试已就绪，需配置真实凭据后执行；QQ 邮箱 SMTP 已完成真实发信与 IMAP 送达验收（[记录](docs/acceptance-smtp-2026-11-03.md)）；
- 组织委派已可通过 `GET/POST /api/v1/orgs/{id}/iam/delegations`、`PATCH .../delegations/{delegation_id}` 与 `POST .../delegations/{delegation_id}:revoke` 管理，界面位于「职责分离」页，支持新建/编辑/撤销，目标用户范围可选「全部成员」或「指定成员」；写入沿用 `organization.iam.constraint.read/.manage` 治理权限、`reason`、`expected_revision` 与 `expected_policy_revision` 两道 CAS、Step-up、组织审计与 Outbox。详见 [安全设计](docs/security.md)。

**设计边界（已实现，不是待办）**：

- 委派只放宽“把目标角色分配给目标用户 / 从目标用户撤销”的能力校验；管理角色、目标角色、目标用户范围、动作（`assign`/`revoke`）、有效期与 `grant_ceiling` 必须同时覆盖，管理角色还必须仍在调用者的活跃会话中。平台委派与组织委派均已交付 CRUD 与页面（组织委派位于「职责分离」页，4 个 `/api/v1/orgs/{id}/iam/delegations` 端点）。
- 角色 Grant/继承的变更仍要求**直接权限**（平台 `iam.role.update` + 授权上限校验；组织角色走 `organization.iam.role.manage`，且没有继承概念）。委派不能创建/修改角色、Grant、继承，也不能修改委派本身；HTTP 拒绝用例见 [delegation_boundary_test.go](internal/server/delegation_boundary_test.go)。

这些差异不会把权限退化回 `role >= 10`：未实现的模块不暴露菜单/接口，而不是用空实现伪装完成。

## 测试

```bash
go test ./...           # 领域、仓储（SQLite）、HTTP 集成、MFA 全流程
cd web && npm test      # 前端组件测试
cd web && npm run build # tsc + vite 构建
```

合入前跑 `./scripts/check.sh`：gofmt → 生成物漂移校验 → 分层依赖与备份失败回归 → `go vet` → `go test` → MySQL 测试（仅在设置 `USER_CENTER_MYSQL_TEST_DSN` 时）→ 前端测试与构建。生成物校验要求工作区干净且 `buf`/`wire` 在 PATH，两个前提缺失时会跳过并打印原因而不是静默通过；单独运行用 `./scripts/gen-check.sh`。

MySQL 相关测试与迁移幂等由 CI 的 `mysql` job（`mysql:8.4` service）覆盖，不再依赖发版前手工跑一次。

关键覆盖：
- `domain/authorization`：Scope 求交/包含、deny、过期、继承环检测、`platform` / `organization:{id}` 上下文隔离与 `context_types` 拒绝。
- `internal/data`：唯一约束、revision CAS、会话哈希/撤销、目录种子幂等、legacy 导入、GitHub/Google 适配器（本地 fake provider）、SMTP（本地 fake server）、角色/分配跨上下文不可见与不可写。
- `internal/server`：未登录 401、缺失 CSRF 403、登录、受限管理员越权 403、并发更新 409、导出下载、MFA 完整登录、注册/重置/改密、管理员邮箱变更、OAuth 绑定/登录/OAuth+MFA、委派（目标/范围/动作/窗口/上限与策略写拒绝）、接入客户端与 Outbox 投递、MFA 强制与首次改密拦截、OIDC 授权码 + PKCE/refresh/userinfo、OIDC 客户端管理、组织/成员/部门与最后 owner 保护、组织自定义角色与授权、跨租户拒绝、租户审计过滤、存量组织 IAM 回填；OIDC 同意（首次/复用/拒绝/扩权/撤销/prompt）、end_session 白名单与幂等、邀请接受/过期/撤销/配额/跨租户、组织域 explain、租户审计导出隔离与 CSV 注入转义、组织事件 PII 与订阅过滤、gRPC 登录与 MFA 挑战重放、用户名修改冲突、单条预览与组织配额。
- `docker build` / `docker buildx --platform linux/amd64`：镜像内迁移、健康检查与 SPA 均已验证。
- `scripts/e2e/smoke.sh`：本地 dev 实例与 **compose 全栈**（MySQL 8.4 + Redis 7 + migrate 001–011）各跑通全部步骤，连续两次全绿、容器日志 0 error/5xx。
- 真实 SMTP：QQ 邮箱 587/STARTTLS 发信并在收件箱确认（opt-in `TestLiveSMTP`）。

## 部署

```bash
cd deployments/docker-compose
cp .env.example .env   # 设置 MYSQL_PASSWORD / SESSION_SECRET / CSRF_SECRET / MFA_ENCRYPTION_KEY
docker compose up -d --build
```

镜像包含服务、已构建的 SPA 及迁移、租户建库、租户搬迁、清理、导入和管理员救援命令。`migrate` 以一次性任务运行，成功后主服务才启动。HTTPS、安全响应头与 Cookie `Secure` 由反向代理和 `COOKIE_SECURE=true` 共同保证。详见 [docs/operations.md](docs/operations.md)。

部署完成后建议跑一次全链路冒烟（失败会自动写快照，不会残留临时目录）：

```bash
SMOKE_USER=root SMOKE_PASSWORD='<密码>' \
  scripts/e2e/smoke.sh --base-url http://127.0.0.1:8080 \
  --compose deployments/docker-compose/docker-compose.yml \
  --compose-env deployments/docker-compose/.env
```

覆盖健康检查、未登录 401、CSRF、登录、自服务面、Step-up、组织与租户边界、审计导出、登出失效。compose 环境的账号夹具与参数说明见 [scripts/e2e/README.md](scripts/e2e/README.md)。

## 操作视频

以下 12 段为真实页面录屏，配中文字幕与关键截图，无配音。全部使用独立演示数据，密码、MFA 二维码、恢复码与客户端密钥已遮挡。

| 操作视频 | 内容 |
|---|---|
| [登录用户中心](docs/videos/login.webm) | 账号密码、第二因素验证与个人资料 |
| [首次登录改密与 MFA](docs/videos/first-login.webm) | 修改初始密码、绑定 TOTP、保存恢复码 |
| [会话管理与登录记录](docs/videos/sessions.webm) | 检查设备、撤销其他会话、查看安全事件 |
| [创建组织](docs/videos/org-create.webm) | 创建组织并核对组织空间 |
| [组织委派](docs/videos/org-delegation.webm) | 在组织内创建并撤销委派，限定目标角色与成员范围 |
| [创建用户](docs/videos/user-create.webm) | 填写资料、初始密码与原因，提交并核对详情 |
| [角色与授权分配](docs/videos/iam-grant.webm) | 创建角色、预览资格、实际提交分配；示例角色未配置业务权限 |
| [委派与职责分离](docs/videos/delegation-sod.webm) | 查看配置表单，**未提交规则** |
| [审计与 CSV 导出](docs/videos/audit-export.webm) | 筛选审计、创建导出任务并下载 CSV |
| [创建 OIDC 应用](docs/videos/oidc-app.webm) | 配置回调与查看一次性密钥保存提示 |
| [认证配置](docs/videos/settings-auth.webm) | 查看策略与会话设置，**未保存配置** |
| [SCIM 与目录同步](docs/videos/provisioning.webm) | 签发一次性 SCIM 凭据（已遮挡）、查看目录源表单，**未提交** |

视频与截图随仓库提交；可直接打开或下载上述文件。克隆仓库后，可在浏览器打开 [本地播放目录](docs/videos/index.html) 集中观看。配套步骤见 [用户手册](docs/user-guide.md) 和 [管理员操作手册](docs/admin-guide.md)，覆盖范围及重新录制方法见 [录制说明](docs/videos/README.md)。

## 文档

- [用户手册](docs/user-guide.md)
- [管理员操作手册](docs/admin-guide.md)
- [操作视频清单与录制说明](docs/videos/README.md) / [本地播放目录](docs/videos/index.html)
- [架构与分层](docs/architecture.md)
- [API 契约与错误码](docs/api.md)
- [数据模型](docs/data-model.md)
- [从 micro-one-api 迁移](docs/migration.md)
- [运维手册](docs/operations.md)
- [性能基线](docs/performance.md)
- [安全设计](docs/security.md)
- [组织 SoD 与委派（设计）](docs/design/org-sod-delegation.md)
- [前端说明](docs/frontend.md)
- [V2.4 路线图](docs/roadmap-v2.4.md)
- [V2.5 路线图](docs/roadmap-v2.5.md)
- [v0.14.0 发布说明](docs/releases/release-v0.14.0.md)
- [v0.13.0 发布说明](docs/releases/release-v0.13.0.md)
- [v0.12.1 发布说明](docs/releases/release-v0.12.1.md)
- [v0.11.0 发布说明](docs/releases/release-v0.11.0.md)
- [v0.10.1 发布说明](docs/releases/release-v0.10.1.md)
- [v0.10.0 发布说明](docs/releases/release-v0.10.0.md)
- [v0.9.0 发布说明](docs/releases/release-v0.9.0.md)
- [S13 演练记录：备份恢复与升级回滚](docs/releases/drill-2026-11-07-s13.md)
- [v0.8.0 发布说明](docs/releases/release-v0.8.0.md)
- [v0.7.1 发布说明](docs/releases/release-v0.7.1.md)
- [v0.7.0 发布说明](docs/releases/release-v0.7.0.md)
- [v0.6.1 发布说明](docs/releases/release-v0.6.1.md)
- [v0.6.0 发布说明](docs/releases/release-v0.6.0.md)
- [W3 波次附记](docs/releases/release-v0.6.0-w3.md)
- [W4/W5 波次附记](docs/releases/release-v0.6.0-w4w5.md)
- [v0.5.2 发布说明](docs/releases/release-v0.5.2.md)
- [v0.5.1 发布说明](docs/releases/release-v0.5.1.md)
- [v0.5.0 发布说明](docs/releases/release-v0.5.0.md)
- [v0.4.0 发布说明](docs/releases/release-v0.4.0.md)
- [v0.3.0 发布说明](docs/releases/release-v0.3.0.md)
- [v0.2.1 发布说明](docs/releases/release-v0.2.1.md)

## License

MIT，见 [LICENSE](LICENSE)。`pkg/jsonx`、`pkg/totp`、`pkg/aesgcm` 来自 `micro-one-api`（Copyright (c) 2026 孟斯特），按同一许可证维护。
