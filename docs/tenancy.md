# 租户物理隔离（独立 schema）

> V2.6 阶段④。**状态：已完整交付**（租户数据域 cutover、SQL 建表、跨租户聚合、迁移工具、测试）。账号/会话等身份数据按设计留在平台 schema，见 §6。

## 1. 形态

单 MySQL 实例、每组织一个 schema（MySQL 中 schema 即 database），按请求路由。两类存储形态共用一套路由：

| 驱动 | 路由方式 | 事务语义 |
|---|---|---|
| MySQL | 表名改写为 `` `schema`.`table` ``，连接仍是平台库 | 同一事务可写平台表与租户表，**跨库原子**（InnoDB 单实例） |
| SQLite（开发/测试） | 每组织一个独立数据库文件与连接池 | 租户写不在平台事务内，**非原子**；仅用于开发与测试 |

MySQL 方案的关键点是**不换连接**：只在 SQL 里限定 schema。因此组织域的事务（成员、角色、分配、约束、委派、审计）与平台表（`organizations`、`event_outbox`）仍然是一个事务，不需要第二事务、发件箱改写或补偿任务。

租户选择器只有两个来源，都不由请求体控制：

- `/api/v1/orgs/{id}/...`：`platform/tenant.FromPath` 从 URL 解析；
- `/scim/v2/...`：已验证的 SCIM bearer token 的 `organization_id`。

平台路径解析为 0，永远使用平台 schema。**默认关闭**（`data.tenancy.schema_isolation` / `TENANT_SCHEMA_ISOLATION=1`），未切换时关闭开关沿用平台库。已有 ready 登记时不能直接关闭开关。

SQLite 文件模式把租户库放在 `<平台数据库路径>.tenants/tenant_<组织 ID>.db`。升级已启用隔离的开发实例时，先停服务并备份，再核对旧 `tenant_<组织 ID>.db` 的归属，移入对应平台库的 `.tenants` 目录。旧位置通常在平台库旁，使用不带目录的相对路径时旧文件位于系统临时目录的 `usercenter-tenants` 子目录。缺少归属确认时服务会拒绝使用旧文件。内存模式为当前实例分配临时租户目录。

## 2. 数据域

| 位置 | 表 |
|---|---|
| 租户 schema | `organization_members`、`organization_departments`、`organization_invitations`、`iam_roles`、`iam_role_permissions`、`iam_role_inheritance`、`iam_user_roles`、`iam_role_constraints`、`iam_delegations`、`iam_audit_events`、`scim_identities`、`scim_groups`、`scim_group_members`、`directory_objects`、`directory_sync_runs` |
| 平台 schema | `organizations`（注册表）、`users`、`user_credentials`、`identity_mfa`、`iam_sessions`、`user_oauth_identities`、`webauthn_credentials`、平台 `iam_*` 行、`iam_policy_state`、平台 `iam_audit_events`、`event_outbox`、`integration_clients`、`oidc_*`、`settings_*`、`export_jobs`、`tenant_schemas` |

`tenant_tables` 是闭集（`internal/data/tenancy.go`），新增租户表必须同时加入该集合与 DDL 文件。

## 3. 建表：全部走 SQL

租户 schema 的建表**不使用 GORM 的 Migrator**，而是执行签入仓库的 DDL：

- `internal/data/tenantddl/mysql.sql`
- `internal/data/tenantddl/sqlite.sql`

通过 `//go:embed` 打包，`EnsureTenantSchema` 把 `{{schema}}` 替换为实际 schema 名后逐条执行。MySQL 使用 `CREATE TABLE IF NOT EXISTS`，SQLite 模板由平台 schema 的 DDL 生成（表与索引一一对应）。

这样做有三个原因：DDL 可评审、可 diff；`Migrator` 的 `HasTable` 用模型表名做存在性检查，平台表已存在时会静默跳过租户建表；SQLite 没有 schema 级复制原语。

## 4. 启用与 cutover

存量搬迁仅支持 MySQL。同一实例上的平台库与租户库均需使用 InnoDB。先备份平台库和已有租户库，停掉所有服务副本和其他写入方，在维护窗口串行执行。迁移账号需要建库、建表和升级旧租户表的权限，以及对应平台表和租户表的读写权限。

```bash
# 1) 停写并完成备份，平台库常规迁移至 020
go run ./cmd/migrate -config configs/config.yaml

# 2) 当前维护终端开启隔离，随后建租户 schema（幂等）
export TENANT_SCHEMA_ISOLATION=1
go run ./cmd/tenant-schema -config configs/config.yaml -all

# 3) 存量数据搬迁：先预演，再执行，核对后可清理平台副本
go run ./cmd/tenant-migrate -config configs/config.yaml -all -dry-run
go run ./cmd/tenant-migrate -config configs/config.yaml -all
# 可选，先完成对账和恢复演练，仍在停写窗口内时再单独执行 -purge

# 4) 服务配置启用同一隔离开关和 schema 前缀，再启动服务
```

tenant-schema -all 准备活跃和预留组织，未启用隔离时命令返回非零。归档组织按需用 -org 登记。新登记为 prepared，重复 DDL 保留已有 ready。tenant-migrate -all 处理已登记且非 provisioning 的组织，复制和核对成功才在同一事务转为 ready。-list 仅列 ready。仍有未就绪的活跃组织时服务拒绝以隔离模式启动。

升级旧系统前，必须在停写窗口对账原有 ready 行、实际租户库与平台副本。历史状态不能证明旧版搬迁成功。018 为旧记录保留空的 platform_retired_at，不能凭源表已空自动认定清理成功。若为旧版已清理或原生租户，须用可信备份和切换记录核实，不能直接用空源覆盖目标。
现有租户库的前缀应保持稳定。启用隔离的服务和迁移命令启动时会校验每条 ready 登记的库名。配置与登记冲突时，启动会失败，已注册的库名会保留。

`tenant-migrate` 以组织为事务单位，复制到空的租户表并精确核对行数和内容。已有租户数据必须与平台副本完全一致，出现差异时本组织整笔操作回滚。指定 `-purge` 后，只有本组织全部表核对通过才会在同一事务中清理平台副本。清理成功同事务写入 platform_retired_at。重跑保留目标，若平台有新增行则拒绝操作。未标记清理时，即使单表源为空也必须核实目标为空。

新建组织先预留 provisioning 记录，计入配额。生产运行账号只查登记、使用现有表。若尚未准备，HTTP 返回 409 TENANT_SCHEMA_PENDING。专用维护账号执行 tenant-schema -org 对应编号并授权运行账号访问租户表，原创建人以同一 code 重试。激活事务同时写入所有者、角色、事件、审计及 ready 登记。新建组织没有平台副本，直接标记 platform_retired_at。开发 SQLite 保留自动建表。

启用隔离后再次运行 `cmd/migrate`，组织 IAM 回填会遍历已登记为 ready 的租户，在各自的 schema 中补齐内置授权。

## 5. 跨租户查询

物理隔离后，需要跨组织读的查询改为聚合：

| 查询 | 处理 |
|---|---|
| 我的组织（`ListOrganizationsForUser`） | 遍历 `tenant_schemas` 的 ready 组织，逐租户查成员后回平台库取组织行；SQLite 下拆两步（成员 + 组织） |
| 组织管理列表 | 已登记为 ready 的组织从本租户统计活跃成员，其余组织从平台库统计。读取失败时接口返回错误。 |
| 平台审计列表与详情 | 已登记租户的审计以租户库为准，保留在平台库的迁移副本不重复计数。未迁移归档组织的历史仍可查。列表按时间、事件 ID 降序分页，详情可按事件 ID 跨库查询。 |
| 成员列表 / 角色分配 | MySQL 用跨库 JOIN；SQLite 拆成租户查询 + 平台 `users` 回填 |
| 组织 owner 配额 | 平台 `organizations.created_by` 仍可用，无需聚合 |

## 6. 设计边界（不是未完成项）

**身份属于平台，授权属于租户。** `users`、凭据、MFA、会话、OAuth 绑定、WebAuthn 留在平台 schema，因为同一个人可以属于多个组织，登录也不携带组织上下文。把账号拆进租户库会要求联邦身份与登录链路改造，属于产品决策，不是本次隔离的遗漏。

相应地：

- 组织成员资格、角色、分配、约束、委派、审计**全部**在租户 schema；
- `event_outbox` 留在平台（`aggregate_id` 已带组织语义，消费者按事件类型处理），因此组织事务与 outbox 同库同事务；
- 平台策略版本 `iam_policy_state` 是全局策略，留在平台。

## 7. 运维前置

- **MySQL 权限**：`cmd/tenant-schema` 需要 `CREATE DATABASE` 与租户库 DDL；运行账号需要租户库的读写权限。与 `docs/operations.md` 中「运行账号不应具备跨库权限」的默认建议冲突，启用隔离时必须用专用迁移账号建库、运行账号按最小权限授予每个 `usercenter_org_*` 库。
- **备份/恢复**　用 scripts/dr/tenant-schemas.sh 读注册表并对平台与全部登记库做一次一致性备份。恢复时同时校验清单、哈希和业务记录。
- **多实例**：建库与建表是幂等的（`CREATE DATABASE IF NOT EXISTS` + `IF NOT EXISTS` DDL），并发执行安全；cutover 建议在维护窗口单实例执行。
- **回滚**　已有 ready 登记时关闭隔离会阻止服务启动。先停写。若切换后已有写入，须核对和迁回增量，或将平台和租户恢复到同一时间点，并对账授权、审计及事件。确认平台副本重新具备权威性后才能用匹配的注册表和配置恢复服务。禁止直接关闭开关回退。

## 8. 验证

| 用例 | 覆盖 |
|---|---|
| `internal/data/tenancy_test.go` | 两租户独立存储、跨租户不可见、同 externalId 可共存、平台库无租户行、默认关闭、非法 id |
| `internal/server/tenancy_test.go` | HTTP 级：A 的 token 读 B 的 SCIM 用户 404、列表只含本租户、平台库无租户映射；组织创建后成员/角色/审计落在租户库、平台审计聚合可见 |
| 全量回归 | `go test ./...` 在隔离关闭（默认）与开启两种配置下均通过 |
