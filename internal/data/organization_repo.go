package data

import (
	"context"
	"errors"
	"slices"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/mengbin92/user-center/internal/biz"
	"github.com/mengbin92/user-center/platform/tenant"
)

type organizationRepo struct{ d *Data }

func NewOrganizationRepo(d *Data) biz.OrganizationRepo { return &organizationRepo{d: d} }

func orgToBiz(p *organizationPO) *biz.Organization {
	return &biz.Organization{
		ID: p.ID, Code: p.Code, Name: p.Name, Status: p.Status,
		Revision: p.Revision, CreatedBy: p.CreatedBy, CreatedAt: p.CreatedAt.UTC(),
		UpdatedAt: p.UpdatedAt.UTC(), ArchivedAt: p.ArchivedAt,
	}
}

func (r *organizationRepo) CreateOrganization(ctx context.Context, tx biz.Tx, org *biz.Organization) (*biz.Organization, error) {
	now := time.Now().UTC()
	p := &organizationPO{
		Code: org.Code, Name: org.Name, Status: firstNonEmptyString(org.Status, biz.OrgStatusActive),
		Revision: 1, CreatedBy: org.CreatedBy, CreatedAt: now, UpdatedAt: now,
	}
	if err := r.d.dbOr(tx).WithContext(ctx).Create(p).Error; err != nil {
		return nil, err
	}
	return orgToBiz(p), nil
}

func (r *organizationRepo) GetOrganization(ctx context.Context, tx biz.Tx, id int64) (*biz.Organization, error) {
	var p organizationPO
	err := r.d.dbOr(tx).WithContext(ctx).Where("id = ?", id).First(&p).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, biz.ErrResourceNotFound
	}
	if err != nil {
		return nil, err
	}
	return orgToBiz(&p), nil
}

func (r *organizationRepo) GetOrganizationByCode(ctx context.Context, tx biz.Tx, code string) (*biz.Organization, error) {
	var p organizationPO
	err := r.d.dbOr(tx).WithContext(ctx).Where("code = ?", code).First(&p).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, biz.ErrResourceNotFound
	}
	if err != nil {
		return nil, err
	}
	return orgToBiz(&p), nil
}

// ListOrganizationsForUser is a genuinely cross-tenant query: membership rows
// live in each organization's schema, so with isolation on it has to iterate
// the registry instead of reading one table.
func (r *organizationRepo) ListOrganizationsForUser(ctx context.Context, tx biz.Tx, userID int64) ([]*biz.Organization, error) {
	if !r.d.IsolationEnabled() {
		return r.listOrganizationsForUser(ctx, tx, userID)
	}
	ids, err := r.d.tenantOrganizationIDs(ctx, tx)
	if err != nil {
		return nil, err
	}
	out := make([]*biz.Organization, 0, len(ids))
	for _, orgID := range ids {
		items, err := r.listOrganizationsForUser(tenant.With(ctx, orgID), tx, userID)
		if err != nil {
			return nil, err
		}
		out = append(out, items...)
	}
	return out, nil
}

func (r *organizationRepo) listOrganizationsForUser(ctx context.Context, tx biz.Tx, userID int64) ([]*biz.Organization, error) {
	// SQLite tenants are separate database files, so membership and the
	// organization row cannot be joined. Read both sides and stitch them.
	if r.d.isSQLite() && r.d.IsolationEnabled() {
		return r.listOrganizationsForUserSQLite(ctx, tx, userID)
	}
	db := r.d.tenantOr(ctx, tx).WithContext(ctx)
	members := r.d.TenantTable(ctx, "organization_members")
	type row struct {
		ID          int64
		Code        string
		Name        string
		Status      string
		Revision    uint64
		CreatedBy   int64
		CreatedAt   time.Time
		UpdatedAt   time.Time
		ArchivedAt  *time.Time
		Role        string
		MemberCount int64
	}
	var rows []row
	err := db.Table(members+" AS m").
		Select("o.id, o.code, o.name, o.status, o.revision, o.created_by, o.created_at, o.updated_at, o.archived_at, m.role, (SELECT COUNT(*) FROM "+members+" mm WHERE mm.organization_id = o.id AND mm.status = 'active') AS member_count").
		Joins("JOIN organizations AS o ON o.id = m.organization_id").
		Where("m.user_id = ? AND m.status = ? AND o.status = ?", userID, biz.OrgMemberActive, biz.OrgStatusActive).
		Order("o.id").Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	out := make([]*biz.Organization, 0, len(rows))
	for _, x := range rows {
		out = append(out, &biz.Organization{
			ID: x.ID, Code: x.Code, Name: x.Name, Status: x.Status, Revision: x.Revision,
			CreatedBy: x.CreatedBy, CreatedAt: x.CreatedAt.UTC(), UpdatedAt: x.UpdatedAt.UTC(),
			ArchivedAt: x.ArchivedAt, Role: x.Role, MemberCount: x.MemberCount,
		})
	}
	return out, nil
}

func (r *organizationRepo) ListAllOrganizations(ctx context.Context, tx biz.Tx, status string) ([]*biz.Organization, error) {
	db := r.d.dbOr(tx).WithContext(ctx).Model(&organizationPO{})
	if status != "" {
		db = db.Where("status = ?", status)
	}
	var rows []organizationPO
	if err := db.Order("id").Find(&rows).Error; err != nil {
		return nil, err
	}
	ready, err := r.d.tenantOrganizationIDs(ctx, tx)
	if err != nil {
		return nil, err
	}
	platformCtx := tenant.With(ctx, 0)
	out := make([]*biz.Organization, 0, len(rows))
	for i := range rows {
		org := orgToBiz(&rows[i])
		orgCtx := platformCtx
		if _, ok := slices.BinarySearch(ready, org.ID); ok {
			orgCtx = tenant.With(ctx, org.ID)
		}
		org.MemberCount, err = r.CountActiveMembers(orgCtx, tx, org.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, org)
	}
	return out, nil
}

func (r *organizationRepo) UpdateOrganization(ctx context.Context, tx biz.Tx, org *biz.Organization, expected uint64) (*biz.Organization, error) {
	updates := map[string]any{
		"name": org.Name, "revision": expected + 1, "updated_at": time.Now().UTC(),
	}
	// An empty status means "leave it alone": the rename path only carries a
	// name, and writing "" there would silently archive the organization.
	if org.Status != "" {
		updates["status"] = org.Status
	}
	res := r.d.dbOr(tx).WithContext(ctx).Model(&organizationPO{}).Where("id = ? AND revision = ?", org.ID, expected).Updates(updates)
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected == 0 {
		return nil, biz.ConflictRevision(expected)
	}
	return r.GetOrganization(ctx, tx, org.ID)
}

func (r *organizationRepo) ArchiveOrganization(ctx context.Context, tx biz.Tx, id int64, expected uint64) error {
	now := time.Now().UTC()
	res := r.d.dbOr(tx).WithContext(ctx).Model(&organizationPO{}).Where("id = ? AND revision = ? AND status = ?", id, expected, biz.OrgStatusActive).Updates(map[string]any{
		"status": biz.OrgStatusArchived, "archived_at": now, "revision": expected + 1, "updated_at": now,
	})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return biz.ConflictRevision(expected)
	}
	return nil
}

func (r *organizationRepo) CountOrganizations(ctx context.Context, tx biz.Tx) (int64, error) {
	var n int64
	err := r.d.dbOr(tx).WithContext(ctx).Model(&organizationPO{}).Count(&n).Error
	return n, err
}

func (r *organizationRepo) ListOrganizationIDsForIAMBackfill(ctx context.Context) ([]int64, error) {
	q := r.d.db.WithContext(ctx).Model(&organizationPO{}).Where("organizations.status <> ?", biz.OrgStatusProvisioning)
	if r.d.IsolationEnabled() {
		q = q.Joins("JOIN tenant_schemas AS t ON t.organization_id = organizations.id AND t.status = ?", "ready")
	}
	var ids []int64
	err := q.Order("organizations.id").Pluck("organizations.id", &ids).Error
	return ids, err
}

func (r *organizationRepo) GetMember(ctx context.Context, tx biz.Tx, orgID, userID int64) (*biz.OrganizationMember, error) {
	return r.getMember(ctx, tx, orgID, userID, false)
}

func (r *organizationRepo) GetMemberForUpdate(ctx context.Context, tx biz.Tx, orgID, userID int64) (*biz.OrganizationMember, error) {
	return r.getMember(ctx, tx, orgID, userID, true)
}

func (r *organizationRepo) getMember(ctx context.Context, tx biz.Tx, orgID, userID int64, lock bool) (*biz.OrganizationMember, error) {
	var p organizationMemberPO
	db := r.d.tenantOr(ctx, tx).WithContext(ctx).Where("organization_id = ? AND user_id = ?", orgID, userID)
	if lock {
		db = db.Clauses(clause.Locking{Strength: "UPDATE"})
	}
	err := db.First(&p).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, biz.ErrResourceNotFound
	}
	if err != nil {
		return nil, err
	}
	return memberToBiz(&p), nil
}

func memberToBiz(p *organizationMemberPO) *biz.OrganizationMember {
	return &biz.OrganizationMember{
		ID: p.ID, OrganizationID: p.OrganizationID, UserID: p.UserID,
		Role: p.Role, DepartmentID: p.DepartmentID, Status: p.Status,
		Revision: p.Revision, InvitedBy: p.InvitedBy, JoinedAt: p.JoinedAt.UTC(),
	}
}

func (r *organizationRepo) ListMembers(ctx context.Context, tx biz.Tx, orgID int64) ([]*biz.OrganizationMember, error) {
	db := r.d.tenantOr(ctx, tx).WithContext(ctx)
	members := r.d.TenantTable(ctx, "organization_members")
	// Explicit fields: scanning into an embedded PO silently yields zero values
	// because the embedded type is unexported, which dropped ids and roles.
	type row struct {
		ID             int64
		OrganizationID int64
		UserID         int64
		Role           string
		DepartmentID   *int64
		Status         string
		Revision       uint64
		InvitedBy      int64
		JoinedAt       time.Time
		UpdatedAt      time.Time
		Username       string
		DisplayName    string
		Email          *string
	}
	crossDB := r.d.isSQLite() && r.d.IsolationEnabled()
	fields := `m.id, m.organization_id, m.user_id, m.role, m.department_id, m.status,
			m.revision, m.invited_by, m.joined_at, m.updated_at`
	q := db.Table(members + " AS m").Select(fields)
	if !crossDB {
		q = q.Select(fields + `, u.username, u.display_name, u.email`).
			Joins("JOIN users AS u ON u.id = m.user_id")
	}
	var rows []row
	err := q.Where("m.organization_id = ? AND m.status = ?", orgID, biz.OrgMemberActive).
		Order("CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, m.id").
		Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	names := map[int64]userPO{}
	if crossDB && len(rows) > 0 {
		ids := make([]int64, 0, len(rows))
		for _, x := range rows {
			ids = append(ids, x.UserID)
		}
		var users []userPO
		if err := r.d.db.WithContext(ctx).Where("id IN ?", ids).Find(&users).Error; err != nil {
			return nil, err
		}
		for _, u := range users {
			names[u.ID] = u
		}
	}
	out := make([]*biz.OrganizationMember, 0, len(rows))
	for i := range rows {
		username, displayName := rows[i].Username, rows[i].DisplayName
		email := rows[i].Email
		if crossDB {
			if u, ok := names[rows[i].UserID]; ok {
				username, displayName, email = u.Username, u.DisplayName, u.Email
			}
		}
		m := &biz.OrganizationMember{
			ID: rows[i].ID, OrganizationID: rows[i].OrganizationID, UserID: rows[i].UserID,
			Role: rows[i].Role, DepartmentID: rows[i].DepartmentID, Status: rows[i].Status,
			Revision: rows[i].Revision, InvitedBy: rows[i].InvitedBy,
			JoinedAt: rows[i].JoinedAt.UTC(),
			Username: username, DisplayName: displayName,
		}
		if email != nil {
			m.Email = *email
		}
		out = append(out, m)
	}
	return out, nil
}

func (r *organizationRepo) AddMember(ctx context.Context, tx biz.Tx, m *biz.OrganizationMember) (*biz.OrganizationMember, error) {
	now := time.Now().UTC()
	p := &organizationMemberPO{
		OrganizationID: m.OrganizationID, UserID: m.UserID, Role: m.Role,
		DepartmentID: m.DepartmentID, Status: biz.OrgMemberActive,
		Revision: 1, InvitedBy: m.InvitedBy, JoinedAt: now, UpdatedAt: now,
	}
	if err := r.d.tenantOr(ctx, tx).WithContext(ctx).Create(p).Error; err != nil {
		return nil, err
	}
	return memberToBiz(p), nil
}

func (r *organizationRepo) RestoreMember(ctx context.Context, tx biz.Tx, orgID, userID int64, role string, departmentID *int64, by int64) (*biz.OrganizationMember, error) {
	now := time.Now().UTC()
	res := r.d.tenantOr(ctx, tx).WithContext(ctx).Model(&organizationMemberPO{}).
		Where("organization_id = ? AND user_id = ? AND status = ?", orgID, userID, biz.OrgMemberRemoved).
		Updates(map[string]any{
			"status": biz.OrgMemberActive, "role": role, "department_id": departmentID,
			"revision": gorm.Expr("revision + 1"), "invited_by": by,
			"joined_at": now, "updated_at": now,
		})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected == 0 {
		return nil, biz.ErrResourceNotFound
	}
	return r.GetMember(ctx, tx, orgID, userID)
}

func (r *organizationRepo) UpdateMember(ctx context.Context, tx biz.Tx, m *biz.OrganizationMember, expected uint64) (*biz.OrganizationMember, error) {
	res := r.d.tenantOr(ctx, tx).WithContext(ctx).Model(&organizationMemberPO{}).
		Where("organization_id = ? AND user_id = ? AND revision = ?", m.OrganizationID, m.UserID, expected).
		Updates(map[string]any{
			"role": m.Role, "department_id": m.DepartmentID,
			"revision": expected + 1, "updated_at": time.Now().UTC(),
		})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected == 0 {
		return nil, biz.ConflictRevision(expected)
	}
	return r.GetMember(ctx, tx, m.OrganizationID, m.UserID)
}

func (r *organizationRepo) RemoveMember(ctx context.Context, tx biz.Tx, orgID, userID int64, expected uint64) error {
	res := r.d.tenantOr(ctx, tx).WithContext(ctx).Model(&organizationMemberPO{}).
		Where("organization_id = ? AND user_id = ? AND revision = ? AND status = ?", orgID, userID, expected, biz.OrgMemberActive).
		Updates(map[string]any{"status": biz.OrgMemberRemoved, "revision": expected + 1, "updated_at": time.Now().UTC()})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return biz.ConflictRevision(expected)
	}
	return nil
}

func (r *organizationRepo) CountActiveOwners(ctx context.Context, tx biz.Tx, orgID int64) (int64, error) {
	var n int64
	err := r.d.tenantOr(ctx, tx).WithContext(ctx).Model(&organizationMemberPO{}).
		Where("organization_id = ? AND role = ? AND status = ?", orgID, biz.OrgRoleOwner, biz.OrgMemberActive).Count(&n).Error
	return n, err
}

// CountActiveOwnersForUpdate serializes concurrent owner removals. Without the
// row lock two transactions could each see two owners and both commit, leaving
// the organization without an owner. SQLite has no row locks (tests only).
func (r *organizationRepo) CountActiveOwnersForUpdate(ctx context.Context, tx biz.Tx, orgID int64) (int64, error) {
	db := r.d.tenantOr(ctx, tx).WithContext(ctx)
	if db.Dialector == nil || db.Dialector.Name() != "sqlite" {
		db = db.Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate})
	}
	var ids []int64
	err := db.Model(&organizationMemberPO{}).
		Where("organization_id = ? AND role = ? AND status = ?", orgID, biz.OrgRoleOwner, biz.OrgMemberActive).
		Pluck("user_id", &ids).Error
	if err != nil {
		return 0, err
	}
	return int64(len(ids)), nil
}

func (r *organizationRepo) CountActiveMembers(ctx context.Context, tx biz.Tx, orgID int64) (int64, error) {
	var n int64
	err := r.d.tenantOr(ctx, tx).WithContext(ctx).Model(&organizationMemberPO{}).
		Where("organization_id = ? AND status = ?", orgID, biz.OrgMemberActive).Count(&n).Error
	return n, err
}

func deptToBiz(p *organizationDepartmentPO) *biz.Department {
	return &biz.Department{
		ID: p.ID, OrganizationID: p.OrganizationID, ParentID: p.ParentID,
		Code: p.Code, Name: p.Name, Status: p.Status, Revision: p.Revision,
		CreatedAt: p.CreatedAt.UTC(), UpdatedAt: p.UpdatedAt.UTC(),
	}
}

func (r *organizationRepo) ListDepartments(ctx context.Context, tx biz.Tx, orgID int64) ([]*biz.Department, error) {
	var rows []organizationDepartmentPO
	if err := r.d.tenantOr(ctx, tx).WithContext(ctx).Where("organization_id = ? AND status = ?", orgID, "active").Order("parent_id, id").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]*biz.Department, 0, len(rows))
	for i := range rows {
		out = append(out, deptToBiz(&rows[i]))
	}
	return out, nil
}

func (r *organizationRepo) GetDepartment(ctx context.Context, tx biz.Tx, orgID, id int64) (*biz.Department, error) {
	var p organizationDepartmentPO
	err := r.d.tenantOr(ctx, tx).WithContext(ctx).Where("id = ? AND organization_id = ?", id, orgID).First(&p).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, biz.ErrResourceNotFound
	}
	if err != nil {
		return nil, err
	}
	return deptToBiz(&p), nil
}

func (r *organizationRepo) CreateDepartment(ctx context.Context, tx biz.Tx, d *biz.Department) (*biz.Department, error) {
	now := time.Now().UTC()
	p := &organizationDepartmentPO{
		OrganizationID: d.OrganizationID, ParentID: d.ParentID, Code: d.Code,
		Name: d.Name, Status: "active", Revision: 1, CreatedAt: now, UpdatedAt: now,
	}
	if err := r.d.tenantOr(ctx, tx).WithContext(ctx).Create(p).Error; err != nil {
		return nil, err
	}
	return deptToBiz(p), nil
}

func (r *organizationRepo) UpdateDepartment(ctx context.Context, tx biz.Tx, d *biz.Department, expected uint64) (*biz.Department, error) {
	res := r.d.tenantOr(ctx, tx).WithContext(ctx).Model(&organizationDepartmentPO{}).
		Where("id = ? AND organization_id = ? AND revision = ?", d.ID, d.OrganizationID, expected).
		Updates(map[string]any{
			"parent_id": d.ParentID, "code": d.Code, "name": d.Name,
			"revision": expected + 1, "updated_at": time.Now().UTC(),
		})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected == 0 {
		return nil, biz.ConflictRevision(expected)
	}
	return r.GetDepartment(ctx, tx, d.OrganizationID, d.ID)
}

func (r *organizationRepo) ClearDepartmentMembers(ctx context.Context, tx biz.Tx, orgID, deptID int64) error {
	return r.d.tenantOr(ctx, tx).WithContext(ctx).Model(&organizationMemberPO{}).
		Where("organization_id = ? AND department_id = ? AND status = ?", orgID, deptID, biz.OrgMemberActive).
		Update("department_id", nil).Error
}

func (r *organizationRepo) ArchiveDepartment(ctx context.Context, tx biz.Tx, orgID, id int64, expected uint64) error {
	res := r.d.tenantOr(ctx, tx).WithContext(ctx).Model(&organizationDepartmentPO{}).
		Where("id = ? AND organization_id = ? AND revision = ? AND status = ?", id, orgID, expected, "active").
		Updates(map[string]any{"status": "archived", "revision": expected + 1, "updated_at": time.Now().UTC()})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return biz.ConflictRevision(expected)
	}
	return nil
}

func (r *organizationRepo) CountOwnedOrganizations(ctx context.Context, tx biz.Tx, userID int64, includeArchived bool) (int64, error) {
	db := r.d.dbOr(tx).WithContext(ctx)
	q := db.Model(&organizationPO{}).Where("created_by = ?", userID)
	if !includeArchived {
		q = q.Where("status IN ?", []string{biz.OrgStatusActive, biz.OrgStatusProvisioning})
	}
	var n int64
	err := q.Count(&n).Error
	return n, err
}

// --- invitations ---

func invitationToBiz(p *organizationInvitationPO) *biz.OrganizationInvitation {
	return &biz.OrganizationInvitation{
		ID: p.ID, OrganizationID: p.OrganizationID, Email: p.Email,
		EmailNormalized: p.EmailNormalized, Role: p.Role, DepartmentID: p.DepartmentID,
		TokenHash: p.TokenHash, Status: p.Status, InvitedBy: p.InvitedBy,
		AcceptedBy: p.AcceptedBy, ExpiresAt: p.ExpiresAt.UTC(), AcceptedAt: p.AcceptedAt,
		Revision: p.Revision, CreatedAt: p.CreatedAt.UTC(), UpdatedAt: p.UpdatedAt.UTC(),
	}
}

func (r *organizationRepo) CreateInvitation(ctx context.Context, tx biz.Tx, inv *biz.OrganizationInvitation) (*biz.OrganizationInvitation, error) {
	now := time.Now().UTC()
	p := &organizationInvitationPO{
		OrganizationID: inv.OrganizationID, Email: inv.Email, EmailNormalized: inv.EmailNormalized,
		Role: inv.Role, DepartmentID: inv.DepartmentID, TokenHash: inv.TokenHash,
		Status: biz.OrgInvitationPending, InvitedBy: inv.InvitedBy, ExpiresAt: inv.ExpiresAt,
		Revision: 1, CreatedAt: now, UpdatedAt: now,
	}
	if err := r.d.tenantOr(ctx, tx).WithContext(ctx).Create(p).Error; err != nil {
		return nil, err
	}
	return invitationToBiz(p), nil
}

func (r *organizationRepo) GetInvitation(ctx context.Context, tx biz.Tx, id int64) (*biz.OrganizationInvitation, error) {
	var p organizationInvitationPO
	err := r.d.tenantOr(ctx, tx).WithContext(ctx).Where("id = ?", id).First(&p).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, biz.ErrResourceNotFound
	}
	if err != nil {
		return nil, err
	}
	return invitationToBiz(&p), nil
}

func (r *organizationRepo) GetInvitationByTokenHash(ctx context.Context, tx biz.Tx, hash string) (*biz.OrganizationInvitation, error) {
	if r.d.IsolationEnabled() && tenant.From(ctx) == 0 {
		ids, err := r.d.TenantOrganizationIDs(ctx)
		if err != nil {
			return nil, err
		}
		for _, orgID := range ids {
			inv, err := r.invitationByTokenHash(tenant.With(ctx, orgID), tx, hash)
			if !errors.Is(err, biz.ErrResourceNotFound) {
				return inv, err
			}
		}
		return nil, biz.ErrResourceNotFound
	}
	return r.invitationByTokenHash(ctx, tx, hash)
}

func (r *organizationRepo) invitationByTokenHash(ctx context.Context, tx biz.Tx, hash string) (*biz.OrganizationInvitation, error) {
	var p organizationInvitationPO
	err := r.d.tenantOr(ctx, tx).WithContext(ctx).Where("token_hash = ?", hash).First(&p).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, biz.ErrResourceNotFound
	}
	if err != nil {
		return nil, err
	}
	return invitationToBiz(&p), nil
}

func (r *organizationRepo) GetInvitationByEmail(ctx context.Context, tx biz.Tx, orgID int64, email string) (*biz.OrganizationInvitation, error) {
	var p organizationInvitationPO
	err := r.d.tenantOr(ctx, tx).WithContext(ctx).
		Where("organization_id = ? AND email_normalized = ? AND status = ?", orgID, email, biz.OrgInvitationPending).
		Order("id DESC").First(&p).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, biz.ErrResourceNotFound
	}
	if err != nil {
		return nil, err
	}
	return invitationToBiz(&p), nil
}

func (r *organizationRepo) ListInvitations(ctx context.Context, tx biz.Tx, orgID int64, status string) ([]*biz.OrganizationInvitation, error) {
	var rows []organizationInvitationPO
	q := r.d.tenantOr(ctx, tx).WithContext(ctx).Where("organization_id = ?", orgID)
	if status != "" {
		q = q.Where("status = ?", status)
	}
	if err := q.Order("id DESC").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]*biz.OrganizationInvitation, 0, len(rows))
	for i := range rows {
		out = append(out, invitationToBiz(&rows[i]))
	}
	return out, nil
}

func (r *organizationRepo) UpdateInvitation(ctx context.Context, tx biz.Tx, inv *biz.OrganizationInvitation, expected uint64) (*biz.OrganizationInvitation, error) {
	res := r.d.tenantOr(ctx, tx).WithContext(ctx).Model(&organizationInvitationPO{}).
		Where("id = ? AND revision = ? AND status = ?", inv.ID, expected, biz.OrgInvitationPending).
		Updates(map[string]any{
			"status": inv.Status, "accepted_by": inv.AcceptedBy, "accepted_at": inv.AcceptedAt,
			"revision": expected + 1, "updated_at": time.Now().UTC(),
		})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected == 0 {
		return nil, biz.ConflictRevision(expected)
	}
	return r.GetInvitation(ctx, tx, inv.ID)
}

func (r *organizationRepo) CountPendingInvitations(ctx context.Context, tx biz.Tx, orgID int64, now time.Time) (int64, error) {
	db := r.d.tenantOr(ctx, tx).WithContext(ctx)
	// MySQL: lock every pending invitation of this organization so two
	// concurrent invites cannot both pass the quota check or leave two live
	// tokens for the same address. SQLite (tests/dev) falls back to a count.
	if db.Dialector.Name() == "mysql" {
		var rows []organizationInvitationPO
		if err := db.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("organization_id = ? AND status = ? AND expires_at > ?", orgID, biz.OrgInvitationPending, now).
			Find(&rows).Error; err != nil {
			return 0, err
		}
		return int64(len(rows)), nil
	}
	var n int64
	err := db.Model(&organizationInvitationPO{}).
		Where("organization_id = ? AND status = ? AND expires_at > ?", orgID, biz.OrgInvitationPending, now).
		Count(&n).Error
	return n, err
}

func (r *organizationRepo) RevokePendingInvitationsForEmail(ctx context.Context, tx biz.Tx, orgID int64, email string) error {
	return r.d.tenantOr(ctx, tx).WithContext(ctx).Model(&organizationInvitationPO{}).
		Where("organization_id = ? AND email_normalized = ? AND status = ?", orgID, email, biz.OrgInvitationPending).
		Updates(map[string]any{
			"status": biz.OrgInvitationRevoked, "revision": gorm.Expr("revision + 1"),
			"updated_at": time.Now().UTC(),
		}).Error
}

func (r *organizationRepo) DeleteInvitation(ctx context.Context, tx biz.Tx, id int64) error {
	return r.d.tenantOr(ctx, tx).WithContext(ctx).Where("id = ?", id).Delete(&organizationInvitationPO{}).Error
}

func firstNonEmptyString(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func (r *organizationRepo) listOrganizationsForUserSQLite(ctx context.Context, tx biz.Tx, userID int64) ([]*biz.Organization, error) {
	var members []organizationMemberPO
	if err := r.d.tenantOr(ctx, tx).WithContext(ctx).
		Where("user_id = ? AND status = ?", userID, biz.OrgMemberActive).Find(&members).Error; err != nil {
		return nil, err
	}
	if len(members) == 0 {
		return nil, nil
	}
	ids := make([]int64, 0, len(members))
	roles := map[int64]string{}
	for _, m := range members {
		ids = append(ids, m.OrganizationID)
		roles[m.OrganizationID] = m.Role
	}
	var orgs []organizationPO
	if err := r.d.dbOr(tx).WithContext(ctx).Where("id IN ? AND status = ?", ids, biz.OrgStatusActive).Find(&orgs).Error; err != nil {
		return nil, err
	}
	out := make([]*biz.Organization, 0, len(orgs))
	for i := range orgs {
		org := orgToBiz(&orgs[i])
		org.Role = roles[org.ID]
		count, err := r.CountActiveMembers(ctx, tx, org.ID)
		if err != nil {
			return nil, err
		}
		org.MemberCount = count
		out = append(out, org)
	}
	return out, nil
}
