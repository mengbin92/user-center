package data

import (
	"context"
	"strconv"

	"gorm.io/gorm"

	"github.com/mengbin92/user-center/internal/biz"
)

// Only mapped expressions are interpolated. All filter values are bound.
func scimPage(db *gorm.DB, page biz.SCIMPage, columns map[string]string, fields, order string, out any) (int, error) {
	if page.Offset < 0 || page.Limit < 0 || page.Limit > 1000 {
		return 0, biz.ErrDependency
	}
	for _, f := range page.Filters {
		col := columns[f.Attribute]
		if col == "" {
			return 0, biz.ErrDependency
		}
		switch f.Attribute {
		case "id":
			id, err := strconv.ParseInt(f.Value, 10, 64)
			if err != nil || strconv.FormatInt(id, 10) != f.Value {
				return 0, nil
			}
			db = db.Where(col+" = ?", id)
		case "active":
			db = db.Where(col+" = ?", f.Value == "true")
		default:
			if db.Dialector.Name() == "sqlite" {
				db = db.Where("uc_equal_fold("+col+", ?)", f.Value)
			} else {
				db = db.Where(col+" COLLATE utf8mb4_0900_as_ci = ?", f.Value)
			}
		}
	}
	var n int64
	if err := db.Count(&n).Error; err != nil {
		return 0, err
	}
	if page.Limit == 0 || int64(page.Offset) >= n {
		return int(n), nil
	}
	return int(n), db.Select(fields).Order(order).Limit(page.Limit).Offset(page.Offset).Scan(out).Error
}

func (r *scimRepo) ListUsers(ctx context.Context, orgID int64, page biz.SCIMPage) (out []*biz.SCIMUser, total int, err error) {
	err = r.d.withTenantTables(ctx, orgID, func(db *gorm.DB, prefix string) error {
		const active = "(m.status = 'active' AND u.status = 'enabled')"
		q := db.Table(prefix+"scim_identities AS i").
			Joins("JOIN users AS u ON u.id=i.local_id").
			Joins("JOIN "+prefix+"organization_members AS m ON m.organization_id=i.organization_id AND m.user_id=i.local_id").
			Where("i.organization_id=? AND i.kind=?", orgID, biz.SCIMKindUser)
		cols := map[string]string{"id": "u.id", "username": "u.username", "externalid": "i.external_id", "active": active,
			"emails.value": "COALESCE(u.email,'')", "emails[type eq \"work\"].value": "COALESCE(u.email,'')"}
		var e error
		total, e = scimPage(q, page, cols, "u.id, u.username AS user_name, u.display_name, COALESCE(u.email,'') AS email, i.external_id, i.revision, "+active+" AS active", "i.id", &out)
		return e
	})
	return
}

func (r *scimRepo) ListGroups(ctx context.Context, orgID int64, page biz.SCIMPage) (out []*biz.SCIMGroup, total int, err error) {
	ctxDB := r.d.tenantOr(ctx, nil).WithContext(ctx)
	q := ctxDB.Table(r.d.TenantTable(ctx, "scim_groups")+" AS g").
		Joins("LEFT JOIN "+r.d.TenantTable(ctx, "scim_identities")+" AS i ON i.local_id=g.id AND i.organization_id=g.organization_id AND i.kind=?", biz.SCIMKindGroup).
		Where("g.organization_id=?", orgID)
	cols := map[string]string{"id": "g.id", "displayname": "g.display_name", "externalid": "COALESCE(i.external_id,'')"}
	type row struct {
		ID                      int64
		DisplayName, ExternalID string
		Revision                uint64
	}
	var rows []row
	total, err = scimPage(q, page, cols, "g.id,g.display_name,g.revision,COALESCE(i.external_id,'') AS external_id", "g.id", &rows)
	if err != nil || len(rows) == 0 {
		return
	}
	ids := make([]int64, 0, len(rows))
	byID := make(map[int64]*biz.SCIMGroup, len(rows))
	for _, x := range rows {
		g := &biz.SCIMGroup{ID: x.ID, OrganizationID: orgID, DisplayName: x.DisplayName, ExternalID: x.ExternalID, Revision: x.Revision}
		byID[g.ID] = g
		ids = append(ids, g.ID)
		out = append(out, g)
	}
	var links []scimGroupMemberPO
	if err = ctxDB.Where("group_id IN ?", ids).Order("group_id,user_id").Find(&links).Error; err != nil {
		return nil, 0, err
	}
	for _, link := range links {
		g := byID[link.GroupID]
		g.MemberIDs = append(g.MemberIDs, link.UserID)
	}
	return
}
