package data

import "time"

// tenantSchemaPO tracks prepared schemas. Only ready rows participate in cross-tenant reads.
type tenantSchemaPO struct {
	OrganizationID    int64  `gorm:"column:organization_id;primaryKey"`
	SchemaName        string `gorm:"column:schema_name;size:128;not null"`
	Status            string `gorm:"column:status;size:16;not null"`
	PlatformRetiredAt *time.Time
	CreatedAt         time.Time `gorm:"column:created_at;not null"`
	UpdatedAt         time.Time `gorm:"column:updated_at;not null"`
}

func (tenantSchemaPO) TableName() string { return "tenant_schemas" }
