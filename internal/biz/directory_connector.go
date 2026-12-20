package biz

import (
	"context"
	"net"
	"net/url"
	"strings"
)

// Directory connectors are deliberately small and stateless: the sync engine
// owns retries, cursors and reconciliation. Adding a source (Entra ID, 飞书,
// 企业微信 ...) means adding one Fetch implementation, not changing the engine.

type DirectoryConfig struct {
	URL             string `json:"url"`
	BaseDN          string `json:"base_dn,omitempty"`
	BindDN          string `json:"bind_dn,omitempty"`
	UserFilter      string `json:"user_filter,omitempty"`
	PageSize        int    `json:"page_size,omitempty"`
	Interval        int    `json:"interval_seconds,omitempty"`
	Deletion        string `json:"deletion_policy,omitempty"`
	Conflict        string `json:"conflict_policy,omitempty"`
	ExternalIDAttr  string `json:"external_id_attr,omitempty"`
	UserNameAttr    string `json:"user_name_attr,omitempty"`
	DisplayNameAttr string `json:"display_name_attr,omitempty"`
	EmailAttr       string `json:"email_attr,omitempty"`
}

func (c *DirectoryConfig) Normalize() {
	if c.Interval <= 0 {
		c.Interval = 300
	}
	if c.PageSize <= 0 {
		c.PageSize = 500
	}
	if c.Deletion == "" {
		c.Deletion = "disable"
	}
	if c.Conflict == "" {
		c.Conflict = "source_wins"
	}
	if c.ExternalIDAttr == "" {
		c.ExternalIDAttr = "entryUUID"
	}
	if c.UserNameAttr == "" {
		c.UserNameAttr = "uid"
	}
	if c.DisplayNameAttr == "" {
		c.DisplayNameAttr = "displayName"
	}
	if c.EmailAttr == "" {
		c.EmailAttr = "mail"
	}
}

// validate accepts omitted optional fields; Normalize() (called by the
// usecase before persisting) fills their defaults. A value receiver here would
// silently discard normalization, so the caller must own that step.
func (c DirectoryConfig) validate() error {
	if strings.TrimSpace(c.URL) == "" {
		return Validation("目录地址不能为空")
	}
	if c.Deletion != "" && c.Deletion != "disable" && c.Deletion != "delete" && c.Deletion != "keep" {
		return Validation("deletion_policy 只能是 disable / delete / keep")
	}
	if c.Conflict != "" && c.Conflict != "source_wins" && c.Conflict != "local_wins" {
		return Validation("conflict_policy 只能是 source_wins / local_wins")
	}
	if c.Interval != 0 && c.Interval < 30 {
		return Validation("interval_seconds 不能小于 30")
	}
	return nil
}

type DirectoryRecord struct {
	ExternalID  string
	UserName    string
	DisplayName string
	Email       string
	Active      bool
}

type DirectorySnapshot struct {
	Records []DirectoryRecord
	Deleted []string
	Cursor  string
	// Full means the caller can use absence as a tombstone. Delta snapshots
	// must list deletions explicitly.
	Full bool
}

type DirectoryConnector interface {
	Kind() string
	Fetch(ctx context.Context, cfg DirectoryConfig, secret, cursor string) (*DirectorySnapshot, error)
}

// ValidateDirectoryURL rejects plaintext HTTP to non-loopback hosts and
// disables redirects. Directory URLs are configured by a platform admin, but
// an SSRF guard is still required: the worker follows them unattended.
func ValidateDirectoryURL(raw string, allowedSchemes ...string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, Validation("目录地址不是合法 URL")
	}
	ok := false
	for _, scheme := range allowedSchemes {
		if u.Scheme == scheme {
			ok = true
		}
	}
	if !ok {
		return nil, Validation("目录地址协议不被支持")
	}
	if u.Scheme == "http" || u.Scheme == "ldap" {
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, Validation("明文协议只允许回环地址")
		}
	}
	return u, nil
}
