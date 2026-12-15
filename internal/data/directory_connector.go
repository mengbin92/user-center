package data

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/mengbin92/user-center/internal/biz"
	"github.com/mengbin92/user-center/pkg/jsonx"
)

func NewDirectoryConnectors() map[string]biz.DirectoryConnector {
	ldap := &ldapConnector{}
	feed := &jsonFeedConnector{}
	return map[string]biz.DirectoryConnector{ldap.Kind(): ldap, feed.Kind(): feed}
}

// ---------------------------------------------------------------------------
// Generic JSON feed (Entra/Okta/飞书 export gateways, and test fixtures)

type jsonFeedPayload struct {
	Users   *[]jsonFeedUser `json:"users"`
	Deleted []string        `json:"deleted"`
	Cursor  string          `json:"cursor"`
	Full    bool            `json:"full"`
}

type jsonFeedUser struct {
	ExternalID  string `json:"externalId"`
	UserName    string `json:"userName"`
	DisplayName string `json:"displayName"`
	Email       string `json:"email"`
	Active      *bool  `json:"active"`
}

type jsonFeedConnector struct{}

func (jsonFeedConnector) Kind() string { return "jsonfeed" }

func (jsonFeedConnector) Fetch(ctx context.Context, cfg biz.DirectoryConfig, secret, cursor string) (*biz.DirectorySnapshot, error) {
	u, err := biz.ValidateDirectoryURL(cfg.URL, "http", "https")
	if err != nil {
		return nil, err
	}
	if cursor != "" {
		q := u.Query()
		q.Set("since", cursor)
		u.RawQuery = q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, biz.ErrDependency
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, biz.ErrDependency
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, biz.Validation("目录源返回 " + strconv.Itoa(resp.StatusCode))
	}
	const maxFeedBytes = 8 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes+1))
	if err != nil {
		return nil, biz.ErrDependency
	}
	if len(raw) > maxFeedBytes {
		return nil, biz.Validation("目录源响应超过大小上限")
	}
	var payload *jsonFeedPayload
	if err := jsonx.Unmarshal(raw, &payload); err != nil || payload == nil || payload.Full && payload.Users == nil {
		return nil, biz.Validation("目录源返回的 JSON 不合法")
	}
	out := &biz.DirectorySnapshot{Cursor: payload.Cursor, Full: payload.Full, Deleted: payload.Deleted}
	if payload.Users == nil {
		return out, nil
	}
	for _, u := range *payload.Users {
		if strings.TrimSpace(u.ExternalID) == "" || strings.TrimSpace(u.UserName) == "" {
			return nil, biz.Validation("目录用户缺少 externalId 或 userName")
		}
		active := true
		if u.Active != nil {
			active = *u.Active
		}
		out.Records = append(out.Records, biz.DirectoryRecord{
			ExternalID: u.ExternalID, UserName: u.UserName,
			DisplayName: u.DisplayName, Email: u.Email, Active: active,
		})
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// LDAP / Active Directory

type ldapConnector struct{}

func (ldapConnector) Kind() string { return "ldap" }

func (ldapConnector) Fetch(ctx context.Context, cfg biz.DirectoryConfig, secret, cursor string) (*biz.DirectorySnapshot, error) {
	startedAt := time.Now().UTC()
	u, err := biz.ValidateDirectoryURL(cfg.URL, "ldap", "ldaps")
	if err != nil {
		return nil, err
	}
	cfg.Normalize()
	conn, err := ldap.DialURL(u.String(), ldap.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}))
	if err != nil {
		return nil, biz.ErrDependency
	}
	defer conn.Close()
	conn.SetTimeout(15 * time.Second)
	if cfg.BindDN != "" {
		if err := conn.Bind(cfg.BindDN, secret); err != nil {
			return nil, biz.Validation("LDAP 绑定失败")
		}
	} else if secret != "" {
		return nil, biz.Validation("简单绑定需要提供 bind_dn")
	}
	filter := cfg.UserFilter
	if filter == "" {
		filter = "(objectClass=inetOrgPerson)"
	}
	if cursor != "" {
		// AD's whenChanged uses the generalized-time form YYYYMMDDHHMMSS.0Z.
		filter = fmt.Sprintf("(&%s(whenChanged>=%s))", filter, ldap.EscapeFilter(cursor))
	}
	attrs := []string{cfg.ExternalIDAttr, cfg.UserNameAttr, cfg.DisplayNameAttr, cfg.EmailAttr, "userAccountControl"}
	paging := ldap.NewControlPaging(uint32(cfg.PageSize))
	out := &biz.DirectorySnapshot{Full: cursor == "", Cursor: startedAt.Format("20060102150405.0Z")}
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		req := ldap.NewSearchRequest(cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
			0, 0, false, filter, attrs, nil)
		req.Controls = []ldap.Control{paging}
		res, err := conn.Search(req)
		if err != nil {
			return nil, biz.ErrDependency
		}
		for _, entry := range res.Entries {
			externalID := entry.GetAttributeValue(cfg.ExternalIDAttr)
			if externalID == "" {
				externalID = entry.DN
			}
			name := entry.GetAttributeValue(cfg.UserNameAttr)
			if name == "" {
				name = externalID
			}
			active := true
			if raw := entry.GetAttributeValue("userAccountControl"); raw != "" {
				if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n&2 != 0 {
					active = false
				}
			}
			out.Records = append(out.Records, biz.DirectoryRecord{
				ExternalID: externalID, UserName: name,
				DisplayName: entry.GetAttributeValue(cfg.DisplayNameAttr),
				Email:       entry.GetAttributeValue(cfg.EmailAttr), Active: active,
			})
		}
		pc := ldap.FindControl(res.Controls, ldap.ControlTypePaging)
		if pc == nil {
			break
		}
		pagingResult := pc.(*ldap.ControlPaging)
		if len(pagingResult.Cookie) == 0 {
			break
		}
		paging.SetCookie(pagingResult.Cookie)
	}
	return out, nil
}
