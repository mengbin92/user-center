import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { AppRoutes } from '../../app/router'
import { ConflictProvider } from '../../components/conflict'
import { StepUpProvider } from '../../components/step-up'
import { ToastProvider } from '../../components/toast'
import { api } from '../../lib/api'
import { AuthContext, type AuthContextValue } from '../../lib/auth'
import {
  buildMenuKeySet,
  buildPermissionSet,
  canAccessMenu,
  hasAdminAccess,
  hasPermission,
} from '../../lib/permissions'
import {
  canArchiveOrganization,
  canEditMember,
  canGrantRole,
  canRemoveMember,
} from './org-utils'

vi.mock('../../lib/api', () => ({
  api: {
    me: { security: vi.fn() },
    admin: { listOrganizations: vi.fn(), listSCIMTokens: vi.fn(), listDirectorySources: vi.fn() },
    settings: { organization: vi.fn() },
    orgs: {
      listMine: vi.fn(),
      get: vi.fn(),
      listMembers: vi.fn(),
      listDepartments: vi.fn(),
      listRoles: vi.fn(),
      listRolePermissions: vi.fn(),
      listAssignments: vi.fn(),
      listAudits: vi.fn(),
    },
  },
}))

function authValue(
  permissions: Parameters<typeof buildPermissionSet>[0],
  menuKeys: string[] = [],
): AuthContextValue {
  const permissionSet = buildPermissionSet(permissions)
  return {
    status: 'authenticated',
    sessionGeneration: 0,
    getSessionGeneration: () => 0,
    user: null,
    authorization: null,
    permissions: permissionSet,
    menuKeys: buildMenuKeySet(menuKeys),
    can: (operation) => hasPermission(permissionSet, operation),
    canAny: (operations) =>
      operations.some((operation) => permissionSet.has(operation)),
    hasAdmin: hasAdminAccess(permissionSet),
    bootError: null,
    refresh: async () => undefined,
    signIn: async () => undefined,
    signOut: async () => undefined,
  }
}

function renderRoute(value: AuthContextValue, path: string) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  return render(
    <QueryClientProvider client={client}>
      <ToastProvider>
        <AuthContext.Provider value={value}>
          <StepUpProvider>
            <ConflictProvider>
              <MemoryRouter initialEntries={[path]}>
                <AppRoutes />
              </MemoryRouter>
            </ConflictProvider>
          </StepUpProvider>
        </AuthContext.Provider>
      </ToastProvider>
    </QueryClientProvider>,
  )
}

function renderAdminOrganizations(value: AuthContextValue) {
  return renderRoute(value, '/admin/organizations')
}

beforeEach(() => {
  vi.resetAllMocks()
  vi.mocked(api.me.security).mockResolvedValue({})
  vi.mocked(api.admin.listOrganizations).mockResolvedValue({ items: [] })
  vi.mocked(api.orgs.listMine).mockResolvedValue({ items: [] })
  vi.mocked(api.orgs.get).mockResolvedValue({
    id: '7',
    code: 'acme',
    name: 'Acme',
    status: 'active',
    role: 'owner',
    member_count: '2',
    revision: '1',
  })
  vi.mocked(api.orgs.listMembers).mockResolvedValue({ items: [] })
  vi.mocked(api.orgs.listDepartments).mockResolvedValue({ items: [] })
  vi.mocked(api.orgs.listRoles).mockResolvedValue({ items: [] })
  vi.mocked(api.orgs.listRolePermissions).mockResolvedValue({ items: [] })
  vi.mocked(api.orgs.listAssignments).mockResolvedValue({ items: [] })
  vi.mocked(api.orgs.listAudits).mockResolvedValue({ items: [], total: '0' })
})

describe('organization route and permission gating', () => {
  it('gives a policy reader access to the organization settings page and its menu', async () => {
    vi.mocked(api.settings.organization).mockResolvedValue({ revision: '3' })
    renderRoute(authValue([{ operation: 'settings.organization.read', effect: 'allow' }]), '/admin/settings/organization')

    expect(await screen.findByRole('heading', { name: '组织创建配额' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: '组织策略' })).toHaveAttribute('href', '/admin/settings/organization')
    expect(await screen.findByRole('button', { name: '保存策略' })).toBeDisabled()
  })

  it.each(['owner', 'platform'])('shows provisioning controls for the platform role only (%s)', async (role) => {
    vi.mocked(api.orgs.get).mockResolvedValue({ id: '7', name: 'Acme', role, status: 'active' })
    vi.mocked(api.admin.listSCIMTokens).mockResolvedValue({ items: [] })
    vi.mocked(api.admin.listDirectorySources).mockResolvedValue({ items: [] })
    renderRoute(authValue([{ operation: 'audit.read', effect: 'allow' }]), '/orgs/7?tab=settings')

    await screen.findByText('基本信息')
    if (role === 'platform') {
      expect(await screen.findByText('尚未签发凭据')).toBeInTheDocument()
      expect(await screen.findByText('尚未配置目录源')).toBeInTheDocument()
    } else {
      expect(screen.queryByText('SCIM 2.0 用户供给')).not.toBeInTheDocument()
      expect(screen.queryByText('企业目录同步')).not.toBeInTheDocument()
      expect(api.admin.listSCIMTokens).not.toHaveBeenCalled()
      expect(api.admin.listDirectorySources).not.toHaveBeenCalled()
    }
  })

  it('blocks /admin/organizations without organization.admin.read', async () => {
    renderAdminOrganizations(
      authValue([
        { operation: 'identity.user.list', effect: 'allow', scope: 'all' },
      ]),
    )

    expect(await screen.findByText('无权访问此页面')).toBeInTheDocument()
    expect(
      screen.getByText('需要权限：organization.admin.read'),
    ).toBeInTheDocument()
    expect(api.admin.listOrganizations).not.toHaveBeenCalled()
  })

  it('renders /admin/organizations with organization.admin.read', async () => {
    renderAdminOrganizations(
      authValue([
        {
          operation: 'organization.admin.read',
          effect: 'allow',
          scope: 'all',
        },
      ]),
    )

    expect(await screen.findByText('没有匹配的组织')).toBeInTheDocument()
    expect(api.admin.listOrganizations).toHaveBeenCalled()
  })

  it('treats organization.admin.read as admin access and honors its menu key', () => {
    const permissionSet = buildPermissionSet([
      {
        operation: 'organization.admin.read',
        effect: 'allow',
        scope: 'all',
      },
    ])
    expect(hasAdminAccess(permissionSet)).toBe(true)
    expect(
      canAccessMenu(
        {
          menuKey: 'admin/organizations',
          anyOf: ['organization.admin.read'],
        },
        {
          permissions: buildPermissionSet([]),
          menuKeys: buildMenuKeySet(['admin/organizations']),
        },
      ),
    ).toBe(true)
  })

  it('renders /orgs for any authenticated user without admin permissions', async () => {
    renderRoute(authValue([]), '/orgs')

    expect(await screen.findByText('我的组织')).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: '切换组织' }),
    ).toBeInTheDocument()
    expect(api.orgs.listMine).toHaveBeenCalled()
  })
})

describe('organization member role UI rules', () => {
  it('lets admins edit plain members but never owners or other admins', () => {
    expect(canEditMember('admin', 'member')).toBe(true)
    expect(canEditMember('admin', 'admin')).toBe(false)
    expect(canEditMember('admin', 'owner')).toBe(false)
    expect(canEditMember('owner', 'owner')).toBe(true)
    expect(canEditMember('platform', 'admin')).toBe(true)
    expect(canRemoveMember('admin', 'member')).toBe(true)
    expect(canRemoveMember('admin', 'admin')).toBe(false)
  })

  it('only lets owners/platform grant the owner role', () => {
    expect(canGrantRole('admin', 'owner')).toBe(false)
    expect(canGrantRole('admin', 'admin')).toBe(true)
    expect(canGrantRole('owner', 'owner')).toBe(true)
    expect(canGrantRole('platform', 'owner')).toBe(true)
    expect(canGrantRole('member', 'member')).toBe(false)
  })

  it('only shows archive to owner/platform', () => {
    expect(canArchiveOrganization('owner')).toBe(true)
    expect(canArchiveOrganization('platform')).toBe(true)
    expect(canArchiveOrganization('admin')).toBe(false)
    expect(canArchiveOrganization('member')).toBe(false)
  })
})

describe('organization IAM and tenant audit tabs', () => {
  it('renders built-in and custom roles with their grants count', async () => {
    vi.mocked(api.orgs.listRoles).mockResolvedValue({
      items: [
        {
          id: '11',
          code: 'org_owner',
          name: '组织所有者',
          builtin: true,
          status: 'active',
          revision: '2',
          grants: [{ operation: 'organization.member.manage' }],
        },
        {
          id: '12',
          code: 'auditor',
          name: '审计员',
          builtin: false,
          status: 'active',
          revision: '1',
          grants: [{ operation: 'organization.audit.read' }],
        },
      ],
    })
    renderRoute(authValue([]), '/orgs/7?tab=roles')

    expect(await screen.findByText('组织角色')).toBeInTheDocument()
    expect(await screen.findByText('审计员')).toBeInTheDocument()
    expect(screen.getByText('org_owner')).toBeInTheDocument()
    expect(screen.getByText('内置')).toBeInTheDocument()
    expect(screen.getByText('自定义')).toBeInTheDocument()
    expect(api.orgs.listRoles).toHaveBeenCalledWith('7')
  })

  it('shows tenant audit events only from the organization endpoint', async () => {
    vi.mocked(api.orgs.listAudits).mockResolvedValue({
      items: [
        {
          event_id: 'evt-1',
          actor_user_id: '1',
          action: 'organization.member.add',
          target: '7',
          result: 'success',
          reason: 'add member',
          occurred_at: '2026-11-04T10:00:00Z',
        },
      ],
      total: '51',
    })
    renderRoute(authValue([]), '/orgs/7?tab=audits')

    expect(await screen.findByText('organization.member.add')).toBeInTheDocument()
    expect(api.orgs.listAudits).toHaveBeenCalledWith('7', {
      action: undefined,
      page_size: 50,
      offset: 0,
    })
    fireEvent.click(screen.getByRole('button', { name: '下一页' }))
    await waitFor(() => expect(api.orgs.listAudits).toHaveBeenLastCalledWith('7', {
      action: undefined, page_size: 50, offset: 50,
    }))
    expect(api.orgs.listRoles).not.toHaveBeenCalled()
  })
})
