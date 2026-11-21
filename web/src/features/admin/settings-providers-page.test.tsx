import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router'
import { describe, expect, it, vi } from 'vitest'

import { ToastProvider } from '../../components/toast'
import { ConflictProvider } from '../../components/conflict'
import { StepUpProvider } from '../../components/step-up'
import { api } from '../../lib/api'
import { AdminProvidersPage } from './settings-providers-page'

vi.mock('../../lib/auth', () => ({
  useAuth: () => ({ can: () => true, getSessionGeneration: () => 0, sessionGeneration: 0 }),
}))

describe('login provider settings', () => {
  it.each([
    { policy: [], googleConfigured: true, githubEnabled: true, expected: ['google'] },
    { policy: [], googleConfigured: false, githubEnabled: true, expected: ['none'] },
    { policy: ['google', 'github'], googleConfigured: false, githubEnabled: true, expected: ['google'] },
    { policy: ['google'], googleConfigured: false, githubEnabled: false, expected: ['google', 'github'] },
    { policy: ['none'], googleConfigured: true, githubEnabled: false, expected: ['github'] },
  ])('preserves policy $policy with Google configured=$googleConfigured and GitHub enabled=$githubEnabled', async ({ policy, googleConfigured, githubEnabled, expected }) => {
    vi.spyOn(api.settings, 'auth').mockResolvedValue({ providers: policy, revision: '7' })
    vi.spyOn(api.settings, 'providers').mockResolvedValue({
      revision: '6',
      items: [
        { code: 'github', name: 'GitHub', enabled: githubEnabled, credential_configured: true },
        { code: 'google', name: 'Google', enabled: googleConfigured && (policy.length === 0 || policy.includes('google')), credential_configured: googleConfigured },
      ],
    })
    const update = vi.spyOn(api.settings, 'updateAuth').mockResolvedValue({ revision: '8' })
    render(<MemoryRouter><QueryClientProvider client={new QueryClient()}>
      <ToastProvider><StepUpProvider><ConflictProvider><AdminProvidersPage /></ConflictProvider></StepUpProvider></ToastProvider>
    </QueryClientProvider></MemoryRouter>)

    const row = await screen.findByRole('row', { name: /GitHub/ })
    fireEvent.click(within(row).getByRole('button', { name: githubEnabled ? '停用' : '启用' }))
    fireEvent.change(screen.getByLabelText(/操作原因/), { target: { value: '调整单个提供方' } })
    fireEvent.click(screen.getByRole('button', { name: '确认变更' }))
    await waitFor(() => expect(update).toHaveBeenCalledWith({
      providers: expected, update_mask: 'providers', expected_revision: '7', reason: '调整单个提供方',
    }))
  })
})
