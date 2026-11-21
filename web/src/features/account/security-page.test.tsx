import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { api } from '../../lib/api'
import { getAssertion } from '../../lib/webauthn'
import { ToastProvider } from '../../components/toast'
import { SecurityPage } from './security-page'

vi.mock('../../lib/auth', () => ({ useAuth: () => ({ user: { id: '1', email_verified: true } }) }))
vi.mock('../../lib/webauthn', () => ({ getAssertion: vi.fn() }))
vi.mock('../../lib/mutations', () => ({ useApiMutation: (options: { mutationFn: (...args: unknown[]) => unknown }) => ({ mutate: (...args: unknown[]) => options.mutationFn(...args), isPending: false, isError: false }) }))
vi.mock('../../lib/api', () => ({ api: {
  auth: { context: vi.fn() },
  me: { security: vi.fn(), webAuthnCredentials: vi.fn(), webAuthnAssertionChallenge: vi.fn(), verifyWebAuthnAssertion: vi.fn(), externalIdentities: vi.fn(), setupMfa: vi.fn(), verifySecurity: vi.fn() },
} }))

beforeEach(() => {
  vi.resetAllMocks()
  vi.mocked(api.me.security).mockResolvedValue({ password_available: false, mfa_enabled: false, totp_enabled: false })
  vi.mocked(api.me.webAuthnCredentials).mockResolvedValue({ items: [] })
  vi.mocked(api.auth.context).mockResolvedValue({ providers: ['github', 'google'] })
  vi.mocked(api.me.externalIdentities).mockResolvedValue({ items: [{ id: '1', provider: 'github' }] })
  vi.mocked(api.me.setupMfa).mockResolvedValue({})
})

describe('OAuth-only security setup', () => {
  it('can use the bound identity proof for step-up when no second factor is enrolled', async () => {
    render(<QueryClientProvider client={new QueryClient()}><ToastProvider><MemoryRouter><SecurityPage /></MemoryRouter></ToastProvider></QueryClientProvider>)
    await screen.findByText('重新验证 GitHub')
    fireEvent.click(screen.getByRole('button', { name: '验证当前会话' }))
    await waitFor(() => expect(api.me.verifySecurity).toHaveBeenCalledWith({ current_password: '', code: '' }))
  })

  it('offers TOTP enrollment and passkey verification for a passkey-only account', async () => {
    vi.mocked(api.me.security).mockResolvedValue({ password_available: false, mfa_enabled: true, totp_enabled: false })
    vi.mocked(api.me.webAuthnCredentials).mockResolvedValue({ items: [{ id: '1', name: '测试密钥' }] })
    const challenge = { challenge_id: '1' }
    const assertion = { challenge_id: '1', current_password: '' }
    vi.mocked(api.me.webAuthnAssertionChallenge).mockResolvedValue(challenge)
    vi.mocked(getAssertion).mockResolvedValue(assertion)
    render(<QueryClientProvider client={new QueryClient()}><ToastProvider><MemoryRouter initialEntries={['/account/security#passkey-verify']}><SecurityPage /></MemoryRouter></ToastProvider></QueryClientProvider>)
    const setup = await screen.findByRole('button', { name: '启用 TOTP' })
    expect(screen.queryByRole('button', { name: '轮换恢复码' })).not.toBeInTheDocument()
    expect(screen.queryByLabelText(/动态验证码 \/ 恢复码/)).not.toBeInTheDocument()
    expect(screen.getByRole('link', { name: '使用 Passkey 验证' })).toHaveAttribute('href', '#passkey-verify')
    const passkey = screen.getByRole('button', { name: '安全验证' })
    expect(passkey).toHaveFocus()
    fireEvent.click(passkey)
    expect(screen.queryByLabelText('当前密码')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: '确认' }))
    await waitFor(() => expect(api.me.verifyWebAuthnAssertion).toHaveBeenCalledWith(assertion))
    expect(api.me.webAuthnAssertionChallenge).toHaveBeenCalledWith('')
    expect(getAssertion).toHaveBeenCalledWith(challenge, '1', '')
    fireEvent.click(screen.getByRole('button', { name: '取消' }))
    fireEvent.click(setup)
    fireEvent.click(screen.getByRole('button', { name: '生成密钥' }))
    await waitFor(() => expect(api.me.setupMfa).toHaveBeenCalledWith({ current_password: '' }))
  })

  it('offers code verification and recovery-code rotation when TOTP is enrolled', async () => {
    vi.mocked(api.me.security).mockResolvedValue({ password_available: false, mfa_enabled: true, totp_enabled: true })
    render(<QueryClientProvider client={new QueryClient()}><ToastProvider><MemoryRouter><SecurityPage /></MemoryRouter></ToastProvider></QueryClientProvider>)
    expect(await screen.findByRole('button', { name: '轮换恢复码' })).toBeEnabled()
    expect(screen.queryByRole('button', { name: '启用 TOTP' })).not.toBeInTheDocument()
    fireEvent.change(screen.getByLabelText(/动态验证码 \/ 恢复码/), { target: { value: 'ABCD-EFGH' } })
    fireEvent.click(screen.getByRole('button', { name: '验证当前会话' }))
    await waitFor(() => expect(api.me.verifySecurity).toHaveBeenCalledWith({ current_password: '', code: 'ABCD-EFGH' }))
  })

  it('offers verification only for bound identities and permits MFA setup without an invented password', async () => {
    render(<QueryClientProvider client={new QueryClient()}><ToastProvider><MemoryRouter><SecurityPage /></MemoryRouter></ToastProvider></QueryClientProvider>)
    expect(await screen.findByText('重新验证 GitHub')).toHaveAttribute('href', '/api/v1/auth/providers/github/start?mode=verify')
    expect(screen.queryByText('重新验证 Google')).not.toBeInTheDocument()
    expect(screen.queryByLabelText('当前密码')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: '启用 TOTP' }))
    fireEvent.click(screen.getByRole('button', { name: '生成密钥' }))
    await waitFor(() => expect(api.me.setupMfa).toHaveBeenCalledWith({ current_password: '' }))
  })
})
