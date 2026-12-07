import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { App as AntdApp } from 'antd'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { applicationsApi } from '../../../api/applications'
import { certificatesApi } from '../../../api/certificates'
import { useAuthStore } from '../../../stores/auth'
import CertificatesPage from '../CertificatesPage'
import type { ApplicationItem, CertificateItem, CurrentUser } from '../../../types'

vi.mock('../../../api/applications', () => ({
  applicationsApi: { list: vi.fn() },
}))
vi.mock('../../../api/certificates', () => ({
  certificatesApi: {
    list: vi.fn(),
    get: vi.fn(),
    downloadExport: vi.fn(),
    upload: vi.fn(),
    uploadFiles: vi.fn(),
    remove: vi.fn(),
    applications: vi.fn(),
    bind: vi.fn(),
    unbind: vi.fn(),
  },
}))

const certificate = {
  id: 'cert-1',
  name: '订单证书',
  common_name: 'shop.example.com',
  san_domains: ['shop.example.com'],
  status: 'VALID',
  usage_count: 0,
} as CertificateItem
const application = { id: 'app-1', name: '订单系统', code: 'shop' } as ApplicationItem

describe('CertificatesPage', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    useAuthStore.setState({
      user: {
        permissions: ['certificates.read', 'certificates.export', 'certificates.bind', 'certificates.delete', 'applications.read'],
      } as CurrentUser,
      initialized: true,
    })
    vi.mocked(certificatesApi.list).mockResolvedValue({
      items: [certificate], total: 1, page: 1, page_size: 100,
    })
    vi.mocked(applicationsApi.list).mockResolvedValue({
      items: [application], total: 1, page: 1, page_size: 100,
    })
    vi.mocked(certificatesApi.bind).mockResolvedValue({ message: '证书已绑定' })
    vi.mocked(certificatesApi.get).mockResolvedValue({
      ...certificate,
      application_ids: [],
    })
    vi.mocked(certificatesApi.applications).mockResolvedValue({
      application_ids: [],
      count: 0,
    })
    vi.mocked(certificatesApi.downloadExport).mockResolvedValue({
      blob: new Blob(['certificate-zip'], { type: 'application/zip' }),
      filename: '订单证书.zip',
    })
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it('证书列表直接提供绑定入口并保存到所选应用', async () => {
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={queryClient}>
        <AntdApp>
          <MemoryRouter>
            <CertificatesPage />
          </MemoryRouter>
        </AntdApp>
      </QueryClientProvider>,
    )

    expect(await screen.findByText('订单证书')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: '绑定/替换' }))
    fireEvent.mouseDown(await screen.findByLabelText('选择应用'))
    fireEvent.click(await screen.findByText('订单系统（shop）'))
    fireEvent.click(screen.getByRole('button', { name: '保存绑定' }))

    await waitFor(() => {
      expect(vi.mocked(certificatesApi.bind)).toHaveBeenCalledWith('cert-1', 'app-1')
    })
    expect(await screen.findByText('绑定关系已保存，尚未发布')).toBeInTheDocument()
  })

  it('从列表和详情导出包含证书及对应私钥的 ZIP 包', async () => {
    const clickedLinks: HTMLAnchorElement[] = []
    const createObjectURLMock = vi.fn(() => 'blob:certificate-export')
    const revokeObjectURLMock = vi.fn()
    const NativeURL = URL
    vi.stubGlobal(
      'URL',
      class extends NativeURL {
        static createObjectURL = createObjectURLMock
        static revokeObjectURL = revokeObjectURLMock
      },
    )
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      clickedLinks.push(this)
    })
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    })
    render(
      <QueryClientProvider client={queryClient}>
        <AntdApp>
          <MemoryRouter>
            <CertificatesPage />
          </MemoryRouter>
        </AntdApp>
      </QueryClientProvider>,
    )

    fireEvent.click(await screen.findByRole('button', { name: '导出' }))
    fireEvent.click(await screen.findByRole('button', { name: '确认导出' }))
    await waitFor(() => expect(clickedLinks).toHaveLength(1))
    expect(vi.mocked(certificatesApi.downloadExport)).toHaveBeenCalledWith('cert-1')
    expect(await screen.findByText('证书及私钥导出成功，请妥善保管')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: '订单证书' }))
    await waitFor(() => expect(vi.mocked(certificatesApi.get)).toHaveBeenCalledWith('cert-1'))
    expect(await screen.findByText('证书详情：订单证书')).toBeInTheDocument()
    fireEvent.click(await screen.findByRole('button', { name: /导出证书/ }))
    fireEvent.click(await screen.findByRole('button', { name: '确认导出' }))
    await waitFor(() => expect(clickedLinks).toHaveLength(2))
    expect(vi.mocked(certificatesApi.downloadExport)).toHaveBeenCalledTimes(2)
    expect(clickedLinks.map((link) => link.download)).toEqual(['订单证书.zip', '订单证书.zip'])
    expect(clickedLinks.every((link) => !link.isConnected)).toBe(true)
    expect(revokeObjectURLMock).toHaveBeenCalledTimes(2)
  })

  it('仅证书只读权限时不展示私钥导出入口', async () => {
    useAuthStore.setState({
      user: { permissions: ['certificates.read'] } as CurrentUser,
      initialized: true,
    })
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={queryClient}>
        <AntdApp>
          <MemoryRouter>
            <CertificatesPage />
          </MemoryRouter>
        </AntdApp>
      </QueryClientProvider>,
    )

    expect(await screen.findByText('订单证书')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: '导出' })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: '订单证书' }))
    expect(await screen.findByText('证书详情：订单证书')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /导出证书/ })).not.toBeInTheDocument()
    expect(vi.mocked(certificatesApi.downloadExport)).not.toHaveBeenCalled()
  })
})
