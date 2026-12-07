import { ApiError, buildUrl, notifyLicenseInvalid, notifySessionExpired, request, upload } from './client'
import type {
  ApiEnvelope,
  ApplicationCertificatesResult,
  CertificateDetail,
  CertificateItem,
  CertificateProtocolType,
  PageResult,
} from '../types'

export interface CertificateListParams {
  name?: string
  status?: string
  protocol_type?: CertificateProtocolType
  include_replaced?: boolean
  page: number
  page_size: number
}

export interface UploadCertificateBody {
  name: string
  protocol_type?: CertificateProtocolType
  cert_pem: string
  key_pem: string
  enc_cert_pem?: string
  enc_key_pem?: string
  chain_pem: string
}

export interface UploadCertificateFilesBody {
  name: string
  protocol_type: CertificateProtocolType
  cert_file: File
  key_file: File
  enc_cert_file?: File
  enc_key_file?: File
  chain_file?: File | null
}

export interface CertificateApplications {
  application_ids: string[]
  count: number
}

function exportFilename(disposition: string | null, id: string): string {
  const utf8Match = disposition && /filename\*=UTF-8''([^;\s]+)/i.exec(disposition)
  if (utf8Match?.[1]) {
    try {
      return decodeURIComponent(utf8Match[1])
    } catch {
      return utf8Match[1]
    }
  }
  const plainMatch = disposition && /filename="?([^";]+)"?/i.exec(disposition)
  return plainMatch?.[1]?.trim() || `certificate-${id}.zip`
}

export const certificatesApi = {
  list: (params: CertificateListParams) =>
    request<PageResult<CertificateItem>>('/certificates', { query: { ...params } }),
  get: (id: string) => request<CertificateDetail>(`/certificates/${id}`),
  downloadExport: async (id: string): Promise<{ blob: Blob; filename: string }> => {
    let resp: Response
    try {
      resp = await fetch(buildUrl(`/certificates/${encodeURIComponent(id)}/export`), {
        method: 'GET',
        credentials: 'include',
        signal: AbortSignal.timeout(60_000),
      })
    } catch (e) {
      if (e instanceof DOMException && e.name === 'TimeoutError') {
        throw new ApiError('请求超时，请稍后重试', 'TIMEOUT', 0)
      }
      throw new ApiError('网络异常，请检查网络连接后重试', 'NETWORK_ERROR', 0)
    }
    if (resp.status === 401) notifySessionExpired()
    if (resp.status === 423) notifyLicenseInvalid()
    if (!resp.ok) {
      let env: ApiEnvelope<null> | null = null
      try {
        env = (await resp.json()) as ApiEnvelope<null>
      } catch {
        env = null
      }
      const code = env && typeof env.code === 'string' ? env.code : 'HTTP_ERROR'
      const message = env && typeof env.message === 'string' ? env.message : `证书导出失败（HTTP ${resp.status}）`
      throw new ApiError(message, code, resp.status, env?.request_id, env?.details)
    }
    const blob = await resp.blob()
    return {
      blob,
      filename: exportFilename(resp.headers.get('Content-Disposition'), id),
    }
  },
  upload: (body: UploadCertificateBody) =>
    request<CertificateItem>('/certificates', { method: 'POST', body }),
  uploadFiles: (body: UploadCertificateFilesBody) => {
    const form = new FormData()
    form.append('name', body.name)
    form.append('protocol_type', body.protocol_type)
    form.append('cert_file', body.cert_file)
    form.append('key_file', body.key_file)
    if (body.enc_cert_file) {
      form.append('enc_cert_file', body.enc_cert_file)
    }
    if (body.enc_key_file) {
      form.append('enc_key_file', body.enc_key_file)
    }
    if (body.chain_file) {
      form.append('chain_file', body.chain_file)
    }
    return upload<CertificateItem>('/certificates', form)
  },
  remove: (id: string) => request<{ message: string }>(`/certificates/${id}`, { method: 'DELETE' }),
  applications: (id: string) =>
    request<CertificateApplications>(`/certificates/${id}/applications`),
  applicationCertificate: (applicationId: string) =>
    request<ApplicationCertificatesResult>(`/applications/${applicationId}/certificate`),
  unbindSlot: (applicationId: string, slot: CertificateProtocolType) =>
    request<{ message: string }>(`/applications/${applicationId}/certificate`, {
      method: 'DELETE',
      query: { slot },
    }),
  bind: (certificateId: string, applicationId: string) =>
    request<{ message: string }>(`/certificates/${certificateId}/bind`, {
      method: 'POST',
      body: { application_id: applicationId },
    }),
  unbind: (certificateId: string, applicationId: string) =>
    request<{ message: string }>(`/certificates/${certificateId}/unbind`, {
      method: 'POST',
      body: { application_id: applicationId },
    }),
}
