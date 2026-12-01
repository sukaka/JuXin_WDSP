import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { normalizeTablePagination } from '../tablePagination'

const SRC_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')

function collectTsxFiles(dir: string): string[] {
  const out: string[] = []
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      if (entry.name === '__tests__') continue
      out.push(...collectTsxFiles(full))
    } else if (entry.name.endsWith('.tsx')) {
      out.push(full)
    }
  }
  return out
}

function extractOpeningTagBody(src: string, startIndex: number): string {
  let i = startIndex
  // 跳过可选的 TypeScript 泛型参数 <T>
  if (src[i] === '<') {
    let genericDepth = 1
    i += 1
    while (i < src.length && genericDepth > 0) {
      if (src[i] === '<') genericDepth += 1
      else if (src[i] === '>') genericDepth -= 1
      i += 1
    }
  }
  const bodyStart = i
  let braceDepth = 0
  let quote: string | null = null
  while (i < src.length) {
    const ch = src[i]
    if (quote) {
      if (ch === '\\') {
        i += 2
        continue
      }
      if (ch === quote) quote = null
      i += 1
      continue
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch
      i += 1
      continue
    }
    if (ch === '{') braceDepth += 1
    else if (ch === '}') braceDepth -= 1
    else if (ch === '>' && braceDepth === 0) break
    i += 1
  }
  return src.slice(bodyStart, i)
}

describe('normalizeTablePagination', () => {
  it('显式关闭分页时保持 false', () => {
    expect(normalizeTablePagination(false)).toBe(false)
  })

  it('未传分页配置时默认开启 showQuickJumper', () => {
    expect(normalizeTablePagination()).toEqual({ showQuickJumper: true })
  })

  it('传入分页对象时保留原有字段并默认开启 showQuickJumper', () => {
    const onChange = () => undefined
    expect(
      normalizeTablePagination({
        current: 2,
        pageSize: 20,
        total: 3923,
        showSizeChanger: true,
        onChange,
      }),
    ).toEqual({
      showQuickJumper: true,
      current: 2,
      pageSize: 20,
      total: 3923,
      showSizeChanger: true,
      onChange,
    })
  })

  it('调用方显式指定 showQuickJumper: false 时允许覆盖', () => {
    expect(normalizeTablePagination({ pageSize: 10, showQuickJumper: false })).toEqual({
      pageSize: 10,
      showQuickJumper: false,
    })
  })

  it('全仓库所有启用分页的原生 Table 均接入 normalizeTablePagination 或显式开启 showQuickJumper', () => {
    const smartTableSrc = fs.readFileSync(path.join(SRC_ROOT, 'components/SmartTable.tsx'), 'utf8')
    expect(smartTableSrc).toContain('normalizeTablePagination(pagination)')

    const missing: string[] = []
    for (const file of collectTsxFiles(SRC_ROOT)) {
      if (file.endsWith(path.join('components', 'SmartTable.tsx'))) continue
      const src = fs.readFileSync(file, 'utf8')
      const matches = src.matchAll(/<Table(?=[\s<>/]|$)/g)
      for (const m of matches) {
        const idx = m.index ?? 0
        const body = extractOpeningTagBody(src, idx + '<Table'.length)
        if (/\bpagination\s*=\s*\{\s*false\s*\}/.test(body)) continue
        const hasQuickJumper =
          /\bpagination\s*=\s*\{\s*normalizeTablePagination\s*\(/.test(body) ||
          /\bshowQuickJumper\s*:\s*true\b/.test(body)
        if (!hasQuickJumper) {
          const line = src.slice(0, idx).split('\n').length
          missing.push(`${path.relative(SRC_ROOT, file)}:${line}`)
        }
      }
    }
    expect(missing).toEqual([])
  })
})
