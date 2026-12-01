import type { TablePaginationConfig } from 'antd'

/**
 * 统一增强表格分页配置：只要未显式关闭分页（pagination !== false），
 * 默认开启自定义页码跳转（showQuickJumper: true），允许调用方显式覆盖。
 */
export function normalizeTablePagination(pagination: false): false
export function normalizeTablePagination(pagination?: TablePaginationConfig): TablePaginationConfig
export function normalizeTablePagination(
  pagination?: false | TablePaginationConfig,
): false | TablePaginationConfig
export function normalizeTablePagination(
  pagination?: false | TablePaginationConfig,
): false | TablePaginationConfig {
  if (pagination === false) return false
  return {
    showQuickJumper: true,
    ...pagination,
  }
}
