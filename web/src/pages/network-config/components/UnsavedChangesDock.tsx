import { useMemo } from 'react'
import { Button } from 'antd'
import { SaveOutlined, UndoOutlined } from '@ant-design/icons'
import { computeConfigDiff } from '../constants'
import type { NetworkDesiredConfig } from '../../../types'

export interface UnsavedChangesDockProps {
  visible: boolean
  serverDesired: NetworkDesiredConfig
  desired: NetworkDesiredConfig
  saving: boolean
  onDiscard: () => void
  onSave: () => void
}

/**
 * 底部吸底未保存变更操作条（仅在 dirty === true 时挂载）：
 * - 全页唯一展示「有未保存的修改」文案；
 * - 实时汇总草稿与服务端期望配置的差异芯片；
 * - 提供「放弃本次修改」一键还原与「下发变更」主操作（与顶栏「保存配置」标签区分，避免角色查询冲突）。
 */
export default function UnsavedChangesDock({
  visible,
  serverDesired,
  desired,
  saving,
  onDiscard,
  onSave,
}: UnsavedChangesDockProps) {
  const diffChips = useMemo(
    () => (visible ? computeConfigDiff(serverDesired, desired) : []),
    [visible, serverDesired, desired],
  )

  if (!visible) return null

  return (
    <div className="nc-unsaved-dock" role="region" aria-label="未保存变更操作条">
      <div className="nc-unsaved-left">
        <span className="nc-unsaved-title">
          <span className="nc-state-dot nc-state-dot--warn" aria-hidden="true" />
          <span>有未保存的修改</span>
        </span>
        <div className="nc-diff-chips">
          {diffChips.map((chip) => (
            <span key={chip.key} className={`nc-diff-chip nc-diff-chip--${chip.tone}`}>
              {chip.label}
            </span>
          ))}
        </div>
      </div>

      <div className="nc-unsaved-actions">
        <Button icon={<UndoOutlined />} disabled={saving} onClick={onDiscard}>
          放弃本次修改
        </Button>
        <Button type="primary" icon={<SaveOutlined />} loading={saving} onClick={onSave}>
          下发变更
        </Button>
      </div>
    </div>
  )
}
