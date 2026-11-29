import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Alert,
  App as AntdApp,
  Button,
  Card,
  Descriptions,
  Drawer,
  Form,
  Input,
  InputNumber,
  Modal,
  Select,
  Space,
  Tag,
  Typography,
} from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { CheckCircleOutlined, PlusOutlined, QuestionCircleOutlined } from '@ant-design/icons'
import { ApiError } from '../../api/client'
import { customRulesApi } from '../../api/customRules'
import type { CustomRuleBody, UpdateCustomRuleBody } from '../../api/customRules'
import SmartTable from '../../components/SmartTable'
import StatusTag from '../../components/StatusTag'
import VulnIdTags from '../../components/VulnIdTags'
import useBatchDelete from '../../hooks/useBatchDelete'
import { useAuthStore } from '../../stores/auth'
import { hasPermission } from '../../utils/permission'
import { CORAZA_VARIABLE_LABELS, formatCorazaVariableLabel } from '../../utils/i18nLabels'
import { CNNVD_ID_PATTERN, CVE_ID_PATTERN, findInvalidVulnIds } from '../../utils/vulnIds'
import {
  ATTACK_TYPE_META,
  ATTACK_TYPE_OPTIONS,
  CUSTOM_RULE_ACTION_META,
  ENABLE_STATUS_META,
  EXCEPTION_SCOPE_META,
  RULE_SEVERITY_META,
} from '../../utils/stage4'
import type { CustomRuleItem, CustomRuleValidateResult } from '../../types'
import {
  NO_VALUE_OPERATORS,
  OPERATOR_LABEL_MAP,
  OPERATOR_OPTIONS,
  RULE_ID_MAX,
  RULE_ID_MIN,
} from './constants'
import CustomRuleGuideDrawer from './CustomRuleGuideDrawer'
import type { CustomRuleExample } from './examples'
import {
  ALLOWED_CUSTOM_RULE_VARIABLES,
  CUSTOM_RULE_SELECTOR_PATTERN,
  CUSTOM_RULE_VARIABLE_GROUPS,
  SELECTABLE_CUSTOM_RULE_VARIABLES,
  formatCustomRulePhase,
  getAutoPhaseNotice,
  getCustomRulePhaseBadge,
  validateTargetVariables,
} from './phase'

interface Filters {
  keyword?: string
  status?: string
  cnnvd_id?: string
  cve_id?: string
}

/** 编号多值表单校验：非法值标红提示，提交时拦截（录入过程不拦截） */
const vulnIdsRule = (pattern: RegExp, label: string) => ({
  validator: (_: unknown, value?: string[]) => {
    const bad = findInvalidVulnIds(value, pattern)
    return bad.length === 0
      ? Promise.resolve()
      : Promise.reject(new Error(`${label}格式非法：${bad.join('、')}`))
  },
})

/** 4 阶段分组选项（展示中文名，提交值为 Coraza 变量名） */
const BASE_VARIABLE_GROUPS = CUSTOM_RULE_VARIABLE_GROUPS.map((group) => ({
  label: group.label,
  options: group.variables.map((v) => ({
    value: v,
    label: CORAZA_VARIABLE_LABELS[v] ?? v,
  })),
}))

/** 全部 25 个预置变量平铺列表（用于搜索是否命中预置项） */
const ALL_PRESET_VARIABLE_OPTIONS = BASE_VARIABLE_GROUPS.flatMap((g) => g.options)

/** 支持 :子字段 的集合变量选项（用于快捷子字段添加器） */
const SELECTABLE_VARIABLE_OPTIONS = CUSTOM_RULE_VARIABLE_GROUPS.flatMap((group) =>
  group.variables
    .filter((v) => SELECTABLE_CUSTOM_RULE_VARIABLES.has(v))
    .map((v) => ({
      value: v,
      label: `${CORAZA_VARIABLE_LABELS[v] ?? v} (${v})`,
    })),
)

const SEVERITY_OPTIONS = ['CRITICAL', 'ERROR', 'WARNING', 'NOTICE'].map((v) => ({
  value: v,
  label: RULE_SEVERITY_META[v]?.label ?? v,
}))

const ACTION_OPTIONS = Object.entries(CUSTOM_RULE_ACTION_META).map(([value, meta]) => ({
  value,
  label: meta.label,
}))

type RuleFormValues = Omit<CustomRuleBody, 'phase'>

const DEFAULT_CREATE_VALUES: Partial<RuleFormValues> = {
  attack_type: 'OTHER',
  severity: 'WARNING',
  operator: 'rx',
  action: 'LOG',
  target_variables: ['ARGS'],
  tags: [],
  cnnvd_ids: [],
  cve_ids: [],
}

/** 构造提交到后端的请求体：显式省略 phase，由后端按 target_variables 自动推导执行阶段 */
function buildRulePayload(values: RuleFormValues): CustomRuleBody {
  return {
    rule_id: values.rule_id,
    name: values.name,
    description: values.description ?? '',
    attack_type: values.attack_type,
    severity: values.severity,
    operator: values.operator,
    operator_value: values.operator_value ?? '',
    target_variables: values.target_variables ?? [],
    action: values.action,
    tags: values.tags ?? [],
    cnnvd_ids: values.cnnvd_ids ?? [],
    cve_ids: values.cve_ids ?? [],
  }
}

/** 根据当前列表推荐下一个未占用的自定义规则 ID（避免套用案例时撞 ID） */
function suggestNextRuleId(items?: CustomRuleItem[]): number {
  const used = new Set<number>()
  for (const item of items ?? []) {
    if (item.rule_id >= RULE_ID_MIN && item.rule_id <= RULE_ID_MAX) {
      used.add(item.rule_id)
    }
  }
  if (used.size === 0) return RULE_ID_MIN + 1
  const maxUsed = Math.max(...used)
  if (maxUsed < RULE_ID_MAX) return maxUsed + 1
  for (let id = RULE_ID_MIN; id <= RULE_ID_MAX; id += 1) {
    if (!used.has(id)) return id
  }
  return RULE_ID_MIN
}

/**
 * 检测变量选择器：
 * - 主下拉为 4 组分组选项（请求头/请求体/响应头/响应体），按中文标签或英文变量名均可搜索；
 * - 搜索词未命中预置变量时，动态展示自定义输入项（如 REQUEST_HEADERS:User-Agent），支持直接选中或回车录入；
 * - 附带单行「添加子字段」快捷入口，无需记忆英文变量名即可添加精确头/参数选择器。
 */
function TargetVariablesSelect({
  id,
  value = [],
  onChange,
  onClearValidate,
}: {
  id?: string
  value?: string[]
  onChange?: (next: string[]) => void
  onClearValidate: () => void
}) {
  const [searchValue, setSearchValue] = useState('')
  const [selectorBase, setSelectorBase] = useState<string>('REQUEST_HEADERS')
  const [selectorName, setSelectorName] = useState('')
  const [selectorHint, setSelectorHint] = useState<string | null>(null)

  const mergedOptions = useMemo(() => {
    const customValues = new Set<string>()
    for (const v of value) {
      if (!ALLOWED_CUSTOM_RULE_VARIABLES.has(v)) {
        customValues.add(v)
      }
    }
    const trimmed = searchValue.trim()
    if (trimmed) {
      const lower = trimmed.toLowerCase()
      const matchesPreset = ALL_PRESET_VARIABLE_OPTIONS.some(
        (opt) =>
          opt.label.toLowerCase().includes(lower) || opt.value.toLowerCase().includes(lower),
      )
      if (!matchesPreset) {
        customValues.add(trimmed)
      }
    }
    if (customValues.size === 0) {
      return BASE_VARIABLE_GROUPS
    }
    return [
      ...BASE_VARIABLE_GROUPS,
      {
        label: '自定义变量（变量名:子字段）',
        options: Array.from(customValues).map((v) => ({
          value: v,
          label: v,
        })),
      },
    ]
  }, [value, searchValue])

  const handleSelectChange = (next: string[]) => {
    setSearchValue('')
    onChange?.(next)
    onClearValidate()
  }

  const handleAddSelector = () => {
    const cleanName = selectorName.trim()
    if (!selectorBase || !cleanName) return
    if (!CUSTOM_RULE_SELECTOR_PATTERN.test(cleanName)) {
      setSelectorHint('子字段仅允许字母、数字及 _ . -')
      return
    }
    const combined = `${selectorBase}:${cleanName}`
    setSelectorHint(null)
    setSelectorName('')
    if (!value.includes(combined)) {
      onChange?.([...value, combined])
      onClearValidate()
    }
  }

  return (
    <Space orientation="vertical" size={8} style={{ width: '100%' }}>
      <Select
        id={id}
        mode="multiple"
        value={value}
        searchValue={searchValue}
        onSearch={setSearchValue}
        onChange={handleSelectChange}
        options={mergedOptions}
        filterOption={(input, option) => {
          const kw = input.trim().toLowerCase()
          if (!kw) return true
          const optVal =
            option && 'value' in option ? String(option.value ?? '').toLowerCase() : ''
          const optLbl = String(option?.label ?? '').toLowerCase()
          return optLbl.includes(kw) || optVal.includes(kw)
        }}
        labelRender={({ value: rawVal }) => formatCorazaVariableLabel(String(rawVal ?? ''))}
        placeholder="选择请求或响应变量，或直接输入如 REQUEST_HEADERS:User-Agent"
      />
      <Space.Compact style={{ width: '100%' }}>
        <Select
          size="small"
          style={{ width: 220 }}
          aria-label="选择集合变量"
          value={selectorBase}
          options={SELECTABLE_VARIABLE_OPTIONS}
          onChange={(v) => {
            setSelectorBase(v)
            setSelectorHint(null)
          }}
        />
        <Input
          size="small"
          aria-label="子字段名称"
          value={selectorName}
          placeholder="精确子字段，如 User-Agent、Access-Control-Allow-Origin"
          onChange={(e) => {
            setSelectorName(e.target.value)
            if (selectorHint) setSelectorHint(null)
          }}
          onPressEnter={(e) => {
            e.preventDefault()
            handleAddSelector()
          }}
        />
        <Button
          size="small"
          onClick={handleAddSelector}
          disabled={!selectorBase || !selectorName.trim()}
        >
          添加子字段
        </Button>
      </Space.Compact>
      {selectorHint && (
        <Typography.Text type="danger" style={{ fontSize: 12 }}>
          {selectorHint}
        </Typography.Text>
      )}
    </Space>
  )
}

export default function CustomRulesPage() {
  const { message, modal } = AntdApp.useApp()
  const queryClient = useQueryClient()
  const permissions = useAuthStore((s) => s.user?.permissions)
  const canManage = hasPermission(permissions, 'custom_rules.manage')

  const [filters, setFilters] = useState<Filters>({})
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [createOpen, setCreateOpen] = useState(false)
  const [createInitialValues, setCreateInitialValues] =
    useState<Partial<RuleFormValues>>(DEFAULT_CREATE_VALUES)
  const [guideOpen, setGuideOpen] = useState(false)
  const [editing, setEditing] = useState<CustomRuleItem | null>(null)
  const [detailId, setDetailId] = useState<string | null>(null)
  const [validateResult, setValidateResult] = useState<CustomRuleValidateResult | null>(null)
  const [createForm] = Form.useForm<RuleFormValues>()
  const [editForm] = Form.useForm<RuleFormValues>()

  const listQuery = useQuery({
    queryKey: ['custom-rules', filters, page, pageSize],
    queryFn: () => customRulesApi.list({ ...filters, page, page_size: pageSize }),
  })

  const { rowSelection, batchDeleteButton } = useBatchDelete<CustomRuleItem>({
    remove: (id) => customRulesApi.remove(id),
    invalidateKeys: [['custom-rules']],
    entityName: '自定义规则',
    canDelete: canManage,
  })

  const detailQuery = useQuery({
    queryKey: ['custom-rule', detailId],
    queryFn: () => customRulesApi.get(detailId as string),
    enabled: detailId !== null,
  })

  const invalidate = () => queryClient.invalidateQueries({ queryKey: ['custom-rules'] })

  const onError = (e: unknown) => {
    if (e instanceof ApiError && e.code === 'RESOURCE_CONFLICT') {
      message.error(e.message || '数据已被他人修改或存在冲突，请刷新后重试')
      void invalidate()
      return
    }
    message.error(e instanceof ApiError ? e.message : '操作失败')
  }

  const createMutation = useMutation({
    mutationFn: (body: CustomRuleBody) => customRulesApi.create(body),
    onSuccess: (data) => {
      setCreateOpen(false)
      setValidateResult(null)
      setCreateInitialValues(DEFAULT_CREATE_VALUES)
      message.success(`规则「${data.name}」创建成功`)
      void invalidate()
    },
    onError,
  })

  const updateMutation = useMutation({
    mutationFn: ({ id, body }: { id: string; body: UpdateCustomRuleBody }) =>
      customRulesApi.update(id, body),
    onSuccess: () => {
      setEditing(null)
      setValidateResult(null)
      message.success('保存成功')
      void invalidate()
    },
    onError,
  })

  const statusMutation = useMutation({
    mutationFn: ({ id, action }: { id: string; action: 'enable' | 'disable' }) =>
      action === 'enable' ? customRulesApi.enable(id) : customRulesApi.disable(id),
    onSuccess: () => {
      message.success('操作成功')
      void invalidate()
    },
    onError,
  })

  const deleteMutation = useMutation({
    mutationFn: (id: string) => customRulesApi.remove(id),
    onSuccess: () => {
      message.success('规则已删除')
      void invalidate()
    },
    onError,
  })

  const validateMutation = useMutation({
    mutationFn: ({ id, body }: { id: string; body: CustomRuleBody }) =>
      customRulesApi.validate(id, body),
    onSuccess: (result) => setValidateResult(result),
    onError: (e) => {
      setValidateResult(null)
      message.error(e instanceof ApiError ? e.message : '校验失败')
    },
  })

  const runValidate = (form: typeof createForm, id: string) => {
    form
      .validateFields()
      .then((values) => {
        validateMutation.mutate({
          id,
          body: buildRulePayload(values),
        })
      })
      .catch(() => {
        message.warning('请先完整填写表单再校验')
      })
  }

  const confirmDelete = (record: CustomRuleItem) => {
    modal.confirm({
      title: '删除确认',
      content: `确定删除自定义规则「${record.name}」（ID ${record.rule_id}）吗？删除后不可恢复。`,
      okButtonProps: { danger: true },
      onOk: () => deleteMutation.mutate(record.id),
    })
  }

  // 弹窗开启且 Form 挂载后再同步表单值，避免 destroyOnHidden 关闭态调用 useForm 实例触发未连接告警
  useEffect(() => {
    if (!createOpen) return
    createForm.resetFields()
    createForm.setFieldsValue(createInitialValues)
  }, [createOpen, createInitialValues, createForm])

  useEffect(() => {
    if (!editing) return
    editForm.resetFields()
    editForm.setFieldsValue({
      rule_id: editing.rule_id,
      name: editing.name,
      description: editing.description,
      attack_type: editing.attack_type,
      severity: editing.severity,
      operator: editing.operator,
      operator_value: editing.operator_value,
      target_variables: editing.target_variables ?? [],
      action: editing.action,
      tags: editing.tags ?? [],
      cnnvd_ids: editing.cnnvd_ids ?? [],
      cve_ids: editing.cve_ids ?? [],
    })
  }, [editing, editForm])

  const openCreate = () => {
    setValidateResult(null)
    setCreateInitialValues(DEFAULT_CREATE_VALUES)
    setCreateOpen(true)
  }

  const handleApplyExample = (example: CustomRuleExample) => {
    const preset: Partial<RuleFormValues> = {
      rule_id: suggestNextRuleId(listQuery.data?.items),
      name: example.name,
      description: example.description,
      attack_type: example.attack_type,
      severity: example.severity,
      operator: example.operator,
      operator_value: example.operator_value,
      target_variables: [...example.target_variables],
      action: example.action,
      tags: [...example.tags],
      cnnvd_ids: [],
      cve_ids: [],
    }
    setGuideOpen(false)
    setValidateResult(null)
    setCreateInitialValues(preset)
    setCreateOpen(true)
    message.info(`已套用案例「${example.title}」，确认规则 ID 后即可校验或保存`)
  }

  const openEdit = (record: CustomRuleItem) => {
    setValidateResult(null)
    setEditing(record)
  }

  const columns: ColumnsType<CustomRuleItem> = [
    {
      title: '规则ID',
      dataIndex: 'rule_id',
      width: 110,
      render: (v: number) => <Typography.Text code>{v}</Typography.Text>,
    },
    {
      title: '名称',
      dataIndex: 'name',
      width: 200,
      ellipsis: true,
      render: (v: string, record) => (
        <Button
          type="link"
          size="small"
          style={{ padding: 0, height: 'auto' }}
          onClick={() => setDetailId(record.id)}
        >
          {v}
        </Button>
      ),
    },
    {
      title: '攻击类型',
      dataIndex: 'attack_type',
      width: 150,
      render: (v: string) => <StatusTag value={v} map={ATTACK_TYPE_META} />,
    },
    {
      title: '检测阶段',
      dataIndex: 'phase',
      width: 130,
      render: (v: number) => {
        const badge = getCustomRulePhaseBadge(v)
        return <Tag color={badge.color}>{badge.label}</Tag>
      },
    },
    {
      title: '漏洞编号',
      key: 'vuln_ids',
      width: 200,
      render: (_, record) =>
        (record.cnnvd_ids ?? []).length + (record.cve_ids ?? []).length === 0 ? (
          <Typography.Text type="secondary">-</Typography.Text>
        ) : (
          <VulnIdTags cnnvdIds={record.cnnvd_ids} cveIds={record.cve_ids} collapseAfter={2} />
        ),
    },
    {
      title: '风险等级',
      dataIndex: 'severity',
      width: 100,
      render: (v: string) => <StatusTag value={v} map={RULE_SEVERITY_META} />,
    },
    {
      title: '动作',
      dataIndex: 'action',
      width: 140,
      render: (v: string) => <StatusTag value={v} map={CUSTOM_RULE_ACTION_META} />,
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 100,
      render: (v: string) => <StatusTag value={v} map={ENABLE_STATUS_META} />,
    },
    {
      title: '操作',
      key: 'actions',
      width: 230,
      fixed: 'right',
      render: (_, record) => (
        <Space>
          <Button type="link" size="small" onClick={() => setDetailId(record.id)}>
            详情
          </Button>
          {canManage && (
            <>
              <Button type="link" size="small" onClick={() => openEdit(record)}>
                编辑
              </Button>
              {record.status === 'ENABLED' ? (
                <Button
                  type="link"
                  size="small"
                  onClick={() => statusMutation.mutate({ id: record.id, action: 'disable' })}
                >
                  停用
                </Button>
              ) : (
                <Button
                  type="link"
                  size="small"
                  onClick={() => statusMutation.mutate({ id: record.id, action: 'enable' })}
                >
                  启用
                </Button>
              )}
              <Button type="link" size="small" danger onClick={() => confirmDelete(record)}>
                删除
              </Button>
            </>
          )}
        </Space>
      ),
    },
  ]

  const formFields = (form: typeof createForm, id: string, isCreate: boolean) => (
    <>
      <Form.Item
        name="rule_id"
        label="规则ID"
        rules={[
          { required: true, message: '请输入规则ID' },
          {
            validator: (_, v: number) => {
              if (v === undefined || v === null) return Promise.resolve()
              if (v < RULE_ID_MIN || v > RULE_ID_MAX) {
                return Promise.reject(
                  new Error(`自定义规则ID必须在 ${RULE_ID_MIN}-${RULE_ID_MAX} 之间`),
                )
              }
              return Promise.resolve()
            },
          },
        ]}
        extra={isCreate ? `${RULE_ID_MIN}-${RULE_ID_MAX}，创建后不可修改` : '创建后不可修改'}
      >
        <InputNumber
          min={RULE_ID_MIN}
          max={RULE_ID_MAX}
          style={{ width: '100%' }}
          disabled={!isCreate}
        />
      </Form.Item>
      <Form.Item
        name="name"
        label="规则名称"
        rules={[
          { required: true, message: '请输入规则名称' },
          { max: 128, message: '不超过 128 个字符' },
        ]}
      >
        <Input placeholder="如：拦截特定路径的SQL注入尝试" />
      </Form.Item>
      <Form.Item name="description" label="描述">
        <Input.TextArea rows={2} placeholder="规则用途说明（可选）" />
      </Form.Item>
      <Form.Item
        name="attack_type"
        label="攻击类型"
        rules={[{ required: true, message: '请选择攻击类型' }]}
      >
        <Select showSearch options={ATTACK_TYPE_OPTIONS} placeholder="选择攻击类型" />
      </Form.Item>
      <Form.Item name="severity" label="风险等级" rules={[{ required: true }]}>
        <Select options={SEVERITY_OPTIONS} />
      </Form.Item>
      <Form.Item
        name="operator"
        label="操作符"
        rules={[{ required: true, message: '请选择操作符' }]}
      >
        <Select
          showSearch
          optionFilterProp="label"
          options={[...OPERATOR_OPTIONS]}
          placeholder="选择匹配操作符"
          onChange={() => setValidateResult(null)}
        />
      </Form.Item>
      <Form.Item noStyle shouldUpdate={(prev, cur) => prev.operator !== cur.operator}>
        {({ getFieldValue }) =>
          NO_VALUE_OPERATORS.includes(getFieldValue('operator')) ? null : (
            <Form.Item
              name="operator_value"
              label="匹配内容"
              rules={[{ required: true, message: '请输入匹配内容' }]}
              extra="正则匹配需语法正确；禁止包含命令执行/文件读取等危险内容"
            >
              <Input.TextArea rows={2} placeholder="如：(?i)(union.*select)" autoComplete="off" />
            </Form.Item>
          )
        }
      </Form.Item>
      <Form.Item
        name="target_variables"
        label="检测变量"
        required
        rules={[
          {
            validator: (_: unknown, value?: string[]) => {
              const err = validateTargetVariables(value)
              return err ? Promise.reject(new Error(err)) : Promise.resolve()
            },
          },
        ]}
        extra="支持按请求/响应四阶段分组多选（请求与响应变量不可混选）；集合变量可按 变量名:子字段 精确指定，如 REQUEST_HEADERS:User-Agent、RESPONSE_HEADERS:Access-Control-Allow-Origin"
      >
        <TargetVariablesSelect onClearValidate={() => setValidateResult(null)} />
      </Form.Item>
      <Form.Item
        noStyle
        shouldUpdate={(prev, cur) => prev.target_variables !== cur.target_variables}
      >
        {({ getFieldValue }) => {
          const targetVars = getFieldValue('target_variables') as string[] | undefined
          const hasVars = Array.isArray(targetVars) && targetVars.length > 0
          const notice = getAutoPhaseNotice(targetVars)
          return (
            <Alert
              type={hasVars ? notice.type : 'info'}
              showIcon
              style={{ marginBottom: 24 }}
              title={
                hasVars
                  ? notice.text
                  : '请选择检测变量，系统将根据检测变量自动确定生效时机（优先于内置防护规则生效）'
              }
              description={hasVars ? notice.description : undefined}
            />
          )
        }}
      </Form.Item>
      <Form.Item name="action" label="动作" rules={[{ required: true }]}>
        <Select options={ACTION_OPTIONS} onChange={() => setValidateResult(null)} />
      </Form.Item>
      <Form.Item name="tags" label="标签">
        <Select mode="tags" open={false} placeholder="输入后回车添加标签（可选）" />
      </Form.Item>
      <Form.Item
        name="cnnvd_ids"
        label="CNNVD 编号"
        rules={[vulnIdsRule(CNNVD_ID_PATTERN, 'CNNVD 编号')]}
        extra="格式 CNNVD-YYYYMM-NNN（如 CNNVD-202401-2345），输入后回车添加，可多个（可选）"
      >
        <Select mode="tags" open={false} placeholder="输入 CNNVD 编号后回车（可选）" />
      </Form.Item>
      <Form.Item
        name="cve_ids"
        label="CVE 编号"
        rules={[vulnIdsRule(CVE_ID_PATTERN, 'CVE 编号')]}
        extra="格式 CVE-YYYY-NNNN（如 CVE-2024-0001），输入后回车添加，可多个（可选）"
      >
        <Select mode="tags" open={false} placeholder="输入 CVE 编号后回车（可选）" />
      </Form.Item>
      <Form.Item label=" " colon={false}>
        <Space orientation="vertical" style={{ width: '100%' }}>
          <Button
            icon={<CheckCircleOutlined />}
            loading={validateMutation.isPending}
            onClick={() => runValidate(form, id)}
          >
            校验规则并预览 SecLang
          </Button>
          {validateResult &&
            (validateResult.valid ? (
              <Alert
                type="success"
                showIcon
                title="校验通过"
                description={
                  <pre
                    style={{
                      margin: 0,
                      whiteSpace: 'pre-wrap',
                      wordBreak: 'break-all',
                      fontFamily: 'monospace',
                      fontSize: 12,
                    }}
                  >
                    {validateResult.generated_rule}
                  </pre>
                }
              />
            ) : (
              <Alert type="error" showIcon title="校验未通过" description={validateResult.error} />
            ))}
        </Space>
      </Form.Item>
    </>
  )

  const detail = detailQuery.data

  return (
    <Card
      title="自定义规则"
      extra={
        <Space>
          <Button icon={<QuestionCircleOutlined />} onClick={() => setGuideOpen(true)}>
            填写说明
          </Button>
          {canManage && (
            <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>
              新建规则
            </Button>
          )}
        </Space>
      }
    >
      <Space style={{ marginBottom: 16 }} wrap>
        <Input.Search
          placeholder="搜索规则ID/名称/CNNVD/CVE 编号"
          allowClear
          style={{ width: 280 }}
          onSearch={(v) => {
            const value = v.trim()
            setFilters((f) => {
              // 粘贴完整编号时按完整格式识别走精确筛选，其余走关键词（避免前缀触发服务端 400）
              const next: Filters = { status: f.status }
              const upper = value.toUpperCase()
              if (CNNVD_ID_PATTERN.test(upper)) next.cnnvd_id = upper
              else if (CVE_ID_PATTERN.test(upper)) next.cve_id = upper
              else if (value) next.keyword = value
              return next
            })
            setPage(1)
          }}
        />
        <Select
          placeholder="状态"
          allowClear
          style={{ width: 130 }}
          options={[
            { value: 'ENABLED', label: '已启用' },
            { value: 'DISABLED', label: '已停用' },
          ]}
          onChange={(v) => {
            setFilters((f) => ({ ...f, status: v }))
            setPage(1)
          }}
        />
        {batchDeleteButton}
      </Space>

      {listQuery.isError ? (
        <Alert
          type="error"
          showIcon
          title="加载自定义规则失败"
          description={listQuery.error instanceof ApiError ? listQuery.error.message : undefined}
        />
      ) : (
        <SmartTable<CustomRuleItem>
          storageKey="custom-rules"
          rowKey="id"
          rowSelection={rowSelection}
          loading={listQuery.isLoading}
          columns={columns}
          dataSource={listQuery.data?.items}
          onRow={(record) => ({
            onDoubleClick: () => setDetailId(record.id),
            style: { cursor: 'pointer' },
          })}
          scroll={{ x: 1410 }}
          pagination={{
            current: page,
            pageSize,
            total: listQuery.data?.total ?? 0,
            showSizeChanger: true,
            showTotal: (t) => `共 ${t} 条`,
            onChange: (p, ps) => {
              setPage(p)
              setPageSize(ps)
            },
          }}
        />
      )}

      <Modal
        title="新建自定义规则"
        open={createOpen}
        onCancel={() => {
          setCreateOpen(false)
          setValidateResult(null)
          setCreateInitialValues(DEFAULT_CREATE_VALUES)
        }}
        onOk={() => createForm.submit()}
        confirmLoading={createMutation.isPending}
        width={640}
        destroyOnHidden
      >
        <Form
          form={createForm}
          layout="vertical"
          initialValues={createInitialValues}
          onFinish={(values) => {
            createMutation.mutate(buildRulePayload(values))
          }}
        >
          {formFields(createForm, 'new', true)}
        </Form>
      </Modal>

      <Modal
        title={`编辑规则：${editing?.name ?? ''}`}
        open={editing !== null}
        onCancel={() => {
          setEditing(null)
          setValidateResult(null)
        }}
        onOk={() => editForm.submit()}
        confirmLoading={updateMutation.isPending}
        width={640}
        destroyOnHidden
      >
        <Form
          form={editForm}
          layout="vertical"
          onFinish={(values) => {
            if (!editing) return
            updateMutation.mutate({
              id: editing.id,
              body: {
                ...buildRulePayload(values),
                version: editing.version,
              },
            })
          }}
        >
          {formFields(editForm, editing?.id ?? 'new', false)}
        </Form>
      </Modal>

      <Drawer
        title="规则详情"
        open={detailId !== null}
        onClose={() => setDetailId(null)}
        size={640}
      >
        {detailQuery.isLoading ? (
          <Typography.Text type="secondary">加载中...</Typography.Text>
        ) : detailQuery.isError ? (
          <Alert
            type="error"
            showIcon
            title="加载规则详情失败"
            description={
              detailQuery.error instanceof ApiError ? detailQuery.error.message : undefined
            }
          />
        ) : detail ? (
          <>
            <Descriptions column={2} size="small" bordered style={{ marginBottom: 16 }}>
              <Descriptions.Item label="规则ID">{detail.rule_id}</Descriptions.Item>
              <Descriptions.Item label="名称">{detail.name}</Descriptions.Item>
              <Descriptions.Item label="描述" span={2}>
                {detail.description || '-'}
              </Descriptions.Item>
              <Descriptions.Item label="攻击类型">
                <StatusTag value={detail.attack_type} map={ATTACK_TYPE_META} />
              </Descriptions.Item>
              <Descriptions.Item label="风险等级">
                <StatusTag value={detail.severity} map={RULE_SEVERITY_META} />
              </Descriptions.Item>
              <Descriptions.Item label="执行阶段">
                {formatCustomRulePhase(detail.phase)}
              </Descriptions.Item>
              <Descriptions.Item label="动作">
                <StatusTag value={detail.action} map={CUSTOM_RULE_ACTION_META} />
              </Descriptions.Item>
              <Descriptions.Item label="状态">
                <StatusTag value={detail.status} map={ENABLE_STATUS_META} />
              </Descriptions.Item>
              <Descriptions.Item label="作用范围">
                <StatusTag value={detail.scope_type} map={EXCEPTION_SCOPE_META} />
              </Descriptions.Item>
              <Descriptions.Item label="操作符" span={2}>
                {OPERATOR_LABEL_MAP[detail.operator] ?? detail.operator}
              </Descriptions.Item>
              <Descriptions.Item label="匹配内容" span={2}>
                <Typography.Text style={{ fontFamily: 'monospace', fontSize: 12 }}>
                  {detail.operator_value || '-'}
                </Typography.Text>
              </Descriptions.Item>
              <Descriptions.Item label="检测变量" span={2}>
                <Space wrap>
                  {(detail.target_variables ?? []).map((v) => (
                    <Tag key={v}>{formatCorazaVariableLabel(v)}</Tag>
                  ))}
                </Space>
              </Descriptions.Item>
              <Descriptions.Item label="标签" span={2}>
                <Space wrap>
                  {(detail.tags ?? []).length === 0 ? (
                    <Typography.Text type="secondary">无</Typography.Text>
                  ) : (
                    (detail.tags ?? []).map((t) => <Tag key={t}>{t}</Tag>)
                  )}
                </Space>
              </Descriptions.Item>
              <Descriptions.Item label="漏洞编号" span={2}>
                {(detail.cnnvd_ids ?? []).length + (detail.cve_ids ?? []).length === 0 ? (
                  <Typography.Text type="secondary">无</Typography.Text>
                ) : (
                  <Space wrap>
                    <VulnIdTags cnnvdIds={detail.cnnvd_ids} cveIds={detail.cve_ids} linkCnnvd />
                  </Space>
                )}
              </Descriptions.Item>
            </Descriptions>
            <Typography.Title level={5}>生成的 SecLang 规则</Typography.Title>
            <pre
              style={{
                background: '#f5f5f5',
                padding: 12,
                borderRadius: 6,
                fontSize: 12,
                fontFamily: 'monospace',
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-all',
              }}
            >
              {detail.generated_rule || '-'}
            </pre>
          </>
        ) : null}
      </Drawer>

      <CustomRuleGuideDrawer
        open={guideOpen}
        canManage={canManage}
        onClose={() => setGuideOpen(false)}
        onApplyExample={handleApplyExample}
      />
    </Card>
  )
}
