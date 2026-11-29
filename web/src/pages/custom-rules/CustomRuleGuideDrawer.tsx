import { Alert, Button, Card, Descriptions, Drawer, Space, Tabs, Tag, Typography } from 'antd'
import { BookOutlined, FormOutlined } from '@ant-design/icons'
import StatusTag from '../../components/StatusTag'
import { CORAZA_VARIABLE_LABELS, formatCorazaVariableLabel } from '../../utils/i18nLabels'
import { ATTACK_TYPE_META, CUSTOM_RULE_ACTION_META, RULE_SEVERITY_META } from '../../utils/stage4'
import { NO_VALUE_OPERATORS, OPERATOR_LABEL_MAP, RULE_ID_MAX, RULE_ID_MIN } from './constants'
import {
  REQUEST_RULE_EXAMPLES,
  RESPONSE_RULE_EXAMPLES,
  type CustomRuleExample,
} from './examples'
import {
  CUSTOM_RULE_VARIABLE_GROUPS,
  SELECTABLE_CUSTOM_RULE_VARIABLES,
  formatCustomRulePhase,
  getCustomRulePhaseBadge,
} from './phase'

const { Paragraph, Text, Title } = Typography

export interface CustomRuleGuideDrawerProps {
  open: boolean
  canManage: boolean
  onClose: () => void
  onApplyExample: (example: CustomRuleExample) => void
}

function ExampleCard({
  example,
  canManage,
  onApply,
}: {
  example: CustomRuleExample
  canManage: boolean
  onApply: (example: CustomRuleExample) => void
}) {
  const phaseBadge = getCustomRulePhaseBadge(example.phase)
  const isNoValueOp = NO_VALUE_OPERATORS.includes(example.operator)

  return (
    <Card
      size="small"
      title={
        <Space wrap size={6}>
          <Text strong>{example.title}</Text>
          <Tag color={phaseBadge.color}>{formatCustomRulePhase(example.phase)}</Tag>
          <StatusTag value={example.action} map={CUSTOM_RULE_ACTION_META} />
        </Space>
      }
      extra={
        canManage ? (
          <Button
            type="primary"
            ghost
            size="small"
            icon={<FormOutlined />}
            onClick={() => onApply(example)}
          >
            套用到新建规则
          </Button>
        ) : null
      }
    >
      <Paragraph type="secondary" style={{ marginBottom: 12, fontSize: 13 }}>
        {example.summary}
      </Paragraph>
      <Descriptions
        bordered
        size="small"
        column={2}
        styles={{
          label: { width: 140, minWidth: 140, whiteSpace: 'nowrap' },
          content: { wordBreak: 'break-word', overflowWrap: 'anywhere' },
        }}
      >
        <Descriptions.Item label="检测变量" span={2}>
          <Space wrap size={4}>
            {example.target_variables.map((v) => (
              <Tag key={v} color={example.direction === 'response' ? 'purple' : 'blue'}>
                {formatCorazaVariableLabel(v)}
                <Text type="secondary" style={{ marginLeft: 4, fontSize: 11 }}>
                  ({v})
                </Text>
              </Tag>
            ))}
          </Space>
        </Descriptions.Item>
        <Descriptions.Item label="操作符">
          {OPERATOR_LABEL_MAP[example.operator] ?? example.operator}{' '}
          <Text code>@{example.operator}</Text>
        </Descriptions.Item>
        <Descriptions.Item label="攻击类型 / 风险等级">
          <Space size={4} wrap>
            <StatusTag value={example.attack_type} map={ATTACK_TYPE_META} />
            <StatusTag value={example.severity} map={RULE_SEVERITY_META} />
          </Space>
        </Descriptions.Item>
        <Descriptions.Item label="匹配内容" span={2}>
          {isNoValueOp ? (
            <Text type="secondary">无需填写（内置检测引擎自动识别）</Text>
          ) : (
            <Text
              code
              copyable={{
                text: example.operator_value,
                tooltips: ['复制匹配内容', '已复制'],
              }}
              style={{ wordBreak: 'break-all' }}
            >
              {example.operator_value}
            </Text>
          )}
        </Descriptions.Item>
        <Descriptions.Item label="建议标签" span={2}>
          <Space wrap size={4}>
            {example.tags.map((tag) => (
              <Tag key={tag}>{tag}</Tag>
            ))}
          </Space>
        </Descriptions.Item>
      </Descriptions>
    </Card>
  )
}

function ReferenceTab() {
  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <div>
        <Title level={5} style={{ marginTop: 0, marginBottom: 8 }}>
          一、核心字段填写说明
        </Title>
        <Descriptions
          bordered
          column={1}
          size="small"
          styles={{
            label: { width: 184, minWidth: 184, whiteSpace: 'nowrap' },
            content: { wordBreak: 'break-word', overflowWrap: 'anywhere' },
          }}
        >
          <Descriptions.Item label="规则 ID">
            必填，范围 <Text code>{`${RULE_ID_MIN}-${RULE_ID_MAX}`}</Text>，全站唯一，创建后不可修改。
          </Descriptions.Item>
          <Descriptions.Item label="检测变量与执行阶段">
            系统根据所选检测变量自动推导生效阶段（阶段 1 请求头 / 阶段 2 请求体 / 阶段 3 响应头 / 阶段 4
            响应体），无需手动选择。同条规则中多个变量为「或」关系；
            <Text strong>请求变量与响应变量分属不同阶段，不可在同一条规则中混选</Text>。
          </Descriptions.Item>
          <Descriptions.Item label="子字段选择器（变量:名称）">
            集合类变量支持通过 <Text code>变量名:子字段</Text> 精确匹配单个头或参数，例如{' '}
            <Text code>REQUEST_HEADERS:User-Agent</Text>、
            <Text code>RESPONSE_HEADERS:Access-Control-Allow-Origin</Text>、
            <Text code>ARGS:id</Text>。子字段仅允许字母、数字及 <Text code>_ . -</Text>
            ；非集合变量（如 <Text code>REQUEST_URI</Text>、<Text code>RESPONSE_STATUS</Text>、
            <Text code>RESPONSE_BODY</Text>）不可追加选择器。
          </Descriptions.Item>
          <Descriptions.Item label="操作符与无值检测器">
            支持正则匹配（<Text code>@rx</Text>）、多关键词（<Text code>@pm</Text>）、包含（
            <Text code>@contains</Text>）、完全相等（<Text code>@streq</Text>）、数值比较（
            <Text code>@eq/@ge/@le</Text> 等）及 IP 匹配。其中 4 个内置检测器{' '}
            <Text code>detectSQLi</Text>（SQL 注入检测）、<Text code>detectXSS</Text>（跨站脚本检测）、
            <Text code>validateUrlEncoding</Text>（URL 编码校验）、<Text code>validateUtf8Encoding</Text>
            （UTF-8 编码校验）<Text strong>无需填写匹配内容</Text>。
          </Descriptions.Item>
          <Descriptions.Item label="处置动作">
            <Space orientation="vertical" size={4}>
              <span>
                <StatusTag value="LOG" map={CUSTOM_RULE_ACTION_META} /> 命中后仅记录审计事件，放行流量。
              </span>
              <span>
                <StatusTag value="OBSERVE" map={CUSTOM_RULE_ACTION_META} />{' '}
                命中后记录安全事件并放行，适合上线新规则前灰度观察误报（200 响应同样记录审计日志）。
              </span>
              <span>
                <StatusTag value="BLOCK" map={CUSTOM_RULE_ACTION_META} />{' '}
                命中后立即拦截并返回 <Text code>403</Text>；在响应头/响应体阶段触发阻断时，网关会返回 403
                且<Text strong>绝不泄露源站响应体</Text>。
              </span>
            </Space>
          </Descriptions.Item>
        </Descriptions>
      </div>

      <div>
        <Title level={5} style={{ marginTop: 0, marginBottom: 8 }}>
          二、检测变量四阶段速查（标 * 支持 :子字段）
        </Title>
        <Descriptions
          bordered
          column={1}
          size="small"
          styles={{
            label: { width: 184, minWidth: 184, whiteSpace: 'nowrap' },
            content: { wordBreak: 'break-word', overflowWrap: 'anywhere' },
          }}
        >
          {CUSTOM_RULE_VARIABLE_GROUPS.map((group) => (
            <Descriptions.Item key={group.key} label={group.label}>
              <Space wrap size={[4, 6]}>
                {group.variables.map((v) => {
                  const selectable = SELECTABLE_CUSTOM_RULE_VARIABLES.has(v)
                  return (
                    <Tag key={v} color={group.direction === 'response' ? 'purple' : 'blue'}>
                      {CORAZA_VARIABLE_LABELS[v] ?? v}
                      {selectable ? ' *' : ''}
                      <Text type="secondary" style={{ marginLeft: 4, fontSize: 11 }}>
                        ({v})
                      </Text>
                    </Tag>
                  )
                })}
              </Space>
            </Descriptions.Item>
          ))}
        </Descriptions>
      </div>

      <div>
        <Title level={5} style={{ marginTop: 0, marginBottom: 8 }}>
          三、响应包检测关键注意事项
        </Title>
        <Alert
          type="warning"
          showIcon
          title="配置响应检测规则前请了解以下网关运行时边界"
          description={
            <ul style={{ margin: '6px 0 0', paddingLeft: 18 }}>
              <li>
                <strong>默认已启用响应体检查</strong>：网关默认覆盖常见文本、HTML、JSON、XML、JavaScript（含{' '}
                <Text code>application/json</Text>、<Text code>application/problem+json</Text>、
                <Text code>text/html</Text>、<Text code>text/plain</Text> 等）响应内容。
              </li>
              <li>
                <strong>长度上限与流式保护</strong>：单次响应体最多检查前 <Text code>512KB</Text>
                （超限部分按部分检查策略放行，不中断下载）；<Text code>text/event-stream</Text>（SSE 流式推送）不会被缓冲阻塞。
              </li>
              <li>
                <strong>版本响应头已由网关默认剥离</strong>：网关默认在回程剥离 <Text code>Server</Text>、
                <Text code>X-Powered-By</Text> 等版本指纹头，响应头检测建议聚焦内部调试头（如{' '}
                <Text code>X-Debug-*</Text>）、安全头（如 <Text code>Access-Control-Allow-Origin</Text>）及业务自定义头。
              </li>
              <li>
                <strong>源站压缩处理</strong>：若后端源站返回 gzip/br 压缩后的响应体，明文正则将无法直接命中；请在对应站点配置中关闭回源压缩（去除回源{' '}
                <Text code>Accept-Encoding</Text>），由网关在检测完成后统一压缩下发。
              </li>
              <li>
                <strong>禁止混选请求与响应变量</strong>：请求侧（阶段 1/2）与响应侧（阶段 3/4）变量不可写在同一条规则内，请按检测目标拆分。
              </li>
              <li>
                <strong>发布生效</strong>：新建、修改或启用规则保存后不会立即下发网关，请前往「应用防护 → 配置发布」执行发布。
              </li>
            </ul>
          }
        />
      </div>
    </Space>
  )
}

export default function CustomRuleGuideDrawer({
  open,
  canManage,
  onClose,
  onApplyExample,
}: CustomRuleGuideDrawerProps) {
  return (
    <Drawer
      title={
        <Space align="center" size={8}>
          <BookOutlined style={{ color: '#1677ff' }} />
          <span>自定义规则填写说明</span>
        </Space>
      }
      open={open}
      onClose={onClose}
      size={800}
      destroyOnHidden
    >
      <Space orientation="vertical" size={16} style={{ width: '100%' }}>
        <Alert
          type="info"
          showIcon
          title="结构化填写自动生成 Coraza SecLang 规则，并按检测变量自动推导执行阶段（阶段 1~4）"
          description="可直接参考下方请求与响应检测案例，点击「套用到新建规则」即可一键填充表单并预览生成的 SecLang。规则保存并启用后，需前往「配置发布」下发至网关才会生效。"
        />
        <Tabs
          defaultActiveKey="request"
          items={[
            {
              key: 'request',
              label: `请求检测案例（${REQUEST_RULE_EXAMPLES.length}）`,
              children: (
                <Space orientation="vertical" size={12} style={{ width: '100%' }}>
                  {REQUEST_RULE_EXAMPLES.map((ex) => (
                    <ExampleCard
                      key={ex.id}
                      example={ex}
                      canManage={canManage}
                      onApply={onApplyExample}
                    />
                  ))}
                </Space>
              ),
            },
            {
              key: 'response',
              label: `响应检测案例（${RESPONSE_RULE_EXAMPLES.length}）`,
              children: (
                <Space orientation="vertical" size={12} style={{ width: '100%' }}>
                  {RESPONSE_RULE_EXAMPLES.map((ex) => (
                    <ExampleCard
                      key={ex.id}
                      example={ex}
                      canManage={canManage}
                      onApply={onApplyExample}
                    />
                  ))}
                </Space>
              ),
            },
            {
              key: 'reference',
              label: '字段与规则说明',
              children: <ReferenceTab />,
            },
          ]}
        />
      </Space>
    </Drawer>
  )
}
