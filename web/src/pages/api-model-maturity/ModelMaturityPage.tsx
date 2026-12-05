import { useQuery } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import { Button, Empty, Spin, Tooltip } from 'antd'
import {
  ArrowRightOutlined,
  CheckOutlined,
  InfoCircleOutlined,
  ReloadOutlined,
} from '@ant-design/icons'
import {
  apiMaturityApi,
  type ApiModelMaturityItem,
} from '../../api/apiSecurity'
import QueryErrorAlert from '../../components/QueryErrorAlert'
import { formatDateTime } from '../../utils/format'
import { MODEL_MATURITY_METRIC_LABELS } from '../../utils/i18nLabels'
import { MODEL_MATURITY_STAGE_META } from '../../utils/stage8'
import './model-maturity.css'

const MODEL_NAME_LABELS: Record<string, string> = {
  parameter: '参数模型',
  identity: '身份模型',
  access_env: '访问环境模型',
  access_object: '访问对象模型',
}

const MODEL_DRILLDOWN: Record<string, { path: string; label: string }> = {
  parameter: { path: '/api-parameters', label: '参数模型' },
  identity: { path: '/api-identity-profiles', label: '身份模型' },
  access_env: { path: '/api-access-profiles', label: '访问模型' },
  access_object: { path: '/api-access-profiles', label: '访问模型' },
}

interface ModelMaturityGuide {
  signalOnly?: boolean
  confirmRule: string
  enforceRule: string
}

const MODEL_GUIDES: Record<string, ModelMaturityGuide> = {
  parameter: {
    confirmRule: '在参数模型页人工采纳推荐约束，或编辑保存确认约束',
    enforceRule:
      '对应接口版本确认冻结为正式版（FORMAL）并含请求侧必填或确认约束，再执行配置发布下发网关',
  },
  identity: {
    signalOnly: true,
    confirmRule: '近 24 小时带身份指纹事件占比 ≥ 50%（自动达标）',
    enforceRule:
      '仅产出身份信号，最高至「已确认」；开启 API 动态防护并完成配置发布后随统一决策生效',
  },
  access_env: {
    signalOnly: true,
    confirmRule: '行为画像覆盖端点比例 ≥ 45% 且含时段分布（自动达标）',
    enforceRule:
      '仅产出环境异常信号，最高至「已确认」；开启 API 动态防护并完成配置发布后随统一决策生效',
  },
  access_object: {
    signalOnly: true,
    confirmRule: '对象模型覆盖端点比例 ≥ 45%（自动达标）',
    enforceRule:
      '仅产出对象访问信号，最高至「已确认」；开启 API 动态防护并完成配置发布后随统一决策生效',
  },
}

const SIGNAL_ONLY_ENFORCE_TIP =
  '该模型仅产出行为或身份信号，不单独阻断，成熟度最高至「已确认」'

const MODEL_ORDER = ['parameter', 'identity', 'access_env', 'access_object']
const MODEL_STAGES = [
  'LEARNING',
  'CANDIDATE',
  'CONFIRMED',
  'ENFORCING',
] as const
const MODEL_PRIMARY_METRIC: Record<string, string> = {
  parameter: 'enforced_formal_constraints',
  identity: 'identity_coverage_24h',
  access_env: 'endpoint_coverage',
  access_object: 'object_endpoint_coverage',
}

const numberFormatter = new Intl.NumberFormat('zh-CN', {
  maximumFractionDigits: 4,
})
const percentFormatter = new Intl.NumberFormat('zh-CN', {
  style: 'percent',
  maximumFractionDigits: 2,
})

function formatMetricValue(key: string, value: number) {
  const isCoverage =
    key === 'coverage' ||
    key.endsWith('_coverage') ||
    key.endsWith('_coverage_24h')
  return isCoverage
    ? percentFormatter.format(value)
    : numberFormatter.format(value)
}

function ModelMaturityCard({ model }: { model: ApiModelMaturityItem }) {
  const navigate = useNavigate()
  const name = model.name || MODEL_NAME_LABELS[model.key] || model.key
  const drill = MODEL_DRILLDOWN[model.key]
  const guide = MODEL_GUIDES[model.key]
  const metrics = Object.entries(model.metrics ?? {})
  const primaryMetric =
    metrics.find(([key]) => key === MODEL_PRIMARY_METRIC[model.key]) ??
    metrics[0]
  const secondaryMetrics = primaryMetric
    ? metrics.filter(([key]) => key !== primaryMetric[0])
    : []
  const currentStageIndex = MODEL_STAGES.indexOf(model.stage)

  return (
    <article
      className="model-maturity-card"
      data-stage={model.stage}
      aria-label={name}
    >
      <div className="model-maturity-card-header">
        <h2>{name}</h2>
        {drill ? (
          <Button
            type="link"
            size="small"
            icon={<ArrowRightOutlined />}
            iconPlacement="end"
            aria-label={`查看${drill.label}`}
            onClick={() => navigate(drill.path)}
          >
            查看{drill.label}
          </Button>
        ) : null}
      </div>

      <div className="model-maturity-stage-badge">
        <span className="model-maturity-stage-dot" aria-hidden="true" />
        {MODEL_MATURITY_STAGE_META[model.stage]?.label ?? model.stage}
      </div>

      <ol className="model-maturity-lifecycle" aria-label={`${name}成熟度阶段`}>
        {MODEL_STAGES.map((stage, index) => {
          const isSignalOnlyEnforce =
            Boolean(guide?.signalOnly) &&
            stage === 'ENFORCING' &&
            model.stage !== 'ENFORCING'
          const state =
            index < currentStageIndex
              ? 'is-complete'
              : index === currentStageIndex
                ? 'is-current'
                : isSignalOnlyEnforce
                  ? 'is-na'
                  : ''
          const stageLabel = MODEL_MATURITY_STAGE_META[stage].label
          return (
            <li
              className={state}
              key={stage}
              aria-current={index === currentStageIndex ? 'step' : undefined}
            >
              <span className="model-maturity-step-marker" aria-hidden="true">
                {index < currentStageIndex ? <CheckOutlined /> : null}
              </span>
              {isSignalOnlyEnforce ? (
                <Tooltip title={SIGNAL_ONLY_ENFORCE_TIP}>
                  <span className="model-maturity-step-na-label">
                    {stageLabel}
                  </span>
                </Tooltip>
              ) : (
                <span>{stageLabel}</span>
              )}
            </li>
          )
        })}
      </ol>

      <div className="model-maturity-metrics">
        {primaryMetric ? (
          <>
            <div className="model-maturity-primary-metric">
              <span>
                {MODEL_MATURITY_METRIC_LABELS[primaryMetric[0]] ??
                  primaryMetric[0]}
              </span>
              <strong>
                {formatMetricValue(primaryMetric[0], primaryMetric[1])}
              </strong>
            </div>
            {secondaryMetrics.length ? (
              <dl className="model-maturity-secondary-metrics">
                {secondaryMetrics.map(([key, value]) => (
                  <div key={key}>
                    <dt>{MODEL_MATURITY_METRIC_LABELS[key] ?? key}</dt>
                    <dd>{formatMetricValue(key, value)}</dd>
                  </div>
                ))}
              </dl>
            ) : null}
          </>
        ) : (
          <p className="model-maturity-no-metrics">暂无指标数据</p>
        )}
      </div>

      <div className="model-maturity-footer">
        <p className="model-maturity-summary">{model.summary || '暂无摘要'}</p>
        {guide ? (
          <dl className="model-maturity-rules">
            <div>
              <dt>确认条件</dt>
              <dd>{guide.confirmRule}</dd>
            </div>
            <div>
              <dt>生效方式</dt>
              <dd>{guide.enforceRule}</dd>
            </div>
          </dl>
        ) : null}
      </div>
    </article>
  )
}

function ModelMaturityGuideSection() {
  const navigate = useNavigate()

  return (
    <section
      className="model-maturity-guide-panel"
      aria-label="确认条件与生效流程"
    >
      <div className="model-maturity-guide-block">
        <div className="model-maturity-guide-head">
          <h2>参数微模型如何确认并生效</h2>
          <span className="model-maturity-guide-tag">支持进入「已生效」</span>
        </div>
        <ol className="model-maturity-guide-steps">
          <li>
            <strong>学习样本并生成版本</strong>
            <p>
              在学习中心运行学习任务（单端点有效样本 ≥ 100
              且含参数观测时自动产出推荐约束），或在 API
              模型版本中创建候选版本。
            </p>
            <div className="model-maturity-guide-actions">
              <Button
                type="link"
                size="small"
                onClick={() => navigate('/api-learning')}
              >
                前往学习中心
              </Button>
              <Button
                type="link"
                size="small"
                onClick={() => navigate('/api-models')}
              >
                前往模型版本
              </Button>
            </div>
          </li>
          <li>
            <strong>人工确认约束（进入「已确认」）</strong>
            <p>
              采纳推荐约束，或手工编辑保存确认约束（长度、值域、枚举）及必填项。
            </p>
            <div className="model-maturity-guide-actions">
              <Button
                type="link"
                size="small"
                onClick={() => navigate('/api-parameters')}
              >
                前往参数模型
              </Button>
            </div>
          </li>
          <li>
            <strong>冻结为正式版（卡片亮起「已生效」）</strong>
            <p>
              将对应接口版本确认冻结为 <code>FORMAL</code>
              ；最新正式版存在请求侧必填或确认约束时，已下发生效约束 &gt;
              0，状态进入「已生效」。
            </p>
          </li>
          <li>
            <strong>配置发布下发网关（真实流量生效）</strong>
            <p>
              卡片进入「已生效」表示已具备可下发约束，需执行一次配置发布推送至网关；
              <code>OBSERVE</code> 模式仅记录告警，<code>PROTECT</code>{' '}
              模式按确认约束执行阻断。
            </p>
            <div className="model-maturity-guide-actions">
              <Button
                type="link"
                size="small"
                onClick={() => navigate('/config-publish')}
              >
                前往配置发布
              </Button>
            </div>
          </li>
        </ol>
      </div>

      <div className="model-maturity-guide-block">
        <div className="model-maturity-guide-head">
          <h2>身份与访问微模型为何最高至「已确认」</h2>
          <span className="model-maturity-guide-tag is-signal">
            仅产出信号 · 不单独阻断
          </span>
        </div>
        <ul className="model-maturity-guide-notes">
          <li>
            <strong>覆盖率达标即自动确认，无需人工点击</strong>
            <p>
              身份微模型按近 24 小时带身份指纹事件占比 ≥ 50%
              自动确认；访问环境维度需端点行为画像覆盖率 ≥ 45%
              且含时段分布；访问对象维度需对象模型端点覆盖率 ≥ 45%。
            </p>
          </li>
          <li>
            <strong>作为坐标系与风险证据源，第 4 步不会点亮</strong>
            <p>
              这三个模型不直接靠单模型定案拦截，因此状态机最高停在「已确认」，用以衡量身份指纹、访问基线与对象画像的完整度。
            </p>
          </li>
          <li>
            <strong>在网关上的实际生效方式</strong>
            <p>
              开启 API
              动态防护并完成配置发布后，网关检测器会持续产出身份、环境异常（跨
              IP、高并发、异常时段、UA
              突变）及对象访问信号，由统一决策引擎与风险策略按防护模式记录告警或触发处置。
            </p>
          </li>
        </ul>
      </div>
    </section>
  )
}

export default function ModelMaturityPage() {
  const navigate = useNavigate()
  const query = useQuery({
    queryKey: ['api-model-maturity'],
    queryFn: () => apiMaturityApi.get(),
    refetchInterval: 30_000,
  })

  const models = [...(query.data?.models ?? [])].sort(
    (a, b) => MODEL_ORDER.indexOf(a.key) - MODEL_ORDER.indexOf(b.key),
  )

  return (
    <div className="model-maturity-page">
      <header className="model-maturity-header">
        <div>
          <h1>模型成熟度</h1>
          <p>跟踪参数、身份、环境与对象模型的学习进展和生效情况</p>
        </div>
        <div className="model-maturity-refresh">
          <div className="model-maturity-refresh-meta">
            <span className="model-maturity-auto-refresh">
              <span aria-hidden="true" />每 30 秒自动刷新
            </span>
            {query.data?.generated_at ? (
              <time dateTime={query.data.generated_at}>
                更新于 {formatDateTime(query.data.generated_at)}
              </time>
            ) : null}
          </div>
          <Button
            icon={<ReloadOutlined />}
            onClick={() => void query.refetch()}
            loading={query.isFetching}
          >
            刷新
          </Button>
        </div>
      </header>

      <QueryErrorAlert error={query.error} />
      <Spin spinning={query.isLoading}>
        <div className="model-maturity-content">
          {models.length ? (
            <>
              <section
                className="model-maturity-overview"
                aria-label="成熟度阶段统计"
              >
                <div className="model-maturity-total">
                  <span>模型总数</span>
                  <strong>{models.length}</strong>
                </div>
                <dl className="model-maturity-stage-counts">
                  {MODEL_STAGES.map((stage) => (
                    <div key={stage} data-stage={stage}>
                      <dt>
                        <span
                          className="model-maturity-stage-dot"
                          aria-hidden="true"
                        />
                        {MODEL_MATURITY_STAGE_META[stage].label}
                      </dt>
                      <dd>
                        {models.filter((model) => model.stage === stage).length}
                      </dd>
                    </div>
                  ))}
                </dl>
              </section>
              <div className="model-maturity-notice" role="note">
                <InfoCircleOutlined aria-hidden="true" />
                <p>
                  本页由运行时表计数实时推导：仅<strong>参数微模型</strong>
                  支持进入「已生效」；身份与访问微模型仅产出信号，最高至「已确认」，开启
                  API 动态防护并完成配置发布后随统一决策生效。
                </p>
                <Button
                  type="link"
                  size="small"
                  icon={<ArrowRightOutlined />}
                  iconPlacement="end"
                  onClick={() => navigate('/config-publish')}
                >
                  前往配置发布
                </Button>
              </div>
              <div className="model-maturity-grid">
                {models.map((model) => (
                  <ModelMaturityCard model={model} key={model.key} />
                ))}
              </div>
              <ModelMaturityGuideSection />
            </>
          ) : (
            !query.isLoading &&
            !query.error && <Empty description="暂无模型成熟度数据" />
          )}
        </div>
      </Spin>
    </div>
  )
}
