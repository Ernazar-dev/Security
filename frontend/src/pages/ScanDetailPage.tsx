import { useState, useEffect, useCallback } from 'react'
import { useParams, useNavigate, Link } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  ArrowLeft, Loader, ChevronRight, ChevronDown, Code, Zap, Bug,
  CheckCircle, FileText, AlertTriangle, Globe, Download,
  ExternalLink, GitBranch, Trello, Wifi, WifiOff,
} from 'lucide-react'
import { PieChart, Pie, Cell, Tooltip, ResponsiveContainer } from 'recharts'
import { scansApi, reportsApi, integrationsApi, type Vulnerability, type Severity, type ScanStatus } from '../api/client'
import { useWebSocket, useScanProgress } from '../hooks/useWebSocket'


function confidenceBadge(rawEvidence: any) {
  if (!rawEvidence) return null
  const level = rawEvidence.confidenceLevel as string | undefined
  const score = rawEvidence.confidence as number | undefined
  if (!level || !score) return null
  const colors: Record<string, string> = {
    CONFIRMED: '#00c853', HIGH: '#ffab00', MEDIUM: '#ff6d00', LOW: '#9e9e9e', INVESTIGATE: '#7c4dff',
  }
  return { level, score, color: colors[level] ?? 'var(--text3)' }
}

function severityColor(s: Severity) {
  return ({ critical: 'var(--crit)', high: 'var(--high)', medium: 'var(--med)', low: 'var(--low)', info: 'var(--info)' } as any)[s] ?? 'var(--text2)'
}

function SeverityCounts({ counts }: { counts?: Record<Severity, number> }) {
  if (!counts) return null
  const order: Severity[] = ['critical', 'high', 'medium', 'low', 'info']
  return (
    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
      {order.filter(k => counts[k] > 0).map(k => (
        <div key={k} style={{
          padding: '3px 10px', borderRadius: 4, fontSize: 12, fontFamily: 'var(--mono)',
          background: `color-mix(in srgb, ${severityColor(k)} 10%, transparent)`,
          border: `1px solid color-mix(in srgb, ${severityColor(k)} 25%, transparent)`,
          color: severityColor(k),
        }}>
          {counts[k]} {k}
        </div>
      ))}
    </div>
  )
}

const SEV_COLORS: Record<string, string> = {
  critical: '#ff1744', high: '#ff5252', medium: '#ff9100', low: '#ffd740', info: '#00d4ff',
}

function SeverityChart({ counts }: { counts?: Record<string, number> }) {
  if (!counts) return null
  const data = Object.entries(counts).filter(([, v]) => v > 0).map(([name, value]) => ({ name, value }))
  if (!data.length) return null
  return (
    <ResponsiveContainer width="100%" height={80}>
      <PieChart>
        <Pie data={data} cx="50%" cy="50%" innerRadius={24} outerRadius={36} dataKey="value" paddingAngle={2}>
          {data.map(e => <Cell key={e.name} fill={SEV_COLORS[e.name] ?? '#888'} />)}
        </Pie>
        <Tooltip contentStyle={{ background: 'var(--bg2)', border: '1px solid var(--border)', borderRadius: 6, fontSize: 11 }} />
      </PieChart>
    </ResponsiveContainer>
  )
}

function RiskGauge({ score }: { score?: number }) {
  if (score === undefined) return null
  const color = score >= 70 ? 'var(--crit)' : score >= 40 ? 'var(--med)' : 'var(--green)'
  return (
    <div style={{ textAlign: 'center' }}>
      <div style={{ fontSize: 38, fontWeight: 700, fontFamily: 'var(--mono)', color, lineHeight: 1 }}>{score}</div>
      <div style={{ fontSize: 10, color: 'var(--text3)', marginTop: 4, letterSpacing: '.06em' }}>RISK BALL</div>
      <div style={{ marginTop: 8, height: 4, background: 'var(--bg3)', borderRadius: 2 }}>
        <div style={{ width: `${score}%`, height: '100%', background: color, borderRadius: 2 }} />
      </div>
    </div>
  )
}

// ─── Export tugmasi ────────────────────────────────────────────────────────────

function ExportButton({ vulnId, type }: { vulnId: string; type: 'jira' | 'github' }) {
  const [state, setState] = useState<'idle' | 'loading' | 'done' | 'error'>('idle')
  const [result, setResult] = useState<{ url: string; label: string } | null>(null)
  const [alreadyDone, setAlreadyDone] = useState(false)

  const handleExport = async () => {
    if (state === 'loading') return
    setState('loading')
    try {
      if (type === 'jira') {
        const { data } = await integrationsApi.exportToJira(vulnId)
        if ((data as any).alreadyExported) {
          setAlreadyDone(true)
          setResult({ url: (data as any).issueUrl, label: (data as any).issueKey })
        } else {
          setResult({ url: data.issueUrl, label: data.issueKey })
        }
      } else {
        const { data } = await integrationsApi.exportToGithub(vulnId)
        if ((data as any).alreadyExported) {
          setAlreadyDone(true)
          setResult({ url: (data as any).issueUrl, label: `#${(data as any).issueNumber}` })
        } else {
          setResult({ url: data.issueUrl, label: `#${data.issueNumber}` })
        }
      }
      setState('done')
    } catch {
      setState('error')
      setTimeout(() => setState('idle'), 3000)
    }
  }

  if (state === 'done' && result) {
    return (
      <a href={result.url} target="_blank" rel="noopener noreferrer"
        style={{ display: 'inline-flex', alignItems: 'center', gap: 4, fontSize: 11, color: 'var(--green)', textDecoration: 'none' }}>
        <CheckCircle size={11} />
        {alreadyDone ? 'Allaqachon' : 'Yaratildi'}: {result.label}
        <ExternalLink size={10} />
      </a>
    )
  }

  return (
    <button
      className="btn btn-ghost"
      style={{ fontSize: 11, padding: '4px 10px', opacity: state === 'loading' ? 0.6 : 1 }}
      onClick={handleExport}
      disabled={state === 'loading'}
    >
      {state === 'loading' ? <Loader size={10} className="spin" /> :
       type === 'jira' ? <Trello size={11} /> : <GitBranch size={11} />}
      {state === 'error' ? 'Xato' : type === 'jira' ? 'Jira' : 'GitHub'}
    </button>
  )
}

// ─── Zaiflik qatori ───────────────────────────────────────────────────────────

function VulnRow({ vuln, scanId, selected, onSelect, hasJira, hasGithub }: {
  vuln: Vulnerability; scanId: string; selected: boolean; onSelect: () => void
  hasJira: boolean; hasGithub: boolean
}) {
  const { data: detail } = useQuery({
    queryKey: ['vuln', vuln.id],
    queryFn: () => scansApi.vulnerability(scanId, vuln.id).then(r => r.data),
    enabled: selected,
  })
  const v = detail ?? vuln
  const a = v.analysis

  return (
    <div style={{ border: '1px solid var(--border)', borderRadius: 'var(--r)', overflow: 'hidden', borderColor: selected ? 'var(--border2)' : 'var(--border)' }}>
      <div onClick={onSelect} style={{ display: 'grid', gridTemplateColumns: '86px 1fr auto', gap: 12, padding: '11px 14px', cursor: 'pointer', background: selected ? 'var(--bg2)' : 'transparent', alignItems: 'center' }}>
        <span className={`badge badge-${vuln.severity}`}>{vuln.severity}</span>
        <div>
          <div style={{ fontSize: 13, fontWeight: 500, display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            {vuln.title}
            {(() => {
              const cb = confidenceBadge(vuln.raw_evidence)
              if (!cb) return null
              return (
                <span style={{ fontSize: 10, fontWeight: 700, padding: '1px 6px', borderRadius: 3, background: cb.color + '18', color: cb.color, border: `1px solid ${cb.color}40` }}>
                  {cb.level} {Math.round(cb.score * 100)}%
                </span>
              )
            })()}
          </div>
          <div style={{ fontSize: 11, color: 'var(--text3)', marginTop: 2, fontFamily: 'var(--mono)', display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            {vuln.type.startsWith('nuclei-') && (
              <span style={{ fontSize: 9, fontWeight: 700, padding: '1px 5px', borderRadius: 3,
                background: 'rgba(0,212,100,.12)', color: '#00D464',
                border: '1px solid rgba(0,212,100,.3)', letterSpacing: '.04em' }}>
                NUCLEI
              </span>
            )}
            <span>{vuln.type.replace('nuclei-','')}</span>
            {vuln.cwe_id ? <span>· {vuln.cwe_id}</span> : null}
            {vuln.cvss_score ? <span>· CVSS {vuln.cvss_score}</span> : null}
          </div>
        </div>
        {selected ? <ChevronDown size={14} color="var(--text3)" /> : <ChevronRight size={14} color="var(--text3)" />}
      </div>

      {selected && (
        <div style={{ padding: '0 14px 14px', borderTop: '1px solid var(--border)', display: 'flex', flexDirection: 'column', gap: 14 }}>
          {/* Export tugmalari */}
          {(hasJira || hasGithub) && (
            <div style={{ paddingTop: 10, display: 'flex', alignItems: 'center', gap: 8 }}>
              <span style={{ fontSize: 11, color: 'var(--text3)' }}>Eksport:</span>
              {hasJira && <ExportButton vulnId={vuln.id} type="jira" />}
              {hasGithub && <ExportButton vulnId={vuln.id} type="github" />}
            </div>
          )}

          {!a ? (
            <div style={{ paddingTop: hasJira || hasGithub ? 0 : 14, display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: 'var(--text3)', fontSize: 13 }}>
                <Loader size={13} className="spin" /> AI tahlil yuklanmoqda...
              </div>
              {v.raw_evidence && Object.keys(v.raw_evidence).length > 0 && (
                <div style={{ background: 'var(--bg2)', borderRadius: 'var(--r)', padding: '10px 12px', border: '1px solid var(--border)' }}>
                  <div style={{ fontSize: 10, fontWeight: 600, letterSpacing: '.06em', textTransform: 'uppercase', color: 'var(--text3)', marginBottom: 8 }}>
                    Topilgan dalillar
                  </div>
                  <pre style={{ fontSize: 11, fontFamily: 'var(--mono)', color: 'var(--text2)', whiteSpace: 'pre-wrap', wordBreak: 'break-all', margin: 0, maxHeight: 200, overflowY: 'auto' }}>
                    {JSON.stringify(v.raw_evidence, null, 2).slice(0, 1000)}
                  </pre>
                </div>
              )}
            </div>
          ) : (
            <>
              {a.explanation && (
                <div style={{ paddingTop: hasJira || hasGithub ? 0 : 10 }}>
                  <div style={{ fontSize: 10, fontWeight: 600, letterSpacing: '.06em', textTransform: 'uppercase', color: 'var(--text3)', marginBottom: 6 }}>
                    Tushuntirish
                  </div>
                  <p style={{ fontSize: 13, lineHeight: 1.7, color: 'var(--text2)' }}>{a.explanation}</p>
                </div>
              )}
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                {a.root_cause && (
                  <div style={{ padding: '11px 13px', background: 'var(--bg2)', border: '1px solid var(--border)', borderRadius: 'var(--r)' }}>
                    <div style={{ fontSize: 10, fontWeight: 600, letterSpacing: '.06em', textTransform: 'uppercase', color: 'var(--text3)', marginBottom: 5, display: 'flex', alignItems: 'center', gap: 4 }}>
                      <Bug size={10} /> Asosiy sabab
                    </div>
                    <p style={{ fontSize: 12, lineHeight: 1.6, color: 'var(--text2)' }}>{a.root_cause}</p>
                  </div>
                )}
                {a.real_world_impact && (
                  <div style={{ padding: '11px 13px', background: 'rgba(255,82,82,.04)', border: '1px solid rgba(255,82,82,.12)', borderRadius: 'var(--r)' }}>
                    <div style={{ fontSize: 10, fontWeight: 600, letterSpacing: '.06em', textTransform: 'uppercase', color: 'var(--red)', marginBottom: 5, display: 'flex', alignItems: 'center', gap: 4 }}>
                      <AlertTriangle size={10} /> Haqiqiy xavf
                    </div>
                    <p style={{ fontSize: 12, lineHeight: 1.6, color: 'var(--text2)' }}>{a.real_world_impact}</p>
                  </div>
                )}
              </div>
              {a.remediation_plan && (
                <div style={{ padding: '11px 13px', background: 'rgba(0,230,118,.04)', border: '1px solid rgba(0,230,118,.12)', borderRadius: 'var(--r)' }}>
                  <div style={{ fontSize: 10, fontWeight: 600, letterSpacing: '.06em', textTransform: 'uppercase', color: 'var(--green)', marginBottom: 5, display: 'flex', alignItems: 'center', gap: 4 }}>
                    <Zap size={10} /> Tuzatish yo'li
                  </div>
                  <p style={{ fontSize: 12, lineHeight: 1.6, color: 'var(--text2)' }}>{a.remediation_plan}</p>
                </div>
              )}
              {a.code_fix && (
                <div>
                  <div style={{ fontSize: 10, fontWeight: 600, letterSpacing: '.06em', textTransform: 'uppercase', color: 'var(--text3)', marginBottom: 7, display: 'flex', alignItems: 'center', gap: 4 }}>
                    <Code size={10} /> Kod tuzatishi — {a.code_fix.language}
                  </div>
                  <div style={{ borderRadius: 'var(--r)', overflow: 'hidden', border: '1px solid var(--border)' }}>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr' }}>
                      <div style={{ padding: '10px 12px', background: 'rgba(255,82,82,.06)', borderRight: '1px solid var(--border)' }}>
                        <div style={{ color: 'var(--text3)', marginBottom: 4, fontSize: 10 }}>Muammo</div>
                        <pre style={{ color: 'var(--red)', whiteSpace: 'pre-wrap', wordBreak: 'break-all', fontSize: 11, fontFamily: 'var(--mono)' }}>{a.code_fix.before}</pre>
                      </div>
                      <div style={{ padding: '10px 12px', background: 'rgba(0,230,118,.06)' }}>
                        <div style={{ color: 'var(--text3)', marginBottom: 4, fontSize: 10 }}>Yechim</div>
                        <pre style={{ color: 'var(--green)', whiteSpace: 'pre-wrap', wordBreak: 'break-all', fontSize: 11, fontFamily: 'var(--mono)' }}>{a.code_fix.after}</pre>
                      </div>
                    </div>
                    {a.code_fix.explanation && (
                      <div style={{ padding: '7px 11px', background: 'var(--bg2)', borderTop: '1px solid var(--border)' }}>
                        <p style={{ fontSize: 11, color: 'var(--text2)', lineHeight: 1.6 }}>{a.code_fix.explanation}</p>
                      </div>
                    )}
                  </div>
                </div>
              )}
              {a.confidence !== undefined && (
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 11, color: 'var(--text3)' }}>
                  <span>AI ishonch: {Math.round(a.confidence * 100)}%</span>
                  {(a.tokens_used ?? 0) > 0 && <span>· {(a.tokens_used ?? 0).toLocaleString()} token</span>}
                  <span>· {a.model_used}</span>
                </div>
              )}
            </>
          )}
        </div>
      )}
    </div>
  )
}

// ─── Asosiy sahifa ────────────────────────────────────────────────────────────

export default function ScanDetailPage() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const [selectedVuln, setSelectedVuln] = useState<string | null>(null)
  const [severityFilter, setSeverityFilter] = useState<Severity | ''>('')
  const [liveProgress, setLiveProgress] = useState<{ status: string; progress: number; phase?: string } | null>(null)
  const [newVulnAlert, setNewVulnAlert] = useState<string | null>(null)

  const { data: scan, isLoading } = useQuery({
    queryKey: ['scan', id],
    queryFn: () => scansApi.get(id!).then(r => r.data),
    enabled: !!id, refetchInterval: false,
  })

  const { data: vulnData } = useQuery({
    queryKey: ['vulns', id, severityFilter],
    queryFn: () => scansApi.vulnerabilities(id!, severityFilter || undefined).then(r => r.data),
    enabled: !!id && (scan?.status === 'done' || scan?.status === 'analyzing'),
  })

  const { data: report } = useQuery({
    queryKey: ['report', id],
    queryFn: () => reportsApi.get(id!).then(r => r.data).catch(() => null),
    enabled: !!id && scan?.status === 'done',
    retry: false,
  })

  // Integratsiyalar mavjudligini tekshirish
  const { data: integrations } = useQuery({
    queryKey: ['integrations'],
    queryFn: () => integrationsApi.list().then(r => r.data),
    staleTime: 5 * 60_000,
  })
  const hasJira   = integrations?.integrations.some(i => i.type === 'jira' && i.is_active) ?? false
  const hasGithub = integrations?.integrations.some(i => i.type === 'github' && i.is_active) ?? false

  // WebSocket — real-time progress
  const onScanProgress = useCallback((event: any) => {
    if (event.scanId !== id) return
    setLiveProgress({ status: event.status, progress: event.progress, phase: event.phase })
    qc.setQueryData(['scan', id], (old: any) => old ? { ...old, status: event.status, progress: event.progress } : old)
  }, [id, qc])

  const onScanDone = useCallback((event: any) => {
    if (event.scanId !== id) return
    setLiveProgress(null)
    qc.invalidateQueries({ queryKey: ['scan', id] })
    qc.invalidateQueries({ queryKey: ['vulns', id] })
    qc.invalidateQueries({ queryKey: ['report', id] })
    qc.invalidateQueries({ queryKey: ['scans'] })
  }, [id, qc])

  const onVulnFound = useCallback((event: any) => {
    if (event.scanId !== id) return
    setNewVulnAlert(`${event.severity.toUpperCase()}: ${event.title}`)
    setTimeout(() => setNewVulnAlert(null), 5000)
  }, [id])

  const { connected, subscribeScan } = useWebSocket({
    onScanProgress, onScanDone, onVulnFound,
  })

  useEffect(() => {
    if (id && connected) subscribeScan(id)
  }, [id, connected, subscribeScan])

  // SSE fallback — WebSocket ulanmasa yoki scan aktiv bo'lsa
  const isActive = !['done', 'failed'].includes(scan?.status ?? '')
  useScanProgress(id ?? '', isActive && !connected, (data) => {
    setLiveProgress(data)
    qc.setQueryData(['scan', id], (old: any) => old ? { ...old, ...data } : old)
    if (data.status === 'done' || data.status === 'failed') {
      qc.invalidateQueries({ queryKey: ['scan', id] })
      qc.invalidateQueries({ queryKey: ['vulns', id] })
      qc.invalidateQueries({ queryKey: ['report', id] })
    }
  })

  const exportVulns = (format: 'json' | 'csv') => {
    if (!vulns.length) return
    if (format === 'json') {
      const blob = new Blob([JSON.stringify(vulns, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const el = document.createElement('a'); el.href = url; el.download = `vulns-${id?.slice(0,8)}.json`; el.click()
      URL.revokeObjectURL(url)
    } else {
      const headers = ['title', 'severity', 'type', 'cwe_id', 'cvss_score']
      const rows = vulns.map(v => headers.map(h => String((v as any)[h] ?? '')))
      const csv = [headers, ...rows].map(r => r.map(c => `"${c}"`).join(',')).join('\n')
      const blob = new Blob([csv], { type: 'text/csv' })
      const url = URL.createObjectURL(blob)
      const el = document.createElement('a'); el.href = url; el.download = `vulns-${id?.slice(0,8)}.csv`; el.click()
      URL.revokeObjectURL(url)
    }
  }

  if (isLoading || !scan) {
    return (
      <div style={{ padding: 40, display: 'flex', alignItems: 'center', gap: 10, color: 'var(--text3)' }}>
        <Loader size={16} className="spin" /> Yuklanmoqda...
      </div>
    )
  }

  const vulns        = vulnData?.vulnerabilities ?? []
  const currentStatus = liveProgress?.status ?? scan.status
  const currentProgress = liveProgress?.progress ?? scan.progress
  const phaseLabels: Record<string, string> = {
    queued: 'Navbatda', discovering: 'Sahifalar skanlanmoqda', interacting: 'Formalar sinab ko\'rilmoqda',
    scanning: 'Zaifliklar izlanmoqda', analyzing: 'AI tahlil qilinmoqda', reporting: 'Hisobot tayyorlanmoqda',
    done: 'Skan tugadi', failed: 'Xato yuz berdi',
  }

  return (
    <div style={{ padding: '26px 28px' }}>

      {/* Header */}
      <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10, marginBottom: 20 }}>
        <button className="btn btn-ghost" style={{ padding: '6px 10px', marginTop: 2 }} onClick={() => navigate('/dashboard')}>
          <ArrowLeft size={14} />
        </button>
        <div style={{ flex: 1, minWidth: 0 }}>
          <h1 style={{ fontSize: 16, fontWeight: 700, fontFamily: 'var(--mono)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', marginBottom: 4 }}>
            {scan.target_url ?? scan.target_repo}
          </h1>
          <div style={{ display: 'flex', alignItems: 'center', gap: 14, fontSize: 12, color: 'var(--text3)', flexWrap: 'wrap' }}>
            <span className={`status-dot status-${currentStatus}`}>{phaseLabels[currentStatus] ?? currentStatus}</span>
            <span>Boshlangan: {new Date(scan.created_at).toLocaleString('uz-UZ')}</span>
            {scan.completed_at && <span>· Tugagan: {new Date(scan.completed_at).toLocaleString('uz-UZ')}</span>}
          </div>
        </div>
        {/* WebSocket holat indikatori */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 4, fontSize: 11, color: connected ? 'var(--green)' : 'var(--text3)' }}>
          {connected ? <Wifi size={12} /> : <WifiOff size={12} />}
          {connected ? 'Real-time' : 'Polling'}
        </div>
      </div>

      {/* Yangi zaiflik alert */}
      {newVulnAlert && (
        <div style={{
          padding: '10px 14px', background: 'rgba(255,23,68,.08)', border: '1px solid rgba(255,23,68,.25)',
          borderRadius: 'var(--r)', marginBottom: 12, fontSize: 12, color: 'var(--crit)',
          display: 'flex', alignItems: 'center', gap: 8,
        }}>
          <AlertTriangle size={13} />
          Yangi zaiflik topildi: {newVulnAlert}
        </div>
      )}

      {/* Aktiv scan progress */}
      {isActive && (
        <div style={{ background: 'var(--bg2)', border: '1px solid var(--border)', borderRadius: 'var(--r)', padding: '14px 16px', marginBottom: 16 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <Loader size={14} className="spin" color="var(--accent)" />
              <span style={{ fontSize: 13, fontWeight: 600, color: 'var(--accent)' }}>
                {liveProgress?.phase ?? phaseLabels[currentStatus] ?? currentStatus}
              </span>
            </div>
            <span style={{ fontSize: 13, fontFamily: 'var(--mono)', color: 'var(--accent)', fontWeight: 600 }}>
              {currentProgress}%
            </span>
          </div>
          <div style={{ height: 8, borderRadius: 4, background: 'var(--bg3)' }}>
            <div style={{ width: `${currentProgress}%`, height: '100%', background: 'var(--accent)', borderRadius: 4, transition: 'width 0.5s ease' }} />
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 10 }}>
            {(['discovering', 'scanning', 'analyzing', 'reporting'] as const).map(phase => {
              const order = ['discovering', 'scanning', 'analyzing', 'reporting']
              const ci = order.indexOf(currentStatus)
              const pi = order.indexOf(phase)
              const pLabels: Record<string, string> = {
                discovering: 'Kashfiyot', scanning: 'Skan', analyzing: 'AI tahlil', reporting: 'Hisobot',
              }
              return (
                <div key={phase} style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 4 }}>
                  <div style={{ width: 8, height: 8, borderRadius: '50%', background: ci > pi ? 'var(--green)' : ci === pi ? 'var(--accent)' : 'var(--border2)' }} />
                  <span style={{ fontSize: 10, color: ci > pi ? 'var(--green)' : ci === pi ? 'var(--accent)' : 'var(--text3)' }}>
                    {pLabels[phase]}
                  </span>
                </div>
              )
            })}
          </div>
        </div>
      )}

      {/* Hisobot kartasi */}
      {report && (
        <div style={{ background: 'var(--bg2)', border: '1px solid var(--border)', borderRadius: 'var(--r)', padding: '16px 20px', marginBottom: 16 }}>
          <div style={{ display: 'grid', gridTemplateColumns: '90px 110px 1fr', gap: 20, alignItems: 'start' }}>
            <RiskGauge score={report.risk_score} />
            <SeverityChart counts={report.vuln_counts} />
            <div>
              <div style={{ fontSize: 10, fontWeight: 600, letterSpacing: '.06em', textTransform: 'uppercase', color: 'var(--text3)', marginBottom: 7, display: 'flex', alignItems: 'center', gap: 4 }}>
                <FileText size={10} /> Bosh xulosa
              </div>
              <p style={{ fontSize: 13, lineHeight: 1.75, color: 'var(--text2)' }}>{report.executive_summary}</p>
              <div style={{ marginTop: 10 }}>
                <SeverityCounts counts={report.vuln_counts as Record<Severity, number>} />
              </div>
            </div>
          </div>
          <div style={{ marginTop: 12, paddingTop: 12, borderTop: '1px solid var(--border)', display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <Link to={`/scans/${id}/surface`}>
              <button className="btn btn-ghost" style={{ fontSize: 12, padding: '5px 12px' }}>
                <Globe size={13} /> Hujum yuzasi
              </button>
            </Link>
            {vulns.length > 0 && (
              <>
                <button className="btn btn-ghost" style={{ fontSize: 12, padding: '5px 12px' }} onClick={() => exportVulns('json')}>
                  <Download size={12} /> JSON
                </button>
                <button className="btn btn-ghost" style={{ fontSize: 12, padding: '5px 12px' }} onClick={() => exportVulns('csv')}>
                  <Download size={12} /> CSV
                </button>
              </>
            )}
          </div>
        </div>
      )}

      {scan.status === 'failed' && scan.error_message && (
        <div style={{ padding: '13px 15px', background: 'rgba(255,82,82,.06)', border: '1px solid rgba(255,82,82,.2)', borderRadius: 'var(--r)', marginBottom: 16, color: 'var(--red)', fontSize: 13 }}>
          <strong>Xato:</strong> {scan.error_message}
        </div>
      )}

      {/* Zaifliklar ro'yxati */}
      {(scan.status === 'done' || scan.status === 'analyzing') && (
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 12 }}>
            <h2 style={{ fontSize: 14, fontWeight: 600, flex: 1 }}>
              Zaifliklar
              {vulns.length > 0 && <span style={{ color: 'var(--text3)', fontWeight: 400, marginLeft: 6, fontFamily: 'var(--mono)', fontSize: 13 }}>({vulns.length})</span>}
            </h2>
            <select style={{ background: 'var(--bg2)', border: '1px solid var(--border)', borderRadius: 'var(--r)', color: 'var(--text)', padding: '5px 10px', fontSize: 12 }}
              value={severityFilter} onChange={e => setSeverityFilter(e.target.value as any)}>
              {[
                { value: '', label: 'Barchasi' }, { value: 'critical', label: 'Kritik' },
                { value: 'high', label: 'Yuqori' }, { value: 'medium', label: "O'rta" },
                { value: 'low', label: 'Past' }, { value: 'info', label: 'Ma\'lumot' },
              ].map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
            </select>
          </div>
          {vulns.length === 0 ? (
            <div style={{ background: 'var(--bg2)', border: '1px solid var(--border)', borderRadius: 'var(--r)', textAlign: 'center', padding: 40, color: 'var(--text3)' }}>
              <CheckCircle size={26} style={{ margin: '0 auto 10px', display: 'block' }} color="var(--green)" />
              <div style={{ fontSize: 14, fontWeight: 600, marginBottom: 4, color: 'var(--text)' }}>Zaiflik topilmadi</div>
              <p style={{ fontSize: 13 }}>Bu yaxshi! Sayt xavfsizligi yaxshi ko'rinmoqda.</p>
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
              {vulns.map(v => (
                <VulnRow
                  key={v.id} vuln={v} scanId={id!}
                  selected={selectedVuln === v.id}
                  onSelect={() => setSelectedVuln(selectedVuln === v.id ? null : v.id)}
                  hasJira={hasJira} hasGithub={hasGithub}
                />
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  )
}