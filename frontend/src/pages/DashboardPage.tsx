import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate } from 'react-router-dom'
import {
  Plus, Shield, Target, AlertTriangle, ChevronRight,
  Loader, Trash2, Activity, CheckCircle2, Clock, TrendingUp,
} from 'lucide-react'
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from 'recharts'
import { scansApi, reportsApi, type Scan, type ScanStatus } from '../api/client'
import { useLang } from '../i18n/LangContext'
import { useAuth } from '../context/AuthContext'

function SeverityDots({ counts }: { counts?: Record<string, number> }) {
  if (!counts) return null
  const total = Object.values(counts).reduce((a, b) => a + b, 0)
  if (total === 0) return <span style={{ color: 'var(--text3)', fontSize: 11, fontFamily: 'var(--mono)' }}>—</span>

  const items = [
    { key: 'critical', color: 'var(--crit)' },
    { key: 'high',     color: 'var(--high)' },
    { key: 'medium',   color: 'var(--med)' },
    { key: 'low',      color: 'var(--low)' },
    { key: 'info',     color: 'var(--info)' },
  ].filter(b => (counts[b.key] ?? 0) > 0)

  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
      <div style={{ display: 'flex', gap: 3 }}>
        {items.map(b => (
          <div
            key={b.key}
            title={`${counts[b.key]} ${b.key}`}
            style={{
              width: 8, height: 8,
              borderRadius: '50%',
              background: b.color,
              boxShadow: `0 0 4px ${b.color}80`,
            }}
          />
        ))}
      </div>
      <span style={{ fontSize: 11, color: 'var(--text2)', fontFamily: 'var(--mono)' }}>
        {total}
      </span>
    </div>
  )
}

/* ─── Scan row ────────────────────────────────────────────────────── */
function ScanRow({ scan, onDelete }: { scan: Scan; onDelete: (id: string) => void }) {
  const navigate  = useNavigate()
  const { t }     = useLang()
  const isActive  = !['done', 'failed', 'queued'].includes(scan.status)

  const { data: summary } = useQuery({
    queryKey: ['report-summary', scan.id],
    queryFn: () => reportsApi.summary(scan.id).then(r => r.data).catch(() => null),
    enabled: scan.status === 'done',
    staleTime: Infinity,
    retry: false,
  })

  const statusKey   = scan.status as ScanStatus
  const statusLabel = t(statusKey === 'failed' ? 'failedStatus' : statusKey as any)

  return (
    <div
      className="table-row"
      style={{
        display: 'grid',
        gridTemplateColumns: '1fr 160px 120px 62px 56px',
        alignItems: 'center',
        gap: 12,
        padding: '10px 16px',
        borderBottom: '1px solid var(--border)',
        cursor: 'pointer',
      }}
      onClick={() => navigate(`/scans/${scan.id}`)}
    >
      {/* Target */}
      <div style={{ minWidth: 0 }}>
        <div style={{
          fontSize: 12,
          fontFamily: 'var(--mono)',
          overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
          color: 'var(--text)',
        }}>
          {scan.target_url ?? scan.target_repo}
        </div>
        <div style={{
          fontSize: 10,
          color: 'var(--text3)',
          marginTop: 2,
          fontFamily: 'var(--mono)',
        }}>
          <Clock size={9} style={{ display: 'inline', marginRight: 4, verticalAlign: 'middle' }} />
          {new Date(scan.created_at).toLocaleString()}
        </div>
      </div>

      {/* Status */}
      <div>
        <span className={`status-dot status-${scan.status}`} style={{ fontSize: 11 }}>
          {statusLabel}
        </span>
        {isActive && (
          <div className="progress-bar" style={{ marginTop: 5 }}>
            <div className="progress-fill" style={{ width: `${scan.progress}%` }} />
          </div>
        )}
      </div>

      {/* Severity */}
      <div>
        {scan.status === 'done'
          ? <SeverityDots counts={summary?.vuln_counts} />
          : scan.status === 'failed'
            ? <span style={{ fontSize: 11, color: 'var(--red)', fontFamily: 'var(--mono)' }}>—</span>
            : null
        }
      </div>

      {/* Progress % */}
      <div style={{
        textAlign: 'right',
        fontSize: 11,
        fontFamily: 'var(--mono)',
        color: 'var(--text3)',
      }}>
        {scan.progress}%
      </div>

      {/* Actions */}
      <div
        style={{ display: 'flex', gap: 4, justifyContent: 'flex-end' }}
        onClick={e => e.stopPropagation()}
      >
        <button
          className="btn btn-ghost"
          style={{ padding: '4px 6px' }}
          onClick={() => navigate(`/scans/${scan.id}`)}
        >
          <ChevronRight size={13} />
        </button>
        <button
          className="btn btn-danger"
          style={{ padding: '4px 6px' }}
          onClick={() => onDelete(scan.id)}
          title={t('deleteScan')}
        >
          <Trash2 size={11} />
        </button>
      </div>
    </div>
  )
}

/* ─── Weekly chart ────────────────────────────────────────────────── */
function WeeklyChart({ scans }: { scans: Scan[] }) {
  const { t } = useLang()
  const days: { label: string; done: number; failed: number }[] = []
  for (let i = 6; i >= 0; i--) {
    const d = new Date()
    d.setDate(d.getDate() - i)
    const dateStr = d.toISOString().slice(0, 10)
    const label = d.toLocaleDateString(undefined, { weekday: 'short' })
    const dayScans = scans.filter(s => s.created_at.slice(0, 10) === dateStr)
    days.push({
      label,
      done:   dayScans.filter(s => s.status === 'done').length,
      failed: dayScans.filter(s => s.status === 'failed').length,
    })
  }

  const hasData = days.some(d => d.done > 0 || d.failed > 0)
  if (!hasData) return null

  const CustomTooltip = ({ active, payload, label }: any) => {
    if (!active || !payload?.length) return null
    return (
      <div style={{
        background: 'var(--bg2)',
        border: '1px solid var(--border2)',
        borderRadius: 6,
        padding: '8px 12px',
        fontSize: 11,
        fontFamily: 'var(--mono)',
      }}>
        <div style={{ color: 'var(--text3)', marginBottom: 4 }}>{label}</div>
        {payload.map((p: any) => (
          <div key={p.dataKey} style={{ color: p.fill, marginBottom: 2 }}>
            {p.name}: {p.value}
          </div>
        ))}
      </div>
    )
  }

  return (
    <div className="card" style={{ marginBottom: 16, padding: '16px 20px' }}>
      <div style={{
        display: 'flex', alignItems: 'center', justifyContent: 'space-between',
        marginBottom: 14,
      }}>
        <div className="section-label">
          <TrendingUp size={10} style={{ display: 'inline', marginRight: 6, verticalAlign: 'middle' }} />
          Haftalik faollik
        </div>
        <div style={{ display: 'flex', gap: 12 }}>
          {[
            { label: t('completed'), color: 'var(--green)' },
            { label: t('failed'),    color: 'var(--red)' },
          ].map(l => (
            <div key={l.label} style={{ display: 'flex', alignItems: 'center', gap: 5, fontSize: 11, color: 'var(--text2)' }}>
              <div style={{ width: 6, height: 6, borderRadius: 2, background: l.color }} />
              {l.label}
            </div>
          ))}
        </div>
      </div>
      <ResponsiveContainer width="100%" height={96}>
        <BarChart data={days} barSize={12} barCategoryGap="35%">
          <CartesianGrid vertical={false} stroke="var(--border)" strokeDasharray="0" />
          <XAxis
            dataKey="label"
            tick={{ fontSize: 10, fill: 'var(--text3)', fontFamily: 'var(--mono)' }}
            axisLine={false}
            tickLine={false}
          />
          <YAxis hide allowDecimals={false} />
          <Tooltip content={<CustomTooltip />} cursor={{ fill: 'rgba(255,255,255,.03)' }} />
          <Bar dataKey="done"   name={t('completed')} fill="var(--green)"  radius={[3,3,0,0]} />
          <Bar dataKey="failed" name={t('failed')}    fill="var(--red)"    radius={[3,3,0,0]} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  )
}

/* ─── Stat card ───────────────────────────────────────────────────── */
function StatCard({
  icon, label, value, color, subtext,
}: {
  icon: React.ReactNode
  label: string
  value: number
  color: string
  subtext?: string
}) {
  return (
    <div className="card" style={{ padding: '14px 16px' }}>
      <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', marginBottom: 10 }}>
        <div style={{
          width: 32, height: 32,
          borderRadius: 7,
          background: `color-mix(in srgb, ${color} 10%, transparent)`,
          border: `1px solid color-mix(in srgb, ${color} 18%, transparent)`,
          display: 'flex', alignItems: 'center', justifyContent: 'center',
          color,
        }}>
          {icon}
        </div>
      </div>
      <div style={{ fontSize: 26, fontWeight: 700, fontFamily: 'var(--mono)', color, lineHeight: 1 }}>
        {value}
      </div>
      <div style={{ fontSize: 11, color: 'var(--text3)', marginTop: 4 }}>{label}</div>
      {subtext && (
        <div style={{ fontSize: 10, color: 'var(--text3)', marginTop: 3, fontFamily: 'var(--mono)' }}>
          {subtext}
        </div>
      )}
    </div>
  )
}

/* ─── Main page ───────────────────────────────────────────────────── */
export default function DashboardPage() {
  const { t }    = useLang()
  const { user } = useAuth()
  const qc       = useQueryClient()

  const { data, isLoading } = useQuery({
    queryKey: ['scans'],
    queryFn: () => scansApi.list(20, 0).then(r => r.data),
    refetchInterval: (query) => {
      const hasActive = query.state.data?.scans?.some(
        (s: Scan) => !['done', 'failed'].includes(s.status)
      )
      return hasActive ? 4000 : false
    },
  })

  const scans = data?.scans ?? []
  const total = data?.total ?? 0

  const stats = {
    total:  scans.length,
    active: scans.filter(s => !['done', 'failed'].includes(s.status)).length,
    done:   scans.filter(s => s.status === 'done').length,
    failed: scans.filter(s => s.status === 'failed').length,
  }

  const handleDelete = async (id: string) => {
    if (!confirm(t('deleteConfirm'))) return
    try {
      await scansApi.delete(id)
      qc.invalidateQueries({ queryKey: ['scans'] })
    } catch { /* ignore */ }
  }

  return (
    <div style={{ padding: '24px 28px', maxWidth: 1100 }}>
      {/* AI mode banner */}
      {user?.ai_mode === 'free' && (
        <div className="alert alert-warning" style={{ marginBottom: 16 }}>
          <Activity size={13} style={{ color: 'var(--yellow)', flexShrink: 0 }} />
          <span style={{ color: 'var(--yellow)', fontWeight: 600, fontSize: 12 }}>AI tahlil yoqilmagan</span>
          <span style={{ color: 'var(--text3)' }}>—</span>
          <span style={{ color: 'var(--text2)', fontSize: 12 }}>Chuqur tahlil uchun</span>
          <a href="/settings" style={{ color: 'var(--yellow)', fontWeight: 600, fontSize: 12, marginLeft: 4 }}>
            API kalit kiriting →
          </a>
        </div>
      )}

      {/* Header */}
      <div style={{
        display: 'flex',
        alignItems: 'flex-start',
        justifyContent: 'space-between',
        marginBottom: 20,
      }}>
        <div>
          <h1 style={{ fontSize: 20, fontWeight: 700, marginBottom: 3 }}>
            {t('dashboard')}
          </h1>
          <p style={{ color: 'var(--text2)', fontSize: 12, fontFamily: 'var(--mono)' }}>
            {total} ta skan • {stats.active > 0
              ? <span style={{ color: 'var(--accent)' }}>{stats.active} ta faol</span>
              : <span>faol yo\'q</span>
            }
          </p>
        </div>
        <Link to="/scans/new">
          <button className="btn btn-primary">
            <Plus size={14} />
            {t('newScan')}
          </button>
        </Link>
      </div>

      {/* Stats */}
      <div style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(4, 1fr)',
        gap: 10,
        marginBottom: 16,
      }}>
        <StatCard
          icon={<Target size={15} />}
          label={t('totalScans')}
          value={stats.total}
          color="var(--accent)"
        />
        <StatCard
          icon={<Loader size={15} className={stats.active ? 'spin' : ''} />}
          label={t('activeScans')}
          value={stats.active}
          color="var(--yellow)"
          subtext={stats.active > 0 ? 'Skanlanmoqda...' : undefined}
        />
        <StatCard
          icon={<CheckCircle2 size={15} />}
          label={t('completed')}
          value={stats.done}
          color="var(--green)"
        />
        <StatCard
          icon={<AlertTriangle size={15} />}
          label={t('failed')}
          value={stats.failed}
          color="var(--red)"
        />
      </div>

      <WeeklyChart scans={scans} />

      {/* Scan table */}
      <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
        {/* Table header */}
        <div style={{
          display: 'grid',
          gridTemplateColumns: '1fr 160px 120px 62px 56px',
          gap: 12,
          padding: '8px 16px',
          background: 'var(--bg2)',
          borderBottom: '1px solid var(--border)',
        }}>
          {[t('target'), t('status'), t('findings'), t('progress'), ''].map((h, i) => (
            <div key={i} style={{
              fontSize: 10,
              fontWeight: 600,
              letterSpacing: '.08em',
              textTransform: 'uppercase',
              color: 'var(--text3)',
              fontFamily: 'var(--mono)',
              textAlign: i === 3 ? 'right' : 'left',
            }}>
              {h}
            </div>
          ))}
        </div>

        {isLoading ? (
          <div style={{ padding: 40, textAlign: 'center', color: 'var(--text3)' }}>
            <Loader size={18} className="spin" style={{ margin: '0 auto 10px', display: 'block' }} />
            <div style={{ fontSize: 12, fontFamily: 'var(--mono)' }}>{t('loadingScans')}</div>
          </div>
        ) : scans.length === 0 ? (
          <div style={{ padding: '60px 20px', textAlign: 'center' }}>
            <div style={{
              width: 52, height: 52,
              borderRadius: 12,
              background: 'var(--bg2)',
              border: '1px solid var(--border2)',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              margin: '0 auto 14px',
            }}>
              <Shield size={22} color="var(--text3)" />
            </div>
            <div style={{ fontSize: 15, fontWeight: 600, marginBottom: 6 }}>
              {t('noScansYet')}
            </div>
            <p style={{ color: 'var(--text2)', fontSize: 12, marginBottom: 20 }}>
              {t('noScansDesc')}
            </p>
            <Link to="/scans/new">
              <button className="btn btn-primary">
                <Plus size={13} />
                {t('newScan')}
              </button>
            </Link>
          </div>
        ) : (
          scans.map(scan => (
            <ScanRow key={scan.id} scan={scan} onDelete={handleDelete} />
          ))
        )}
      </div>
    </div>
  )
}