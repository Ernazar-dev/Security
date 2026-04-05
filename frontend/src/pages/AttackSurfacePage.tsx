import { useState } from 'react'
import { useParams, useNavigate, Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { ArrowLeft, Globe, FileText, Sliders, Lock, ExternalLink, Loader, AlertCircle } from 'lucide-react'
import { scansApi } from '../api/client'
import { useLang } from '../i18n/LangContext'

interface SurfaceItem {
  id: string
  type: string
  url: string
  method: string
  params: Array<{ name: string; source: string }>
  headers: Record<string, string>
  auth_required: boolean
  discovered_at: string
}

type Filter = 'all' | 'forms' | 'params' | 'auth'

export default function AttackSurfacePage() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const { t } = useLang()
  const [filter, setFilter] = useState<Filter>('all')
  const [search, setSearch] = useState('')

  const { data: scan } = useQuery({
    queryKey: ['scan', id],
    queryFn: () => scansApi.get(id!).then(r => r.data),
    enabled: !!id,
  })

  const { data: surface, isLoading } = useQuery({
    queryKey: ['surface', id],
    queryFn: () => scansApi.surface(id!).then(r => r.data),
    enabled: !!id,
  })

  const items: SurfaceItem[] = surface?.surface ?? []

  const filtered = items.filter(item => {
    const matchSearch = !search || item.url.toLowerCase().includes(search.toLowerCase())
    const matchFilter =
      filter === 'all' ? true :
      filter === 'forms' ? item.type === 'form' :
      filter === 'params' ? (item.params?.length ?? 0) > 0 :
      filter === 'auth' ? item.auth_required :
      true
    return matchSearch && matchFilter
  })

  const stats = {
    total: items.length,
    forms: items.filter(i => i.type === 'form').length,
    withParams: items.filter(i => (i.params?.length ?? 0) > 0).length,
    authRequired: items.filter(i => i.auth_required).length,
  }

  return (
    <div style={{ padding: '26px 28px' }}>
      {/* Header */}
      <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10, marginBottom: 20 }}>
        <button className="btn btn-ghost" style={{ padding: '6px 10px', marginTop: 2 }}
          onClick={() => navigate(`/scans/${id}`)}>
          <ArrowLeft size={14} />
        </button>
        <div style={{ flex: 1, minWidth: 0 }}>
          <h1 style={{ fontSize: 18, fontWeight: 700, marginBottom: 4 }}>{t('attackSurface')}</h1>
          <div style={{ fontSize: 12, color: 'var(--text3)', fontFamily: 'var(--mono)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {scan?.target_url ?? id}
          </div>
        </div>
        <Link to={`/scans/${id}`}>
          <button className="btn btn-ghost" style={{ fontSize: 12 }}>
            {t('backToScan')}
          </button>
        </Link>
      </div>

      {/* Stats */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 10, marginBottom: 20 }}>
        <MiniStat icon={<Globe size={14} />}    label={t('pages')}       value={stats.total}      color="var(--accent)" active={filter === 'all'}    onClick={() => setFilter('all')} />
        <MiniStat icon={<FileText size={14} />}  label={t('forms')}       value={stats.forms}      color="var(--green)"  active={filter === 'forms'}   onClick={() => setFilter('forms')} />
        <MiniStat icon={<Sliders size={14} />}   label={t('params')}      value={stats.withParams} color="var(--yellow)" active={filter === 'params'}  onClick={() => setFilter('params')} />
        <MiniStat icon={<Lock size={14} />}      label={t('authRequired')} value={stats.authRequired} color="var(--red)" active={filter === 'auth'}   onClick={() => setFilter('auth')} />
      </div>

      {/* Search */}
      <div style={{ marginBottom: 14 }}>
        <input
          className="input"
          style={{ fontFamily: 'var(--mono)', fontSize: 12 }}
          placeholder="https://..."
          value={search}
          onChange={e => setSearch(e.target.value)}
        />
      </div>

      {/* Table */}
      <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
        <div style={{
          display: 'grid', gridTemplateColumns: '60px 1fr 70px 80px 36px',
          gap: 12, padding: '8px 16px',
          background: 'var(--bg2)', borderBottom: '1px solid var(--border)',
          fontSize: 10, fontWeight: 600, letterSpacing: '.06em',
          textTransform: 'uppercase', color: 'var(--text3)',
        }}>
          <div>{t('method')}</div>
          <div>URL</div>
          <div>{t('forms')}</div>
          <div>{t('params')}</div>
          <div />
        </div>

        {isLoading ? (
          <div style={{ padding: 40, textAlign: 'center', color: 'var(--text3)', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8 }}>
            <Loader size={16} className="spin" /> {t('loadingScans')}
          </div>
        ) : filtered.length === 0 ? (
          <div style={{ padding: 50, textAlign: 'center', color: 'var(--text3)' }}>
            <AlertCircle size={26} style={{ margin: '0 auto 10px', display: 'block' }} />
            <div style={{ fontSize: 14, fontWeight: 500, color: 'var(--text)', marginBottom: 4 }}>{t('noSurface')}</div>
            <p style={{ fontSize: 12 }}>{t('noSurfaceDesc')}</p>
          </div>
        ) : (
          filtered.map((item, i) => (
            <SurfaceRow key={item.id ?? i} item={item} t={t} />
          ))
        )}
      </div>

      {filtered.length > 0 && (
        <div style={{ marginTop: 10, fontSize: 11, color: 'var(--text3)', textAlign: 'right' }}>
          {filtered.length} / {items.length} {t('pages').toLowerCase()}
        </div>
      )}
    </div>
  )
}

function SurfaceRow({ item, t }: { item: SurfaceItem; t: (k: any) => string }) {
  const [expanded, setExpanded] = useState(false)
  const paramCount = item.params?.length ?? 0

  const methodColor = item.method === 'POST' ? 'var(--orange)' :
    item.method === 'DELETE' ? 'var(--red)' :
    item.method === 'PUT' ? 'var(--yellow)' : 'var(--accent)'

  return (
    <div style={{ borderBottom: '1px solid var(--border)' }}>
      <div
        onClick={() => setExpanded(!expanded)}
        style={{
          display: 'grid', gridTemplateColumns: '60px 1fr 70px 80px 36px',
          gap: 12, padding: '10px 16px', cursor: 'pointer',
          transition: 'background .1s',
          background: expanded ? 'var(--bg2)' : 'transparent',
        }}
        onMouseEnter={e => !expanded && (e.currentTarget.style.background = 'var(--bg2)')}
        onMouseLeave={e => !expanded && (e.currentTarget.style.background = 'transparent')}
      >
        <div>
          <span style={{
            fontSize: 10, fontWeight: 700, fontFamily: 'var(--mono)',
            color: methodColor, letterSpacing: '.04em',
          }}>
            {item.method ?? 'GET'}
          </span>
        </div>
        <div style={{ minWidth: 0 }}>
          <div style={{ fontSize: 12, fontFamily: 'var(--mono)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: 'var(--text)' }}>
            {item.url}
          </div>
          {item.auth_required && (
            <span style={{ fontSize: 10, color: 'var(--red)', display: 'inline-flex', alignItems: 'center', gap: 3, marginTop: 2 }}>
              <Lock size={9} /> {t('authRequired')}
            </span>
          )}
        </div>
        <div style={{ fontSize: 11, color: 'var(--text3)' }}>
          {item.type === 'form' ? (
            <span style={{ color: 'var(--green)', fontFamily: 'var(--mono)' }}>form</span>
          ) : '—'}
        </div>
        <div style={{ fontSize: 11, fontFamily: 'var(--mono)', color: paramCount > 0 ? 'var(--yellow)' : 'var(--text3)' }}>
          {paramCount > 0 ? `${paramCount} param` : '—'}
        </div>
        <a
          href={item.url} target="_blank" rel="noopener noreferrer"
          onClick={e => e.stopPropagation()}
          style={{ display: 'flex', alignItems: 'center', color: 'var(--text3)', padding: '2px' }}
          title={t('visitPage')}
        >
          <ExternalLink size={12} />
        </a>
      </div>

      {/* Expanded params */}
      {expanded && paramCount > 0 && (
        <div style={{ padding: '0 16px 12px 92px', display: 'flex', flexWrap: 'wrap', gap: 6 }}>
          {item.params.map((p, i) => (
            <span key={i} style={{
              fontSize: 11, fontFamily: 'var(--mono)',
              padding: '2px 8px', borderRadius: 3,
              background: 'var(--bg3)',
              border: '1px solid var(--border)',
              color: 'var(--text2)',
            }}>
              {p.name}
              <span style={{ color: 'var(--text3)', marginLeft: 4 }}>{p.source}</span>
            </span>
          ))}
        </div>
      )}
    </div>
  )
}

function MiniStat({ icon, label, value, color, active, onClick }: {
  icon: React.ReactNode; label: string; value: number
  color: string; active: boolean; onClick: () => void
}) {
  return (
    <div
      className="card"
      onClick={onClick}
      style={{
        display: 'flex', alignItems: 'center', gap: 10,
        padding: '12px 14px', cursor: 'pointer',
        borderColor: active ? color : 'var(--border)',
        background: active ? `color-mix(in srgb, ${color} 6%, var(--bg1))` : 'var(--bg1)',
        transition: 'all .15s',
      }}
    >
      <div style={{ color, flexShrink: 0 }}>{icon}</div>
      <div>
        <div style={{ fontSize: 18, fontWeight: 700, lineHeight: 1, fontFamily: 'var(--mono)', color: active ? color : 'var(--text)' }}>{value}</div>
        <div style={{ fontSize: 10, color: 'var(--text3)', marginTop: 2 }}>{label}</div>
      </div>
    </div>
  )
}
