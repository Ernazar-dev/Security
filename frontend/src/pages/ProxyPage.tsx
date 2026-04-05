import { useState, useEffect, useRef } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  ArrowLeft, Loader, Download, Play, Square,
  Globe, Lock, Zap, CheckCircle
} from 'lucide-react'
import { api } from '../api/client'

interface SessionInfo {
  sessionId: string
  port: number
  proxyUrl: string
  caCertUrl: string
  targetDomain: string
  stats: { total: number; apiCalls: number; authenticated: number }
  instructions: Record<string, string>
}

interface TrafficEntry {
  id: string
  method: string
  url: string
  statusCode: number
  isApi: boolean
  isAuthenticated: boolean
  responseTime: number
  contentType: string
}

type Step = 'setup' | 'cert' | 'proxy' | 'browse' | 'analyze' | 'done'

export default function ProxyPage() {
  const navigate = useNavigate()
  const [domain, setDomain] = useState('')
  const [session, setSession] = useState<SessionInfo | null>(null)
  const [traffic, setTraffic] = useState<TrafficEntry[]>([])
  const [step, setStep] = useState<Step>('setup')
  const [loading, setLoading] = useState(false)
  const [analyzing, setAnalyzing] = useState(false)
  const [error, setError] = useState('')
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null)

  // Poll traffic while session is active
  useEffect(() => {
    if (!session || step === 'done') return
    pollRef.current = setInterval(async () => {
      try {
        const { data } = await api.get(`/api/proxy/session/${session.sessionId}/traffic`)
        setTraffic(data.traffic?.slice(-100) ?? [])
        setSession(s => s ? { ...s, stats: {
          total: data.totalRequests,
          apiCalls: data.endpoints?.filter((e: any) => e.isApi).length ?? 0,
          authenticated: data.traffic?.filter((t: any) => t.isAuthenticated).length ?? 0,
        }} : s)
      } catch { /* ignore */ }
    }, 2000)
    return () => { if (pollRef.current) clearInterval(pollRef.current) }
  }, [session?.sessionId, step])

  const startSession = async () => {
    if (!domain.trim()) return
    setLoading(true)
    setError('')
    try {
      const cleanDomain = domain.replace(/^https?:\/\//, '').split('/')[0]
      const { data } = await api.post<SessionInfo>('/api/proxy/session', { targetDomain: cleanDomain })
      setSession(data)
      setStep('cert')
    } catch (err: any) {
      setError(err.response?.data?.error ?? 'Session yaratish muvaffaqiyatsiz')
    } finally {
      setLoading(false)
    }
  }

  const downloadCert = () => {
    window.open('/api/proxy/ca-cert', '_blank')
    setTimeout(() => setStep('proxy'), 500)
  }

  const startBrowsing = () => setStep('browse')

  const analyze = async () => {
    if (!session) return
    setAnalyzing(true)
    try {
      const { data } = await api.post(`/api/proxy/session/${session.sessionId}/scan`)
      if (pollRef.current) clearInterval(pollRef.current)
      setStep('done')
      setTimeout(() => navigate(`/scans/${data.scanId}`), 1500)
    } catch (err: any) {
      setError(err.response?.data?.error ?? 'Tahlil muvaffaqiyatsiz')
      setAnalyzing(false)
    }
  }

  const stopSession = async () => {
    if (!session) return
    if (pollRef.current) clearInterval(pollRef.current)
    await api.delete(`/api/proxy/session/${session.sessionId}`).catch(() => {})
    setSession(null)
    setTraffic([])
    setStep('setup')
  }

  const methodColor = (m: string) => ({
    GET: 'var(--accent)', POST: 'var(--orange)', PUT: 'var(--yellow)',
    DELETE: 'var(--red)', PATCH: 'var(--med)',
  }[m] ?? 'var(--text3)')

  const statusColor = (s?: number) =>
    !s ? 'var(--text3)' : s < 300 ? 'var(--green)' : s < 400 ? 'var(--yellow)' : 'var(--red)'

  return (
    <div style={{ padding: '26px 28px', maxWidth: 840 }}>
      {/* Header */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 24 }}>
        <button className="btn btn-ghost" style={{ padding: '6px 10px' }} onClick={() => navigate(-1)}>
          <ArrowLeft size={14} />
        </button>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Globe size={18} color="var(--accent)" />
            <h1 style={{ fontSize: 18, fontWeight: 700 }}>Proxy Interceptor</h1>
            <span style={{ fontSize: 10, background: 'rgba(0,212,255,.12)', color: 'var(--accent)', padding: '2px 8px', borderRadius: 3, fontWeight: 600, border: '1px solid rgba(0,212,255,.2)' }}>
              BURP USULI
            </span>
          </div>
          <p style={{ fontSize: 12, color: 'var(--text3)', marginTop: 2 }}>
            Brauzeringizni proxy orqali ulang -- barcha traffic tutiladi va skanerlandi
          </p>
        </div>
      </div>

      {/* Steps progress */}
      <div style={{ display: 'flex', gap: 0, marginBottom: 24, background: 'var(--bg1)', borderRadius: 'var(--r2)', overflow: 'hidden', border: '1px solid var(--border)' }}>
        {(['setup','cert','proxy','browse','analyze'] as Step[]).map((s, i) => {
          const labels = ['Sozlash', 'Sertifikat', 'Proxy', 'Saytni ishlat', 'Tahlil']
          const done = ['setup','cert','proxy','browse','analyze'].indexOf(step) > i
          const active = step === s
          return (
            <div key={s} style={{
              flex: 1, padding: '10px 6px', textAlign: 'center',
              background: active ? 'rgba(0,212,255,.1)' : done ? 'rgba(0,230,118,.06)' : 'transparent',
              borderRight: i < 4 ? '1px solid var(--border)' : 'none',
            }}>
              <div style={{ fontSize: 11, fontWeight: 600, color: active ? 'var(--accent)' : done ? 'var(--green)' : 'var(--text3)' }}>
                {done ? '✓' : i + 1}. {labels[i]}
              </div>
            </div>
          )
        })}
      </div>

      {/* Step 1: Domain input */}
      {step === 'setup' && (
        <div className="card" style={{ marginBottom: 16 }}>
          <h2 style={{ fontSize: 13, fontWeight: 600, marginBottom: 14 }}>Qaysi saytni tekshirmoqchisiz?</h2>
          <input
            className="input"
            style={{ fontFamily: 'var(--mono)', marginBottom: 12 }}
            placeholder="example.com yoki https://example.com"
            value={domain}
            onChange={e => setDomain(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && startSession()}
            autoFocus
          />
          {error && <div style={{ color: 'var(--red)', fontSize: 12, marginBottom: 10 }}>{error}</div>}
          <button className="btn btn-primary" onClick={startSession} disabled={loading || !domain.trim()}>
            {loading ? <><Loader size={13} className="spin" /> Yaratilmoqda...</> : <><Play size={13} /> Sessiyani boshlash</>}
          </button>
        </div>
      )}

      {/* Step 2: Install CA cert */}
      {step === 'cert' && session && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 14 }}>
            <Lock size={16} color="var(--yellow)" />
            <h2 style={{ fontSize: 13, fontWeight: 600 }}>HTTPS uchun CA sertifikatini o'rnating</h2>
          </div>
          <div style={{ background: 'rgba(255,215,64,.06)', border: '1px solid rgba(255,215,64,.2)', borderRadius: 'var(--r)', padding: '12px 14px', marginBottom: 16, fontSize: 12, color: 'var(--text2)', lineHeight: 1.7 }}>
            HTTPS traffic ni tutish uchun brauzeringiz bizning CA sertifikatimizga ishonishi kerak.
            Bu faqat test maqsadida -- o'rnatgandan keyin boshqa saytlarni ham ko'rish mumkin emas.
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginBottom: 16 }}>
            <CertInstallStep n={1} text="Quyidagi tugmani bosib sertifikatni yuklab oling" />
            <CertInstallStep n={2} text="Chrome: Settings -> Privacy -> Manage certificates -> Authorities -> Import" />
            <CertInstallStep n={3} text="Firefox: Settings -> Privacy -> Certificates -> View Certificates -> Import" />
            <CertInstallStep n={4} text="Trust this CA to identify websites ni belgilang" />
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <button className="btn btn-primary" onClick={downloadCert}>
              <Download size={13} /> CA sertifikat (.crt)
            </button>
            <button className="btn btn-ghost" onClick={() => setStep('proxy')}>
              Allaqachon o'rnatilgan &rarr;
            </button>
          </div>
        </div>
      )}

      {/* Step 3: Configure browser proxy */}
      {step === 'proxy' && session && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 14 }}>
            <Globe size={16} color="var(--accent)" />
            <h2 style={{ fontSize: 13, fontWeight: 600 }}>Brauzerda proxy sozlamalarini o'rnating</h2>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12, marginBottom: 16 }}>
            <InfoCard label="Proxy manzili" value="localhost" mono />
            <InfoCard label="Port" value={String(session.port)} mono accent />
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginBottom: 16 }}>
            <CertInstallStep n={1} text="Chrome: Settings -> System -> Open your computer's proxy settings" />
            <CertInstallStep n={2} text={`HTTP Proxy: localhost : ${session.port}`} />
            <CertInstallStep n={3} text={`HTTPS Proxy: localhost : ${session.port}`} />
            <CertInstallStep n={4} text="Trust this CA to identify websites ni belgilang" />
          </div>
          <button className="btn btn-primary" onClick={startBrowsing}>
            <CheckCircle size={13} /> Tayyor, saytni ochishni boshlayman
          </button>
        </div>
      )}

      {/* Step 4: Browse + live traffic */}
      {step === 'browse' && session && (
        <div>
          {/* Stats */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 10, marginBottom: 16 }}>
            <StatCard label="Jami so'rovlar" value={session.stats.total} color="var(--accent)" />
            <StatCard label="API endpointlar" value={session.stats.apiCalls} color="var(--green)" />
            <StatCard label="Auth so'rovlar" value={session.stats.authenticated} color="var(--yellow)" />
          </div>

          {/* Live traffic */}
          <div className="card" style={{ padding: 0, marginBottom: 14, overflow: 'hidden' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '10px 16px', background: 'var(--bg2)', borderBottom: '1px solid var(--border)' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <div style={{ width: 8, height: 8, borderRadius: '50%', background: 'var(--green)', animation: 'pulse 1.4s infinite' }} />
                <span style={{ fontSize: 12, fontWeight: 600 }}>Jonli traffic</span>
              </div>
              <span style={{ fontSize: 11, color: 'var(--text3)', fontFamily: 'var(--mono)' }}>
                {traffic.length} ta tutildi
              </span>
            </div>
            <div style={{ maxHeight: 320, overflowY: 'auto' }}>
              {traffic.length === 0 ? (
                <div style={{ padding: 30, textAlign: 'center', color: 'var(--text3)', fontSize: 13 }}>
                  <Globe size={24} style={{ margin: '0 auto 8px', display: 'block', opacity: .4 }} />
                  Saytni browsingiz -- traffic bu yerda ko'rinadi
                </div>
              ) : (
                [...traffic].reverse().map(t => (
                  <div key={t.id} style={{ display: 'grid', gridTemplateColumns: '52px 1fr 52px', gap: 10, padding: '7px 16px', borderBottom: '1px solid var(--border)', fontSize: 12, alignItems: 'center' }}>
                    <span style={{ fontFamily: 'var(--mono)', fontWeight: 700, fontSize: 11, color: methodColor(t.method) }}>{t.method}</span>
                    <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: t.isApi ? 'var(--accent)' : 'var(--text2)', fontFamily: 'var(--mono)', fontSize: 11 }}>
                      {t.url.replace(/^https?:\/\/[^/]+/, '')}
                      {t.isAuthenticated && <span style={{ marginLeft: 6, color: 'var(--green)', fontSize: 10 }}>🔒</span>}
                      {t.isApi && <span style={{ marginLeft: 6, color: 'var(--accent)', fontSize: 10 }}>API</span>}
                    </span>
                    <span style={{ fontFamily: 'var(--mono)', fontSize: 11, color: statusColor(t.statusCode), textAlign: 'right' }}>
                      {t.statusCode}
                    </span>
                  </div>
                ))
              )}
            </div>
          </div>

          <div style={{ display: 'flex', gap: 8 }}>
            <button
              className="btn btn-primary"
              onClick={analyze}
              disabled={analyzing || traffic.length === 0}
            >
              {analyzing
                ? <><Loader size={13} className="spin" /> Tahlil qilinmoqda...</>
                : <><Zap size={13} /> {traffic.length} ta so'rovni tahlil qilish</>
              }
            </button>
            <button className="btn btn-danger" onClick={stopSession}>
              <Square size={12} /> Sessiyani to'xtatish
            </button>
          </div>
          {error && <div style={{ color: 'var(--red)', fontSize: 12, marginTop: 8 }}>{error}</div>}
        </div>
      )}

      {/* Done */}
      {step === 'done' && (
        <div className="card" style={{ textAlign: 'center', padding: 40 }}>
          <CheckCircle size={32} color="var(--green)" style={{ margin: '0 auto 12px', display: 'block' }} />
          <div style={{ fontSize: 16, fontWeight: 600, marginBottom: 6 }}>Tahlil boshlandi!</div>
          <p style={{ fontSize: 13, color: 'var(--text2)' }}>Scan sahifasiga yo'naltirilmoqda...</p>
        </div>
      )}
    </div>
  )
}

function CertInstallStep({ n, text }: { n: number; text: string }) {
  return (
    <div style={{ display: 'flex', gap: 10, alignItems: 'flex-start' }}>
      <div style={{ width: 20, height: 20, borderRadius: '50%', background: 'var(--bg3)', border: '1px solid var(--border2)', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 10, fontWeight: 700, color: 'var(--text3)', flexShrink: 0, marginTop: 1 }}>{n}</div>
      <span style={{ fontSize: 12, color: 'var(--text2)', lineHeight: 1.6 }}>{text}</span>
    </div>
  )
}

function InfoCard({ label, value, mono, accent }: { label: string; value: string; mono?: boolean; accent?: boolean }) {
  return (
    <div style={{ padding: '12px 14px', background: 'var(--bg2)', borderRadius: 'var(--r)', border: `1px solid ${accent ? 'rgba(0,212,255,.2)' : 'var(--border)'}` }}>
      <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 4, textTransform: 'uppercase', letterSpacing: '.05em', fontWeight: 600 }}>{label}</div>
      <div style={{ fontSize: 16, fontWeight: 700, fontFamily: mono ? 'var(--mono)' : 'var(--font)', color: accent ? 'var(--accent)' : 'var(--text)' }}>{value}</div>
    </div>
  )
}

function StatCard({ label, value, color }: { label: string; value: number; color: string }) {
  return (
    <div className="card" style={{ padding: '12px 14px' }}>
      <div style={{ fontSize: 22, fontWeight: 700, fontFamily: 'var(--mono)', color, lineHeight: 1 }}>{value}</div>
      <div style={{ fontSize: 11, color: 'var(--text3)', marginTop: 4 }}>{label}</div>
    </div>
  )
}
