import { useState, useEffect, useRef, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { Github, Loader, Key, AlertTriangle, Shield, ArrowRight, Info, CheckCircle, Clock } from 'lucide-react'
import { githubApi, scansApi, type Vulnerability } from '../api/client'
import { useLang } from '../i18n/LangContext'

const TYPE_ICONS: Record<string, string> = {
  'secret-in-code':        '🔑',
  'secret-in-commit':      '🔑',   
  'secret-in-history':     '🕰️',   
  'dangerous-file':        '📄',
  'vulnerable-dependency': '📦',
  'incomplete-gitignore':  '🚫',
  'missing-gitignore':     '🚫',
  'auth-bypass':           '🔓',   
  'privilege-escalation':  '⬆️',   
  'code-injection':        '💉',   
  'sensitive-log':         '📋',   
  'timing-attack':         '⏱️',   
  'prototype-pollution':   '☣️',   
  'insecure-config':       '⚙️',   
  'scan-warning':          'ℹ️',
}

function severityColor(s: string) {
  return {
    critical: 'var(--crit)',
    high:     'var(--high)',
    medium:   'var(--med)',
    low:      'var(--low)',
    info:     'var(--info)',
  }[s] ?? 'var(--text2)'
}

type ScanStatus = 'idle' | 'queued' | 'scanning' | 'done' | 'failed'

export default function GitHubScanPage() {
  const navigate = useNavigate()
  const { t } = useLang()

  const [repoUrl,    setRepoUrl]    = useState('')
  const [token,      setToken]      = useState('')
  const [showToken,  setShowToken]  = useState(false)
  const [loading,    setLoading]    = useState(false)
  const [error,      setError]      = useState('')

  // Asinxron scan holati
  const [scanId,     setScanId]     = useState<string | null>(null)
  const [scanStatus, setScanStatus] = useState<ScanStatus>('idle')
  const [progress,   setProgress]   = useState(0)
  const [vulns,      setVulns]      = useState<Vulnerability[]>([])
  const [totalVulns, setTotalVulns] = useState(0)

  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null)

  useEffect(() => {
    if (!scanId || scanStatus === 'done' || scanStatus === 'failed') {
      if (pollRef.current) clearInterval(pollRef.current)
      return
    }

    pollRef.current = setInterval(async () => {
      try {
        const { data: scan } = await scansApi.get(scanId)

        setProgress(scan.progress ?? 0)

        if (scan.status === 'done') {
          setScanStatus('done')
          clearInterval(pollRef.current!)

          try {
            const { data } = await scansApi.vulnerabilities(scanId)
            setVulns(data.vulnerabilities ?? [])
            setTotalVulns(
              Object.values(data.counts ?? {}).reduce((a: number, b) => a + (b as number), 0)
            )
          } catch { /* vulns yuklanmadi */ }

        } else if (scan.status === 'failed') {
          setScanStatus('failed')
          setError(scan.error_message ?? 'Scan muvaffaqiyatsiz tugadi')
          clearInterval(pollRef.current!)
        } else {
          setScanStatus('scanning')
        }
      } catch {
      }
    }, 2000)

    return () => { if (pollRef.current) clearInterval(pollRef.current) }
  }, [scanId, scanStatus])

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setError('')
    setVulns([])
    setTotalVulns(0)
    setProgress(0)
    setScanStatus('idle')
    setScanId(null)
    setLoading(true)

    try {
      const { data } = await githubApi.scan(repoUrl, token || undefined)
      setScanId(data.scanId)
      setScanStatus('queued')
    } catch (err: any) {
      setError(err.response?.data?.error ?? 'GitHub scan boshlanmadi')
    } finally {
      setLoading(false)
    }
  }

  const isRunning = scanStatus === 'queued' || scanStatus === 'scanning'

  return (
    <div style={{ padding: '26px 28px', maxWidth: 720 }}>

      {/* Header */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 24 }}>
        <div style={{
          width: 36, height: 36, borderRadius: 8,
          background: 'rgba(0,212,255,.1)',
          border: '1px solid rgba(0,212,255,.2)',
          display: 'flex', alignItems: 'center', justifyContent: 'center',
        }}>
          <Github size={18} color="var(--accent)" />
        </div>
        <div>
          <h1 style={{ fontSize: 18, fontWeight: 700 }}>GitHub Repo Skan</h1>
          <p style={{ fontSize: 12, color: 'var(--text3)' }}>
            Maxfiy kalitlar, zaif kutubxonalar, noto'g'ri konfiguratsiyalar
          </p>
        </div>
      </div>

      {/* Info banner */}
      <div style={{
        padding: '12px 14px', marginBottom: 20,
        background: 'rgba(0,212,255,.05)',
        border: '1px solid rgba(0,212,255,.15)',
        borderRadius: 'var(--r)',
        display: 'flex', gap: 10, alignItems: 'flex-start',
      }}>
        <Info size={14} color="var(--accent)" style={{ flexShrink: 0, marginTop: 1 }} />
        <div style={{ fontSize: 12, color: 'var(--text2)', lineHeight: 1.6 }}>
          <strong style={{ color: 'var(--accent)' }}>Faqat ruxsat berilgan repolar.</strong>{' '}
          GitHub Personal Access Token qo'shsangiz private repolar ham tekshiriladi
          (5000/soat vs 60/soat). Katta repolar 3-5 daqiqa olishi mumkin.
        </div>
      </div>

      <form onSubmit={submit}>
        {/* Repo URL */}
        <section className="card" style={{ marginBottom: 12 }}>
          <h2 style={{ fontSize: 11, fontWeight: 600, letterSpacing: '.06em', textTransform: 'uppercase', color: 'var(--text3)', marginBottom: 14 }}>
            Repository URL
          </h2>
          <div style={{ position: 'relative' }}>
            <Github size={14} style={{ position: 'absolute', left: 12, top: '50%', transform: 'translateY(-50%)', color: 'var(--text3)' }} />
            <input
              className="input"
              style={{ paddingLeft: 34, fontFamily: 'var(--mono)' }}
              type="url"
              placeholder="https://github.com/username/repository"
              value={repoUrl}
              onChange={e => setRepoUrl(e.target.value)}
              required
              disabled={isRunning}
              autoFocus
            />
          </div>
        </section>

        {/* GitHub Token */}
        <section className="card" style={{ marginBottom: 20 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 14 }}>
            <h2 style={{ fontSize: 11, fontWeight: 600, letterSpacing: '.06em', textTransform: 'uppercase', color: 'var(--text3)' }}>
              GitHub Personal Access Token
            </h2>
            <span style={{ fontSize: 10, color: 'var(--text3)', background: 'var(--bg3)', padding: '2px 7px', borderRadius: 3, border: '1px solid var(--border)' }}>
              Ixtiyoriy
            </span>
          </div>
          <div style={{ position: 'relative' }}>
            <Key size={14} style={{ position: 'absolute', left: 12, top: '50%', transform: 'translateY(-50%)', color: 'var(--text3)' }} />
            <input
              className="input"
              style={{ paddingLeft: 34, paddingRight: 80, fontFamily: 'var(--mono)', fontSize: 12 }}
              type={showToken ? 'text' : 'password'}
              placeholder="ghp_xxxxxxxxxxxxxxxxxxxx"
              value={token}
              onChange={e => setToken(e.target.value)}
              disabled={isRunning}
            />
            <button
              type="button"
              onClick={() => setShowToken(!showToken)}
              style={{
                position: 'absolute', right: 8, top: '50%', transform: 'translateY(-50%)',
                background: 'transparent', border: 'none', color: 'var(--text3)',
                fontSize: 11, cursor: 'pointer', padding: '2px 6px',
              }}
            >
              {showToken ? 'Yashir' : "Ko'rsat"}
            </button>
          </div>
          <p style={{ fontSize: 11, color: 'var(--text3)', marginTop: 6 }}>
            github.com → Settings → Developer settings → Personal access tokens → "Contents: Read"
          </p>
        </section>

        {error && (
          <div style={{ padding: '10px 14px', background: 'rgba(255,82,82,.08)', border: '1px solid rgba(255,82,82,.2)', borderRadius: 'var(--r)', fontSize: 12, color: 'var(--red)', marginBottom: 14, display: 'flex', alignItems: 'center', gap: 8 }}>
            <AlertTriangle size={13} /> {error}
          </div>
        )}

        <div style={{ display: 'flex', gap: 8 }}>
          <button className="btn btn-primary" type="submit" disabled={loading || isRunning}>
            {loading
              ? <><Loader size={13} className="spin" /> Yuborilmoqda...</>
              : isRunning
              ? <><Loader size={13} className="spin" /> Skanlanmoqda...</>
              : <><Github size={13} /> Skanni boshlash</>
            }
          </button>
          <button type="button" className="btn btn-ghost" onClick={() => navigate(-1)} disabled={isRunning}>
            {t('cancel')}
          </button>
        </div>
      </form>

      {/* Progress bar — scan ishlayotganda */}
      {isRunning && (
        <div style={{ marginTop: 20 }} className="card">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 10 }}>
            <Clock size={14} color="var(--accent)" />
            <span style={{ fontSize: 13, fontWeight: 500 }}>
              {scanStatus === 'queued' ? 'Navbatda...' : 'Skanlanmoqda...'}
            </span>
            <span style={{ fontSize: 12, color: 'var(--text3)', marginLeft: 'auto' }}>
              {progress}%
            </span>
          </div>
          <div style={{ height: 4, background: 'var(--bg3)', borderRadius: 2, overflow: 'hidden' }}>
            <div style={{
              height: '100%',
              width: `${progress}%`,
              background: 'var(--accent)',
              borderRadius: 2,
              transition: 'width 0.5s ease',
            }} />
          </div>
          <p style={{ fontSize: 11, color: 'var(--text3)', marginTop: 8 }}>
            Katta repolar 3-5 daqiqa olishi mumkin. Sahifani yopmang.
          </p>
        </div>
      )}

      {/* Natijalar */}
      {scanStatus === 'done' && (
        <div style={{ marginTop: 24 }}>
          {/* Summary */}
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 14 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              {totalVulns === 0
                ? <Shield size={18} color="var(--green)" />
                : <AlertTriangle size={18} color="var(--orange)" />
              }
              <span style={{ fontSize: 15, fontWeight: 600 }}>
                {totalVulns === 0
                  ? 'Muammolar topilmadi ✓'
                  : `${totalVulns} ta muammo topildi`
                }
              </span>
            </div>
            {scanId && (
              <button
                className="btn btn-ghost"
                style={{ fontSize: 12, padding: '5px 12px' }}
                onClick={() => navigate(`/scans/${scanId}`)}
              >
                To'liq hisobot <ArrowRight size={12} />
              </button>
            )}
          </div>

          {/* Findings */}
          {vulns.length > 0 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {vulns.slice(0, 10).map((v, i) => {
                const ev = (v.raw_evidence ?? {}) as Record<string, any>
                const file    = ev.file    as string | undefined
                const line    = ev.line    as number | undefined
                const snippet = ev.snippet as string | undefined

                return (
                  <div key={i} className="card" style={{ padding: '12px 14px', display: 'flex', gap: 12, alignItems: 'flex-start' }}>
                    <span style={{ fontSize: 16, flexShrink: 0 }}>
                      {TYPE_ICONS[v.type] ?? '⚠️'}
                    </span>
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 4 }}>
                        <span className={`badge badge-${v.severity}`}>{v.severity}</span>
                        <span style={{ fontSize: 13, fontWeight: 500 }}>{v.title}</span>
                      </div>
                      {file && (
                        <div style={{ fontSize: 11, fontFamily: 'var(--mono)', color: 'var(--text3)' }}>
                          📄 {file}{line ? `:${line}` : ''}
                        </div>
                      )}
                      {snippet && (
                        <div style={{
                          marginTop: 6, padding: '4px 8px',
                          background: 'var(--bg2)', borderRadius: 3,
                          fontFamily: 'var(--mono)', fontSize: 11,
                          color: severityColor(v.severity),
                          overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                        }}>
                          {snippet}
                        </div>
                      )}
                    </div>
                    <div style={{ fontSize: 11, fontFamily: 'var(--mono)', color: 'var(--text3)', flexShrink: 0 }}>
                      CVSS {v.cvss_score ?? '?'}
                    </div>
                  </div>
                )
              })}

              {totalVulns > 10 && (
                <div style={{ textAlign: 'center', padding: '10px', fontSize: 12, color: 'var(--text3)' }}>
                  + {totalVulns - 10} ta ko'proq — to'liq hisobotga o'ting
                </div>
              )}
            </div>
          )}

          {/* 0 natija */}
          {totalVulns === 0 && (
            <div style={{
              padding: '20px', textAlign: 'center',
              background: 'rgba(0,200,100,.05)',
              border: '1px solid rgba(0,200,100,.2)',
              borderRadius: 'var(--r)',
            }}>
              <CheckCircle size={32} color="var(--green)" style={{ marginBottom: 8 }} />
              <div style={{ fontSize: 14, fontWeight: 600, color: 'var(--green)' }}>
                Zaiflik topilmadi
              </div>
              <div style={{ fontSize: 12, color: 'var(--text3)', marginTop: 4 }}>
                Repo xavfsiz ko'rinadi. To'liq hisobotni ko'rish uchun tugmani bosing.
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}