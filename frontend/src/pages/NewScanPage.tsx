import { useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { ArrowLeft, Globe, Loader, Zap, Lock, ChevronDown, ChevronUp, Play } from 'lucide-react'
import { scansApi } from '../api/client'
import { useAuth } from '../context/AuthContext'
import { useLang } from '../i18n/LangContext'

function ScanToggle({
  label, desc, checked, onChange, accent,
}: {
  label: string
  desc?: string
  checked: boolean
  onChange: (v: boolean) => void
  accent?: string
}) {
  const col = accent ?? 'var(--accent)'
  return (
    <label className="scan-option" style={{ cursor: 'pointer' }}>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div className="scan-option-label" style={{ color: checked ? 'var(--text)' : 'var(--text2)' }}>
          {label}
        </div>
        {desc && <div className="scan-option-desc">{desc}</div>}
      </div>
      {/* Custom toggle */}
      <div style={{
        width: 36, height: 20,
        borderRadius: 10,
        background: checked ? `color-mix(in srgb, ${col} 25%, transparent)` : 'var(--bg3)',
        border: `1px solid ${checked ? col : 'var(--border2)'}`,
        position: 'relative',
        transition: 'all .18s',
        flexShrink: 0,
      }}>
        <div style={{
          position: 'absolute',
          top: '50%',
          left: checked ? 18 : 3,
          transform: 'translateY(-50%)',
          width: 13, height: 13,
          borderRadius: '50%',
          background: checked ? col : 'var(--text3)',
          transition: 'all .18s',
          boxShadow: checked ? `0 0 6px ${col}80` : 'none',
        }} />
        <input
          type="checkbox"
          checked={checked}
          onChange={e => onChange(e.target.checked)}
          style={{ position: 'absolute', inset: 0, opacity: 0, cursor: 'pointer', margin: 0 }}
        />
      </div>
    </label>
  )
}

/* ─── Section card ────────────────────────────────────────────────── */
function Section({
  label, children, style,
}: {
  label: string
  children: React.ReactNode
  style?: React.CSSProperties
}) {
  return (
    <section className="card" style={{ marginBottom: 10, ...style }}>
      <div className="section-label" style={{ marginBottom: 14 }}>{label}</div>
      {children}
    </section>
  )
}

/* ─── Main ────────────────────────────────────────────────────────── */
export default function NewScanPage() {
  const navigate       = useNavigate()
  const { t }          = useLang()
  const { user }       = useAuth()
  const [url, setUrl]             = useState('')
  const [maxDepth, setMaxDepth]   = useState(3)
  const [maxPages, setMaxPages]   = useState(50)
  const [useNuclei, setUseNuclei] = useState(true)
  const [scanXss, setScanXss]     = useState(true)
  const [scanSqli, setScanSqli]   = useState(true)
  const [scanHeaders, setScanHeaders] = useState(true)
  const [scanCookies, setScanCookies] = useState(true)
  const [scanIdor, setScanIdor]       = useState(true)
  const [scanJs, setScanJs]           = useState(true)
  const [scanRateLimit, setScanRateLimit] = useState(true)
  const [scanSsrf, setScanSsrf]           = useState(true)
  const [scanXxe, setScanXxe]             = useState(false)
  const [scanTraversal, setScanTraversal] = useState(true)
  const [scanStoredXss, setScanStoredXss] = useState(true)
  const [showCreds, setShowCreds]         = useState(false)
  const [credUsername, setCredUsername]   = useState('')
  const [credPassword, setCredPassword]   = useState('')
  const [credLoginUrl, setCredLoginUrl]   = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError]     = useState('')

  const scanLimit = user?.ai_mode === 'byok' ? 50 : user?.ai_mode === 'premium' ? 200 : 5
  const dailyUsed = (user as any)?.daily_scan_count ?? 0

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      let finalUrl = url
      if (finalUrl && !finalUrl.startsWith('http://') && !finalUrl.startsWith('https://')) {
        finalUrl = 'https://' + finalUrl
      }
      const { data } = await scansApi.create({
        targetType: 'url',
        targetUrl: finalUrl,
        config: {
          useNuclei, maxDepth, maxPages,
          scanXss, scanSqli, scanHeaders, scanCookies,
          scanIdor, scanJs, scanRateLimit, scanSsrf,
          scanXxe, scanTraversal, scanStoredXss,
          ...(showCreds && credUsername && credPassword ? {
            credentials: {
              username: credUsername,
              password: credPassword,
              ...(credLoginUrl ? { loginUrl: credLoginUrl } : {}),
            },
          } : {}),
        },
      })
      navigate(`/scans/${data.scan.id}`)
    } catch (err: any) {
      setError(err.response?.data?.error ?? t('scanFailed'))
    } finally {
      setLoading(false)
    }
  }

  return (
    <div style={{ padding: '24px 28px' }}>
      {/* Header */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 22 }}>
        <button className="btn btn-ghost" style={{ padding: '6px 8px' }} onClick={() => navigate(-1)}>
          <ArrowLeft size={14} />
        </button>
        <div>
          <h1 style={{ fontSize: 18, fontWeight: 700 }}>{t('newScanTitle')}</h1>
          <p style={{ color: 'var(--text2)', fontSize: 12, marginTop: 1 }}>{t('newScanDesc')}</p>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 300px', gap: 10, alignItems: 'start' }}>
        {/* Left column */}
        <form onSubmit={submit}>
          {/* Target */}
          <Section label={t('urlToScan')}>
            <div style={{ position: 'relative' }}>
              <Globe size={14} style={{
                position: 'absolute', left: 12, top: '50%',
                transform: 'translateY(-50%)',
                color: 'var(--text3)', pointerEvents: 'none',
              }} />
              <input
                className="input"
                type="url"
                style={{ paddingLeft: 36, fontFamily: 'var(--mono)', fontSize: 13 }}
                placeholder={t('urlPlaceholder')}
                value={url}
                onChange={e => setUrl(e.target.value)}
                required
                autoFocus
              />
            </div>
            <p style={{ fontSize: 11, color: 'var(--text3)', marginTop: 6 }}>{t('urlHint')}</p>
          </Section>

          {/* Scope */}
          <Section label={t('scanScope')}>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
              <div>
                <label className="input-label">{t('maxDepth')}</label>
                <input className="input" type="number" min={1} max={5}
                  value={maxDepth} onChange={e => setMaxDepth(+e.target.value)} />
              </div>
              <div>
                <label className="input-label">{t('maxPages')}</label>
                <input className="input" type="number" min={1} max={100}
                  value={maxPages} onChange={e => setMaxPages(+e.target.value)} />
              </div>
            </div>
          </Section>

          {/* Modules */}
          <Section label={t('scanModules')}>
            {/* Nuclei highlight */}
            <label style={{
              display: 'flex', alignItems: 'flex-start', gap: 12,
              padding: '11px 13px',
              background: useNuclei ? 'rgba(52,211,153,.05)' : 'var(--bg2)',
              border: `1px solid ${useNuclei ? 'rgba(52,211,153,.2)' : 'var(--border)'}`,
              borderRadius: 'var(--r)',
              cursor: 'pointer',
              transition: 'all .15s',
              marginBottom: 6,
            }}>
              <Zap size={15} style={{ color: useNuclei ? 'var(--green)' : 'var(--text3)', marginTop: 1, flexShrink: 0 }} />
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ fontSize: 13, fontWeight: 600, color: useNuclei ? 'var(--green)' : 'var(--text2)' }}>
                  Nuclei Engine
                </div>
                <div style={{ fontSize: 11, color: 'var(--text3)', marginTop: 2 }}>
                  8000+ professional template · CVE, OWASP Top 10, misconfig
                </div>
              </div>
              <div style={{
                width: 36, height: 20,
                borderRadius: 10,
                background: useNuclei ? 'rgba(52,211,153,.2)' : 'var(--bg3)',
                border: `1px solid ${useNuclei ? 'var(--green)' : 'var(--border2)'}`,
                position: 'relative',
                transition: 'all .18s',
                flexShrink: 0,
              }}>
                <div style={{
                  position: 'absolute', top: '50%',
                  left: useNuclei ? 18 : 3,
                  transform: 'translateY(-50%)',
                  width: 13, height: 13, borderRadius: '50%',
                  background: useNuclei ? 'var(--green)' : 'var(--text3)',
                  transition: 'all .18s',
                  boxShadow: useNuclei ? '0 0 6px rgba(52,211,153,.6)' : 'none',
                }} />
                <input type="checkbox" checked={useNuclei} onChange={e => setUseNuclei(e.target.checked)}
                  style={{ position: 'absolute', inset: 0, opacity: 0, cursor: 'pointer', margin: 0 }} />
              </div>
            </label>

            <ScanToggle label={t('xssLabel')}          desc={t('xssDesc')}          checked={scanXss}        onChange={setScanXss} />
            <ScanToggle label={t('sqliLabel')}         desc={t('sqliDesc')}         checked={scanSqli}       onChange={setScanSqli} />
            <ScanToggle label={t('headersLabel')}      desc={t('headersDesc')}      checked={scanHeaders}    onChange={setScanHeaders} />
            <ScanToggle label={t('cookiesLabel')}      desc={t('cookiesDesc')}      checked={scanCookies}    onChange={setScanCookies} />
            <ScanToggle label={t('idorLabel')}         desc={t('idorDesc')}         checked={scanIdor}       onChange={setScanIdor} />
            <ScanToggle label={t('jsLabel')}           desc={t('jsDesc')}           checked={scanJs}         onChange={setScanJs} />
            <ScanToggle label={t('rateLimitLabel')}    desc={t('rateLimitDesc')}    checked={scanRateLimit}  onChange={setScanRateLimit} />
            <ScanToggle label={t('ssrfLabel')}         desc={t('ssrfDesc')}         checked={scanSsrf}       onChange={setScanSsrf} />
            <ScanToggle label={t('traversalLabel')}    desc={t('traversalDesc')}    checked={scanTraversal}  onChange={setScanTraversal} />
            <ScanToggle label={t('storedXssLabel')}    desc={t('storedXssDesc')}    checked={scanStoredXss}  onChange={setScanStoredXss} />
            <ScanToggle label={t('xxeLabel')}          desc={t('xxeDesc')}          checked={scanXxe}        onChange={setScanXxe} />
          </Section>

          {/* Auth scan */}
          <Section label={t('authenticatedScan')}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: showCreds ? 16 : 0 }}>
              <div>
                <div style={{ fontSize: 13, color: 'var(--text2)' }}>{t('authenticatedScanDesc')}</div>
              </div>
              <button
                type="button"
                className="btn btn-ghost"
                style={{ padding: '5px 10px', fontSize: 12, gap: 5 }}
                onClick={() => setShowCreds(!showCreds)}
              >
                <Lock size={12} />
                {showCreds ? 'Yopish' : 'Yoqish'}
                {showCreds ? <ChevronUp size={11} /> : <ChevronDown size={11} />}
              </button>
            </div>
            {showCreds && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
                  <div>
                    <label className="input-label">{t('username')}</label>
                    <input className="input" placeholder="admin@example.com"
                      value={credUsername} onChange={e => setCredUsername(e.target.value)} />
                  </div>
                  <div>
                    <label className="input-label">{t('password')}</label>
                    <input className="input" type="password" placeholder="••••••••"
                      value={credPassword} onChange={e => setCredPassword(e.target.value)} />
                  </div>
                </div>
                <div>
                  <label className="input-label">{t('loginUrl')} ({t('optional')})</label>
                  <input
                    className="input"
                    style={{ fontFamily: 'var(--mono)', fontSize: 12 }}
                    placeholder="https://example.com/login"
                    value={credLoginUrl}
                    onChange={e => setCredLoginUrl(e.target.value)}
                  />
                  <p style={{ fontSize: 11, color: 'var(--text3)', marginTop: 4 }}>{t('loginUrlHint')}</p>
                </div>
              </div>
            )}
          </Section>

          {error && (
            <div className="alert alert-error" style={{ marginBottom: 14 }}>
              <span style={{ color: 'var(--red)', fontWeight: 700 }}>⚠</span>
              <span style={{ fontSize: 12 }}>{error}</span>
            </div>
          )}

          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <button className="btn btn-primary" type="submit" disabled={loading} style={{ fontSize: 14, padding: '10px 20px' }}>
              {loading
                ? <><Loader size={13} className="spin" /> {t('startingScam')}</>
                : <><Play size={13} /> {t('startScan')}</>
              }
            </button>
            <button type="button" className="btn btn-ghost" onClick={() => navigate(-1)}>
              {t('cancel')}
            </button>
          </div>
        </form>

        {/* Right — summary panel */}
        <div style={{ position: 'sticky', top: 24 }}>
          <div className="card">
            <div className="section-label" style={{ marginBottom: 14 }}>Skan xulasasi</div>

            {/* Daily limit */}
            <div style={{ marginBottom: 16 }}>
              <div style={{
                display: 'flex', justifyContent: 'space-between',
                fontSize: 11, color: 'var(--text3)', marginBottom: 6,
                fontFamily: 'var(--mono)',
              }}>
                <span>Bugungi skan</span>
                <span style={{ color: dailyUsed >= scanLimit ? 'var(--red)' : 'var(--text2)' }}>
                  {dailyUsed}/{scanLimit}
                </span>
              </div>
              <div className="progress-bar">
                <div
                  className="progress-fill"
                  style={{
                    width: `${Math.min((dailyUsed / scanLimit) * 100, 100)}%`,
                    background: dailyUsed >= scanLimit
                      ? 'linear-gradient(90deg, var(--red), var(--high))'
                      : 'linear-gradient(90deg, var(--accent2), var(--accent))',
                  }}
                />
              </div>
              {user?.ai_mode === 'free' && (
                <a href="/settings" style={{ fontSize: 11, color: 'var(--accent)', marginTop: 6, display: 'block' }}>
                  Limiti oshirish →
                </a>
              )}
            </div>

            <hr className="divider" style={{ marginBottom: 14 }} />

            {/* Selected modules count */}
            <div style={{ fontSize: 12, color: 'var(--text2)', marginBottom: 10 }}>
              Yoqilgan modullar:{' '}
              <span style={{ fontFamily: 'var(--mono)', color: 'var(--accent)', fontWeight: 600 }}>
                {[useNuclei, scanXss, scanSqli, scanHeaders, scanCookies, scanIdor, scanJs, scanRateLimit, scanSsrf, scanXxe, scanTraversal, scanStoredXss].filter(Boolean).length}
                /12
              </span>
            </div>

            <div style={{ fontSize: 11, color: 'var(--text3)', lineHeight: 1.7 }}>
              <div>Chuqurlik: <span style={{ color: 'var(--text2)', fontFamily: 'var(--mono)' }}>{maxDepth}</span></div>
              <div>Maks. sahifa: <span style={{ color: 'var(--text2)', fontFamily: 'var(--mono)' }}>{maxPages}</span></div>
              <div>Auth: <span style={{ color: showCreds ? 'var(--green)' : 'var(--text3)', fontFamily: 'var(--mono)' }}>{showCreds ? 'Yoqilgan' : 'O\'chirilgan'}</span></div>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}