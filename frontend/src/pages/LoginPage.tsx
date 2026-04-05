import { useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Shield, Loader, ArrowRight, Lock, Mail } from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { useLang, type Lang } from '../i18n/LangContext'

const LANG_FLAGS: Record<Lang, string> = { uz: '🇺🇿', ru: '🇷🇺', en: '🇬🇧' }

export default function LoginPage() {
  const { login } = useAuth()
  const { t, lang, setLang } = useLang()
  const navigate = useNavigate()
  const [email, setEmail]       = useState('')
  const [password, setPassword] = useState('')
  const [error, setError]       = useState('')
  const [loading, setLoading]   = useState(false)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      await login(email, password)
      navigate('/dashboard')
    } catch (err: any) {
      setError(err.response?.data?.error ?? t('loginFailed'))
    } finally {
      setLoading(false)
    }
  }

  return (
    <div style={{
      height: '100vh',
      display: 'flex',
      background: 'var(--bg)',
      position: 'relative',
      overflow: 'hidden',
    }}>
      <div style={{
        flex: '0 0 420px',
        background: 'var(--bg1)',
        borderRight: '1px solid var(--border)',
        display: 'flex',
        flexDirection: 'column',
        padding: '48px 44px',
        position: 'relative',
        overflow: 'hidden',
      }}>
        <div style={{
          position: 'absolute',
          top: 0, left: 0,
          width: 160, height: 160,
          background: 'radial-gradient(circle at 0 0, rgba(5,217,232,.08), transparent 70%)',
          pointerEvents: 'none',
        }} />
        <div style={{
          position: 'absolute',
          bottom: 0, right: 0,
          width: 200, height: 200,
          background: 'radial-gradient(circle at 100% 100%, rgba(5,217,232,.05), transparent 70%)',
          pointerEvents: 'none',
        }} />

        {/* Logo */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 'auto' }}>
          <div style={{
            width: 40, height: 40,
            background: 'linear-gradient(135deg, var(--accent2), var(--accent))',
            borderRadius: 9,
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            boxShadow: '0 0 24px rgba(5,217,232,.25)',
          }}>
            <Shield size={20} color="#040810" strokeWidth={2.5} />
          </div>
          <div>
            <div style={{ fontSize: 15, fontWeight: 700, letterSpacing: '.01em' }}>AI Security</div>
            <div style={{ fontSize: 10, color: 'var(--accent)', fontFamily: 'var(--mono)', letterSpacing: '.14em' }}>COPILOT</div>
          </div>
        </div>

        <div style={{ marginTop: 'auto' }}>
          <div style={{
            fontSize: 10,
            fontFamily: 'var(--mono)',
            color: 'var(--accent)',
            letterSpacing: '.12em',
            textTransform: 'uppercase',
            marginBottom: 16,
          }}>
            // Xavfsizlik platformasi
          </div>
          <h1 style={{
            fontSize: 28,
            fontWeight: 700,
            lineHeight: 1.25,
            color: 'var(--text)',
            marginBottom: 16,
          }}>
            Veb-ilovangizni<br />
            <span style={{ color: 'var(--accent)' }}>AI bilan</span> skanerlang
          </h1>
          <p style={{
            fontSize: 13,
            color: 'var(--text2)',
            lineHeight: 1.7,
            maxWidth: 300,
          }}>
            XSS, SQLi, SSRF va boshqa zaifliklarni avtomatik aniqlang. Real vaqtda tahlil, AI tushuntirish.
          </p>

          {/* Feature list */}
          <div style={{ marginTop: 28, display: 'flex', flexDirection: 'column', gap: 10 }}>
            {[
              'Avtomatik crawler va skan',
              'AI zaiflik tahlili',
              'Jira / GitHub integratsiya',
            ].map(f => (
              <div key={f} style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <div style={{
                  width: 5, height: 5,
                  borderRadius: '50%',
                  background: 'var(--accent)',
                  boxShadow: '0 0 6px rgba(5,217,232,.6)',
                  flexShrink: 0,
                }} />
                <span style={{ fontSize: 12, color: 'var(--text2)' }}>{f}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Version tag */}
        <div style={{ marginTop: 32 }}>
          <span className="tag" style={{ fontSize: 10 }}>v2.0 · AI-powered</span>
        </div>
      </div>

      <div style={{
        flex: 1,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: '32px 24px',
        position: 'relative',
      }}>
        {/* Lang switcher */}
        <div style={{ position: 'absolute', top: 20, right: 20, display: 'flex', gap: 4 }}>
          {(['uz', 'ru', 'en'] as Lang[]).map(l => (
            <button key={l} onClick={() => setLang(l)} style={{
              padding: '5px 9px',
              borderRadius: 5,
              border: `1px solid ${lang === l ? 'var(--accent2)' : 'var(--border)'}`,
              background: lang === l ? 'rgba(5,217,232,.1)' : 'var(--bg1)',
              color: lang === l ? 'var(--accent)' : 'var(--text3)',
              fontSize: 12,
              fontWeight: 600,
              cursor: 'pointer',
              transition: 'all .15s',
              fontFamily: 'var(--mono)',
            }}>
              {LANG_FLAGS[l]}
            </button>
          ))}
        </div>

        <div style={{ width: '100%', maxWidth: 360 }} className="fade-in">
          {/* Heading */}
          <div style={{ marginBottom: 28 }}>
            <h2 style={{ fontSize: 22, fontWeight: 700, marginBottom: 6 }}>
              {t('signIn')}
            </h2>
            <p style={{ fontSize: 13, color: 'var(--text2)' }}>
              Hisobingizga kiring
            </p>
          </div>

          {/* Form */}
          <form onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            {/* Email */}
            <div>
              <label className="input-label">{t('email')}</label>
              <div style={{ position: 'relative' }}>
                <Mail
                  size={14}
                  style={{
                    position: 'absolute', left: 12, top: '50%',
                    transform: 'translateY(-50%)',
                    color: 'var(--text3)',
                    pointerEvents: 'none',
                  }}
                />
                <input
                  className="input"
                  type="email"
                  style={{ paddingLeft: 36 }}
                  placeholder={t('emailPlaceholder')}
                  value={email}
                  onChange={e => setEmail(e.target.value)}
                  required
                  autoFocus
                />
              </div>
            </div>

            <div>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 6 }}>
                <label className="input-label" style={{ margin: 0 }}>{t('password')}</label>
                <Link
                  to="/forgot-password"
                  style={{ fontSize: 11, color: 'var(--text3)', fontFamily: 'var(--mono)' }}
                >
                  Parolni unutdingizmi?
                </Link>
              </div>
              <div style={{ position: 'relative' }}>
                <Lock
                  size={14}
                  style={{
                    position: 'absolute', left: 12, top: '50%',
                    transform: 'translateY(-50%)',
                    color: 'var(--text3)',
                    pointerEvents: 'none',
                  }}
                />
                <input
                  className="input"
                  type="password"
                  style={{ paddingLeft: 36 }}
                  placeholder="••••••••"
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                  required
                />
              </div>
            </div>

            {/* Error */}
            {error && (
              <div className="alert alert-error">
                <span style={{ color: 'var(--red)', fontWeight: 600, fontSize: 12 }}>⚠</span>
                <span style={{ fontSize: 12 }}>{error}</span>
              </div>
            )}

            {/* Submit */}
            <button
              className="btn btn-primary"
              type="submit"
              disabled={loading}
              style={{ justifyContent: 'center', padding: '11px 16px', marginTop: 4, fontSize: 14 }}
            >
              {loading
                ? <><Loader size={14} className="spin" /> Kirish...</>
                : <>{t('signIn')} <ArrowRight size={14} /></>
              }
            </button>
          </form>

          {/* Divider */}
          <div style={{
            display: 'flex', alignItems: 'center', gap: 12,
            margin: '20px 0',
          }}>
            <hr className="divider" style={{ flex: 1 }} />
            <span style={{ fontSize: 11, color: 'var(--text3)', fontFamily: 'var(--mono)' }}>yoki</span>
            <hr className="divider" style={{ flex: 1 }} />
          </div>

          {/* Register link */}
          <p style={{ textAlign: 'center', fontSize: 13, color: 'var(--text2)' }}>
            {t('noAccount')}{' '}
            <Link to="/register" style={{ color: 'var(--accent)', fontWeight: 600 }}>
              {t('createAccount')}
            </Link>
          </p>
        </div>
      </div>
    </div>
  )
}