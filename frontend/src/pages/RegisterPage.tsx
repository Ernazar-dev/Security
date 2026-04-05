import { useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Shield, Loader, ArrowRight, Lock, Mail, User } from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { useLang, type Lang } from '../i18n/LangContext'

const LANG_FLAGS: Record<Lang, string> = { uz: '🇺🇿', ru: '🇷🇺', en: '🇬🇧' }

export default function RegisterPage() {
  const { register } = useAuth()
  const { t, lang, setLang } = useLang()
  const navigate = useNavigate()
  const [name, setName]         = useState('')
  const [email, setEmail]       = useState('')
  const [password, setPassword] = useState('')
  const [error, setError]       = useState('')
  const [loading, setLoading]   = useState(false)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      await register(email, password, name)
      navigate('/dashboard')
    } catch (err: any) {
      setError(err.response?.data?.error ?? t('registerFailed'))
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
      {/* ── Left branding panel ─────────────────────────────── */}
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

        {/* Logo */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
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
            <div style={{ fontSize: 15, fontWeight: 700 }}>AI Security</div>
            <div style={{ fontSize: 10, color: 'var(--accent)', fontFamily: 'var(--mono)', letterSpacing: '.14em' }}>COPILOT</div>
          </div>
        </div>

        {/* Steps */}
        <div style={{ marginTop: 'auto' }}>
          <div style={{
            fontSize: 10,
            fontFamily: 'var(--mono)',
            color: 'var(--accent)',
            letterSpacing: '.12em',
            textTransform: 'uppercase',
            marginBottom: 14,
          }}>
            // Boshlash 3 daqiqa
          </div>
          <h1 style={{ fontSize: 24, fontWeight: 700, lineHeight: 1.3, marginBottom: 24 }}>
            Hisob yarating<br />
            <span style={{ color: 'var(--accent)' }}>bepul boshlang</span>
          </h1>

          {[
            { step: '01', title: 'Ro\'yxatdan o\'ting', desc: 'Email va parol kiriting' },
            { step: '02', title: 'Maqsad belgilang', desc: 'Skanerlash uchun URL yoki repo' },
            { step: '03', title: 'AI tahlil', desc: 'Zaifliklar avtomatik aniqlanadi' },
          ].map(item => (
            <div key={item.step} style={{ display: 'flex', gap: 14, marginBottom: 16 }}>
              <div style={{
                width: 28, height: 28,
                borderRadius: '50%',
                border: '1px solid var(--border2)',
                background: 'var(--bg2)',
                display: 'flex', alignItems: 'center', justifyContent: 'center',
                fontSize: 10, fontFamily: 'var(--mono)', fontWeight: 600,
                color: 'var(--accent)',
                flexShrink: 0,
              }}>
                {item.step}
              </div>
              <div>
                <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 2 }}>{item.title}</div>
                <div style={{ fontSize: 11, color: 'var(--text2)' }}>{item.desc}</div>
              </div>
            </div>
          ))}
        </div>

        <div style={{ marginTop: 32 }}>
          <span className="tag" style={{ fontSize: 10 }}>Bepul plan • Kredit karta shart emas</span>
        </div>
      </div>

      {/* ── Right form panel ────────────────────────────────── */}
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
              fontSize: 12, fontWeight: 600, cursor: 'pointer',
              transition: 'all .15s',
              fontFamily: 'var(--mono)',
            }}>
              {LANG_FLAGS[l]}
            </button>
          ))}
        </div>

        <div style={{ width: '100%', maxWidth: 360 }} className="fade-in">
          <div style={{ marginBottom: 28 }}>
            <h2 style={{ fontSize: 22, fontWeight: 700, marginBottom: 6 }}>
              {t('createAccount')}
            </h2>
            <p style={{ fontSize: 13, color: 'var(--text2)' }}>
              Hisob ochib, bepul skan boshlang
            </p>
          </div>

          <form onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            {/* Name */}
            <div>
              <label className="input-label">{t('name')}</label>
              <div style={{ position: 'relative' }}>
                <User size={14} style={{
                  position: 'absolute', left: 12, top: '50%',
                  transform: 'translateY(-50%)',
                  color: 'var(--text3)', pointerEvents: 'none',
                }} />
                <input className="input" type="text"
                  style={{ paddingLeft: 36 }}
                  placeholder={t('name')}
                  value={name}
                  onChange={e => setName(e.target.value)}
                  required autoFocus
                />
              </div>
            </div>

            {/* Email */}
            <div>
              <label className="input-label">{t('email')}</label>
              <div style={{ position: 'relative' }}>
                <Mail size={14} style={{
                  position: 'absolute', left: 12, top: '50%',
                  transform: 'translateY(-50%)',
                  color: 'var(--text3)', pointerEvents: 'none',
                }} />
                <input className="input" type="email"
                  style={{ paddingLeft: 36 }}
                  placeholder={t('emailPlaceholder')}
                  value={email}
                  onChange={e => setEmail(e.target.value)}
                  required
                />
              </div>
            </div>

            {/* Password */}
            <div>
              <label className="input-label">{t('password')}</label>
              <div style={{ position: 'relative' }}>
                <Lock size={14} style={{
                  position: 'absolute', left: 12, top: '50%',
                  transform: 'translateY(-50%)',
                  color: 'var(--text3)', pointerEvents: 'none',
                }} />
                <input className="input" type="password"
                  style={{ paddingLeft: 36 }}
                  placeholder={t('minPassword')}
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                  required minLength={8}
                />
              </div>
              <div style={{ fontSize: 11, color: 'var(--text3)', marginTop: 5, fontFamily: 'var(--mono)' }}>
                Kamida 8 ta belgi
              </div>
            </div>

            {error && (
              <div className="alert alert-error">
                <span style={{ color: 'var(--red)', fontWeight: 600, fontSize: 12 }}>⚠</span>
                <span style={{ fontSize: 12 }}>{error}</span>
              </div>
            )}

            <button
              className="btn btn-primary"
              type="submit"
              disabled={loading}
              style={{ justifyContent: 'center', padding: '11px 16px', marginTop: 4, fontSize: 14 }}
            >
              {loading
                ? <><Loader size={14} className="spin" /> Yaratilmoqda...</>
                : <>{t('createAccount')} <ArrowRight size={14} /></>
              }
            </button>
          </form>

          <div style={{ display: 'flex', alignItems: 'center', gap: 12, margin: '20px 0' }}>
            <hr className="divider" style={{ flex: 1 }} />
            <span style={{ fontSize: 11, color: 'var(--text3)', fontFamily: 'var(--mono)' }}>yoki</span>
            <hr className="divider" style={{ flex: 1 }} />
          </div>

          <p style={{ textAlign: 'center', fontSize: 13, color: 'var(--text2)' }}>
            {t('haveAccount')}{' '}
            <Link to="/login" style={{ color: 'var(--accent)', fontWeight: 600 }}>
              {t('signIn')}
            </Link>
          </p>
        </div>
      </div>
    </div>
  )
}