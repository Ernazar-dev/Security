import { useState, useEffect } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { Shield, Lock, Eye, EyeOff, CheckCircle, AlertTriangle } from 'lucide-react'
import { authApi } from '../api/client'

export default function ResetPasswordPage() {
  const [params]          = useSearchParams()
  const navigate          = useNavigate()
  const token             = params.get('token') ?? ''

  const [password, setPassword]   = useState('')
  const [confirm, setConfirm]     = useState('')
  const [showPw, setShowPw]       = useState(false)
  const [loading, setLoading]     = useState(false)
  const [done, setDone]           = useState(false)
  const [error, setError]         = useState('')

  useEffect(() => {
    if (!token) {
      setError('Tiklash havolasi noto\'g\'ri. Qayta so\'rov yuboring.')
    }
  }, [token])

  const strength = (() => {
    if (!password) return 0
    let s = 0
    if (password.length >= 8)  s++
    if (/[A-Z]/.test(password)) s++
    if (/[0-9]/.test(password)) s++
    if (/[^A-Za-z0-9]/.test(password)) s++
    return s
  })()

  const strengthLabel = ['', 'Zaif', "O'rta", 'Yaxshi', 'Kuchli'][strength]
  const strengthColor = ['', 'var(--red)', 'var(--orange)', 'var(--yellow)', 'var(--green)'][strength]

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (password !== confirm) {
      setError('Parollar mos emas')
      return
    }
    if (password.length < 8) {
      setError('Parol kamida 8 ta belgi bo\'lishi kerak')
      return
    }
    setLoading(true)
    setError('')
    try {
      await authApi.resetPassword(token, password)
      setDone(true)
      setTimeout(() => navigate('/login'), 3000)
    } catch (err: any) {
      const msg = err?.response?.data?.error ?? 'Xato yuz berdi'
      setError(msg.includes('invalid') || msg.includes('expired')
        ? 'Havola muddati o\'tgan yoki noto\'g\'ri. Qayta so\'rov yuboring.'
        : msg
      )
    } finally {
      setLoading(false)
    }
  }

  return (
    <div style={{
      minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center',
      background: 'var(--bg)', padding: 20,
    }}>
      <div style={{ width: '100%', maxWidth: 380 }}>

        {/* Logo */}
        <div style={{ textAlign: 'center', marginBottom: 32 }}>
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
            <Shield size={24} color="var(--accent)" />
            <span style={{ fontSize: 18, fontWeight: 700 }}>
              Security <span style={{ color: 'var(--accent)' }}>Copilot</span>
            </span>
          </div>
        </div>

        <div style={{
          background: 'var(--bg2)', border: '1px solid var(--border)',
          borderRadius: 12, padding: 32,
        }}>

          {done ? (
            <div style={{ textAlign: 'center' }}>
              <CheckCircle size={40} color="var(--green)" style={{ margin: '0 auto 16px' }} />
              <h2 style={{ fontSize: 18, fontWeight: 600, marginBottom: 10 }}>Parol yangilandi!</h2>
              <p style={{ fontSize: 13, color: 'var(--text2)', marginBottom: 20 }}>
                3 soniyada kirish sahifasiga yo'naltirilasiz...
              </p>
              <Link to="/login">
                <button className="btn btn-primary" style={{ width: '100%', justifyContent: 'center' }}>
                  Hozir kirish
                </button>
              </Link>
            </div>
          ) : (
            <>
              <h2 style={{ fontSize: 20, fontWeight: 600, marginBottom: 6 }}>Yangi parol o'rnatish</h2>
              <p style={{ fontSize: 13, color: 'var(--text2)', marginBottom: 24 }}>
                Kuchli va yodda qoladigan parol tanlang.
              </p>

              {error && (
                <div style={{
                  padding: '10px 12px', background: 'rgba(255,82,82,.08)',
                  border: '1px solid rgba(255,82,82,.2)', borderRadius: 6,
                  color: 'var(--red)', fontSize: 13, marginBottom: 16,
                  display: 'flex', alignItems: 'flex-start', gap: 8,
                }}>
                  <AlertTriangle size={14} style={{ flexShrink: 0, marginTop: 1 }} />
                  {error}
                </div>
              )}

              {!token && !error ? null : (
                <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>

                  {/* Yangi parol */}
                  <div>
                    <label style={{ fontSize: 12, fontWeight: 500, color: 'var(--text2)', display: 'block', marginBottom: 5 }}>
                      Yangi parol
                    </label>
                    <div style={{ position: 'relative' }}>
                      <Lock size={14} style={{ position: 'absolute', left: 11, top: '50%', transform: 'translateY(-50%)', color: 'var(--text3)' }} />
                      <input
                        type={showPw ? 'text' : 'password'}
                        value={password}
                        onChange={e => setPassword(e.target.value)}
                        placeholder="Kamida 8 ta belgi"
                        required minLength={8}
                        style={{
                          width: '100%', padding: '9px 36px 9px 32px',
                          background: 'var(--bg3)', border: '1px solid var(--border)',
                          borderRadius: 6, color: 'var(--text)', fontSize: 13, outline: 'none',
                        }}
                      />
                      <button type="button" onClick={() => setShowPw(!showPw)}
                        style={{ position: 'absolute', right: 10, top: '50%', transform: 'translateY(-50%)', background: 'none', border: 'none', cursor: 'pointer', color: 'var(--text3)', padding: 2 }}>
                        {showPw ? <EyeOff size={14} /> : <Eye size={14} />}
                      </button>
                    </div>

                    {password && (
                      <div style={{ marginTop: 8 }}>
                        <div style={{ display: 'flex', gap: 3, marginBottom: 4 }}>
                          {[1,2,3,4].map(i => (
                            <div key={i} style={{
                              flex: 1, height: 3, borderRadius: 2,
                              background: i <= strength ? strengthColor : 'var(--border2)',
                              transition: 'background .2s',
                            }} />
                          ))}
                        </div>
                        <span style={{ fontSize: 11, color: strengthColor }}>{strengthLabel}</span>
                      </div>
                    )}
                  </div>

                  <div>
                    <label style={{ fontSize: 12, fontWeight: 500, color: 'var(--text2)', display: 'block', marginBottom: 5 }}>
                      Parolni tasdiqlash
                    </label>
                    <div style={{ position: 'relative' }}>
                      <Lock size={14} style={{ position: 'absolute', left: 11, top: '50%', transform: 'translateY(-50%)', color: 'var(--text3)' }} />
                      <input
                        type={showPw ? 'text' : 'password'}
                        value={confirm}
                        onChange={e => setConfirm(e.target.value)}
                        placeholder="Parolni qayta kiriting"
                        required
                        style={{
                          width: '100%', padding: '9px 12px 9px 32px',
                          background: 'var(--bg3)',
                          border: `1px solid ${confirm && confirm !== password ? 'var(--red)' : 'var(--border)'}`,
                          borderRadius: 6, color: 'var(--text)', fontSize: 13, outline: 'none',
                        }}
                      />
                    </div>
                    {confirm && confirm !== password && (
                      <div style={{ fontSize: 11, color: 'var(--red)', marginTop: 4 }}>
                        Parollar mos emas
                      </div>
                    )}
                  </div>

                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={loading || !token || password !== confirm || password.length < 8}
                    style={{ justifyContent: 'center', marginTop: 4 }}
                  >
                    {loading ? 'Saqlanmoqda...' : 'Parolni saqlash'}
                  </button>
                </form>
              )}

              <div style={{ textAlign: 'center', marginTop: 20, fontSize: 13, color: 'var(--text3)' }}>
                <Link to="/forgot-password" style={{ color: 'var(--accent)' }}>
                  Yangi havola so'rash
                </Link>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  )
}
