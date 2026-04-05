import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Shield, Mail, ArrowLeft, CheckCircle } from 'lucide-react'
import { authApi } from '../api/client'

export default function ForgotPasswordPage() {
  const [email, setEmail]     = useState('')
  const [loading, setLoading] = useState(false)
  const [sent, setSent]       = useState(false)
  const [error, setError]     = useState('')

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!email.trim()) return
    setLoading(true)
    setError('')
    try {
      await authApi.forgotPassword(email.trim())
      setSent(true)
    } catch {
      setError('Xato yuz berdi. Qayta urinib ko\'ring.')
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
            <span style={{ fontSize: 18, fontWeight: 700, letterSpacing: '-.02em' }}>
              Security <span style={{ color: 'var(--accent)' }}>Copilot</span>
            </span>
          </div>
        </div>

        {sent ? (
          /* Yuborildi holati */
          <div style={{
            background: 'var(--bg2)', border: '1px solid var(--border)',
            borderRadius: 12, padding: 32, textAlign: 'center',
          }}>
            <CheckCircle size={40} color="var(--green)" style={{ margin: '0 auto 16px' }} />
            <h2 style={{ fontSize: 18, fontWeight: 600, marginBottom: 10 }}>Email yuborildi</h2>
            <p style={{ fontSize: 13, color: 'var(--text2)', lineHeight: 1.7, marginBottom: 20 }}>
              Agar <strong>{email}</strong> ro'yxatdan o'tgan bo'lsa,
              parol tiklash havolasi yuborildi. Spam papkasini ham tekshiring.
            </p>
            <Link to="/login">
              <button className="btn btn-ghost" style={{ width: '100%', justifyContent: 'center' }}>
                <ArrowLeft size={14} /> Kirish sahifasiga qaytish
              </button>
            </Link>
          </div>
        ) : (
          /* Forma */
          <div style={{
            background: 'var(--bg2)', border: '1px solid var(--border)',
            borderRadius: 12, padding: 32,
          }}>
            <h2 style={{ fontSize: 20, fontWeight: 600, marginBottom: 6 }}>Parolni tiklash</h2>
            <p style={{ fontSize: 13, color: 'var(--text2)', marginBottom: 24 }}>
              Email manzilingizni kiriting. Tiklash havolasini yuboramiz.
            </p>

            {error && (
              <div style={{
                padding: '10px 12px', background: 'rgba(255,82,82,.08)',
                border: '1px solid rgba(255,82,82,.2)', borderRadius: 6,
                color: 'var(--red)', fontSize: 13, marginBottom: 16,
              }}>
                {error}
              </div>
            )}

            <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div>
                <label style={{ fontSize: 12, fontWeight: 500, color: 'var(--text2)', display: 'block', marginBottom: 5 }}>
                  Email manzil
                </label>
                <div style={{ position: 'relative' }}>
                  <Mail size={14} style={{ position: 'absolute', left: 11, top: '50%', transform: 'translateY(-50%)', color: 'var(--text3)' }} />
                  <input
                    type="email"
                    value={email}
                    onChange={e => setEmail(e.target.value)}
                    placeholder="email@example.com"
                    required
                    style={{
                      width: '100%', padding: '9px 12px 9px 32px',
                      background: 'var(--bg3)', border: '1px solid var(--border)',
                      borderRadius: 6, color: 'var(--text)', fontSize: 13,
                      outline: 'none',
                    }}
                  />
                </div>
              </div>

              <button
                type="submit"
                className="btn btn-primary"
                disabled={loading || !email}
                style={{ justifyContent: 'center', marginTop: 4 }}
              >
                {loading ? 'Yuborilmoqda...' : 'Havolani yuborish'}
              </button>
            </form>

            <div style={{ textAlign: 'center', marginTop: 20, fontSize: 13, color: 'var(--text3)' }}>
              <Link to="/login" style={{ color: 'var(--accent)' }}>
                <ArrowLeft size={12} style={{ display: 'inline', marginRight: 4 }} />
                Kirish sahifasiga qaytish
              </Link>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
