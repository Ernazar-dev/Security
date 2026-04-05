import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Shield, Zap, Key, ChevronRight, Loader, ExternalLink, Check } from 'lucide-react'
import { api, authApi } from '../api/client'
import { useAuth } from '../context/AuthContext'

type Mode = 'free' | 'byok' | 'premium'
type Step = 'terms' | 'choose' | 'byok-setup' | 'done'

export default function OnboardingPage() {
  const navigate = useNavigate()
  const { refreshUser } = useAuth()
  const [mode, setMode] = useState<Mode | null>(null)
  const [step, setStep] = useState<Step>('terms')
  const [termsChecked, setTermsChecked] = useState(false)
  const [apiKey, setApiKey] = useState('')
  const [showKey, setShowKey] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const plans: Array<{ id: Mode; icon: any; title: string; subtitle: string; features: string[]; accent: string; badge?: string; disabled?: boolean }> = [
    {
      id: 'free',
      icon: <Shield size={22} />,
      title: 'Bepul rejim',
      subtitle: 'AI tahlilsiz, faqat skan',
      accent: 'var(--text3)',
      features: [
        '14 ta xavfsizlik skaneri',
        'Zaifliklar ro\'yxati',
        'CVSS ball va CWE raqami',
        'JSON/CSV eksport',
      ],
    },
    {
      id: 'byok',
      icon: <Key size={22} />,
      title: 'O\'z kalitim bilan',
      subtitle: 'Anthropic API kalitingizni joylashtiring',
      accent: '#7F77DD',
      badge: 'Tavsiya',
      features: [
        'Bepul rejim + AI tahlil',
        'Zaiflik sababi va ta\'siri',
        'Kod fixi (before/after)',
        'Pentest rejimi',
        'To\'liq hisobot',
      ],
    },
    {
      id: 'premium',
      icon: <Zap size={22} />,
      title: 'Premium',
      subtitle: 'Hech narsa o\'rnatmay ishlash',
      accent: '#EF9F27',
      badge: 'Tez orada',
      features: [
        'Kalit kiritish shart emas',
        'Barcha AI funksiyalar',
        'Ustunlik navbati',
        'Kengaytirilgan hisobot',
        '7/24 qo\'llab-quvvatlash',
      ],
    },
  ]

  const handleAcceptTerms = async () => {
    setSaving(true)
    try {
      await authApi.acceptTerms()
      setStep('choose')
    } catch { setStep('choose') /* skip if fails */ }
    finally { setSaving(false) }
  }

  const handleChoose = async (selected: Mode) => {
    setMode(selected)
    if (selected === 'free') {
      await finishOnboarding(selected)
    } else if (selected === 'byok') {
      setStep('byok-setup')
    } else {
      // premium — hozircha free bilan davom etamiz
      await finishOnboarding('free')
    }
  }

  const handleSaveKey = async () => {
    if (!apiKey.startsWith('sk-ant-')) {
      setError('Kalit "sk-ant-" bilan boshlanishi kerak')
      return
    }
    setSaving(true)
    setError('')
    try {
      await api.put('/api/auth/ai-mode', { mode: 'byok' })
      await api.put('/api/auth/ai-key', { key: apiKey })
      await api.post('/api/auth/onboarding-done')
      await refreshUser()  // localStorage user ni yangilaymiz
      setStep('done')
      setTimeout(() => navigate('/dashboard'), 1500)
    } catch (e: any) {
      setError(e.response?.data?.error ?? 'Xatolik yuz berdi')
    } finally {
      setSaving(false)
    }
  }

  const finishOnboarding = async (selectedMode: Mode) => {
    setSaving(true)
    try {
      await api.put('/api/auth/ai-mode', { mode: selectedMode })
      await api.post('/api/auth/onboarding-done')
      await refreshUser()  // localStorage user ni yangilaymiz
      navigate('/dashboard')
    } catch {
      navigate('/dashboard')
    } finally {
      setSaving(false)
    }
  }

  if (step === 'done') {
    return (
      <div style={{ height: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', background: 'var(--bg)' }}>
        <div style={{ textAlign: 'center' }}>
          <div style={{ width: 56, height: 56, borderRadius: '50%', background: 'rgba(0,230,118,.15)', border: '1px solid rgba(0,230,118,.3)', display: 'flex', alignItems: 'center', justifyContent: 'center', margin: '0 auto 16px' }}>
            <Check size={24} color="var(--green)" />
          </div>
          <div style={{ fontSize: 16, fontWeight: 600, marginBottom: 6 }}>Sozlandi!</div>
          <div style={{ fontSize: 13, color: 'var(--text3)' }}>Dashboard ga o'tilmoqda...</div>
        </div>
      </div>
    )
  }

  return (
    <div style={{ minHeight: '100vh', background: 'var(--bg)', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '20px' }}>
      <div style={{
        position: 'fixed', inset: 0,
        backgroundImage: 'linear-gradient(var(--border) 1px, transparent 1px), linear-gradient(90deg, var(--border) 1px, transparent 1px)',
        backgroundSize: '48px 48px', opacity: .2, pointerEvents: 'none',
      }} />

      <div style={{ width: '100%', maxWidth: 760, position: 'relative' }}>

        {/* Header */}
        <div style={{ textAlign: 'center', marginBottom: 32 }}>
          <div style={{
            display: 'inline-flex', width: 52, height: 52,
            background: 'linear-gradient(135deg, var(--accent2), var(--accent))',
            borderRadius: 12, alignItems: 'center', justifyContent: 'center',
            marginBottom: 16, boxShadow: '0 0 36px rgba(0,212,255,.2)',
          }}>
            <Shield size={26} color="#000" strokeWidth={2.5} />
          </div>

          {/* Step 0: Terms */}
        {step === 'terms' && (
          <div className="card" style={{ maxWidth: 520, margin: '0 auto', borderColor: 'var(--border2)' }}>
            <div style={{ fontSize: 15, fontWeight: 600, marginBottom: 16 }}>
              Foydalanish shartlari
            </div>

            <div style={{ background: 'var(--bg2)', border: '1px solid var(--border)', borderRadius: 8, padding: '14px 16px', marginBottom: 20, fontSize: 12, color: 'var(--text2)', lineHeight: 1.8, maxHeight: 200, overflowY: 'auto' }}>
              <p style={{ fontWeight: 600, color: 'var(--text)', marginBottom: 8 }}>Bu xizmatdan foydalanish qoidalari:</p>
              <p>1. Faqat <strong style={{ fontWeight: 600 }}>o'zingizga tegishli</strong> yoki <strong style={{ fontWeight: 600 }}>ruxsat olgan saytlarni</strong> skan qiling.</p>
              <p>2. Raqib saytlar, hukumat resurslari, bank tizimlarini skan qilish <strong style={{ fontWeight: 600, color: 'var(--red)' }}>qat'iyan taqiqlangan</strong>.</p>
              <p>3. Topilgan zaifliklarni mas'uliyatli oshkor qiling (Responsible Disclosure).</p>
              <p>4. Tizimni boshqa saytlarga hujum quroli sifatida ishlatish jinoyat hisoblanadi.</p>
              <p>5. O'zbekiston Respublikasi "Axborot xavfsizligi to'g'risida"gi qonuniga muvofiq harakat qiling.</p>
              <p style={{ marginTop: 12, color: 'var(--text3)' }}>Qoidalarni buzish hisobingizni to'xtatib qo'yishga va huquqiy javobgarlikka olib kelishi mumkin.</p>
            </div>

            <label style={{ display: 'flex', alignItems: 'flex-start', gap: 10, cursor: 'pointer', marginBottom: 20 }}>
              <input
                type="checkbox"
                checked={termsChecked}
                onChange={e => setTermsChecked(e.target.checked)}
                style={{ marginTop: 2, flexShrink: 0, width: 16, height: 16, cursor: 'pointer' }}
              />
              <span style={{ fontSize: 13, color: 'var(--text2)', lineHeight: 1.6 }}>
                Men yuqoridagi shartlarni o'qidim va qabul qilaman. Faqat o'zimga tegishli yoki ruxsat olgan saytlarni skan qilishga roziman.
              </span>
            </label>

            <button
              className="btn btn-primary"
              onClick={handleAcceptTerms}
              disabled={!termsChecked || saving}
              style={{ width: '100%', justifyContent: 'center', padding: '11px' }}
            >
              {saving ? 'Saqlanmoqda...' : 'Qabul qilaman va davom etaman →'}
            </button>
          </div>
        )}

        {step === 'choose' && (
            <>
              <h1 style={{ fontSize: 22, fontWeight: 700, marginBottom: 8 }}>Qanday ishlashni xohlaysiz?</h1>
              <p style={{ color: 'var(--text3)', fontSize: 14, maxWidth: 480, margin: '0 auto' }}>
                Rejimni istalgan vaqt Settings dan o'zgartirish mumkin
              </p>
            </>
          )}
          {step === 'byok-setup' && (
            <>
              <h1 style={{ fontSize: 22, fontWeight: 700, marginBottom: 8 }}>Anthropic API kalitingiz</h1>
              <p style={{ color: 'var(--text3)', fontSize: 14 }}>
                Kalit faqat sizning skanlarda ishlatiladi
              </p>
            </>
          )}
        </div>

        {/* Step: choose */}
        {/* Step 0: Terms */}
        
        {step === 'choose' && (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 14 }}>
            {plans.map(plan => (
              <button
                key={plan.id}
                onClick={() => !saving && handleChoose(plan.id)}
                disabled={saving || plan.id === 'premium'}
                style={{
                  background: 'var(--bg1)',
                  border: `1px solid ${mode === plan.id ? plan.accent : 'var(--border)'}`,
                  borderRadius: 12,
                  padding: 20,
                  textAlign: 'left',
                  cursor: plan.id === 'premium' ? 'not-allowed' : 'pointer',
                  opacity: plan.id === 'premium' ? 0.6 : 1,
                  transition: 'border-color .15s, transform .1s',
                  position: 'relative',
                }}
              >
                {/* Badge */}
                {plan.badge && (
                  <div style={{
                    position: 'absolute', top: -10, right: 14,
                    fontSize: 10, fontWeight: 600, padding: '2px 8px',
                    borderRadius: 4,
                    background: plan.id === 'byok' ? 'rgba(127,119,221,.15)' : 'rgba(239,159,39,.15)',
                    color: plan.accent,
                    border: `1px solid ${plan.accent}40`,
                  }}>
                    {plan.badge}
                  </div>
                )}

                {/* Icon */}
                <div style={{
                  width: 40, height: 40, borderRadius: 8, marginBottom: 12,
                  display: 'flex', alignItems: 'center', justifyContent: 'center',
                  background: `${plan.accent}15`,
                  color: plan.accent,
                }}>
                  {plan.icon}
                </div>

                <div style={{ fontSize: 15, fontWeight: 600, marginBottom: 4 }}>{plan.title}</div>
                <div style={{ fontSize: 12, color: 'var(--text3)', marginBottom: 16 }}>{plan.subtitle}</div>

                {/* Features */}
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  {plan.features.map((f, i) => (
                    <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 12, color: 'var(--text2)' }}>
                      <div style={{ width: 5, height: 5, borderRadius: '50%', background: plan.accent, flexShrink: 0 }} />
                      {f}
                    </div>
                  ))}
                </div>

                {/* CTA */}
                {plan.id !== 'premium' && (
                  <div style={{
                    display: 'flex', alignItems: 'center', justifyContent: 'flex-end',
                    marginTop: 18, gap: 4, fontSize: 12, color: plan.accent, fontWeight: 500,
                  }}>
                    {saving && mode === plan.id ? <Loader size={12} className="spin" /> : (
                      <>{plan.id === 'free' ? 'Boshlash' : 'Kalit kiriting'} <ChevronRight size={14} /></>
                    )}
                  </div>
                )}
              </button>
            ))}
          </div>
        )}

        {/* Step: byok-setup */}
        {step === 'byok-setup' && (
          <div className="card" style={{ maxWidth: 480, margin: '0 auto', borderColor: 'var(--border2)' }}>
            {/* How to get */}
            <div style={{
              display: 'flex', alignItems: 'flex-start', gap: 10,
              padding: '12px 14px', background: 'rgba(127,119,221,.06)',
              border: '1px solid rgba(127,119,221,.2)', borderRadius: 8, marginBottom: 20,
              fontSize: 12, color: 'var(--text2)', lineHeight: 1.7,
            }}>
              <Key size={14} color="#7F77DD" style={{ marginTop: 2, flexShrink: 0 }} />
              <div>
                Kalitni <a href="https://console.anthropic.com/account/keys" target="_blank" rel="noreferrer"
                  style={{ color: '#7F77DD', textDecoration: 'none', fontWeight: 500 }}>
                  console.anthropic.com <ExternalLink size={10} />
                </a> dan oling.
                Yangi hisob uchun <strong style={{ fontWeight: 500 }}>$5 bepul kredit</strong> beriladi — 50-100 ta skan uchun yetadi.
              </div>
            </div>

            <div style={{ marginBottom: 16 }}>
              <label className="input-label">Anthropic API kaliti</label>
              <div style={{ position: 'relative' }}>
                <input
                  className="input"
                  type={showKey ? 'text' : 'password'}
                  placeholder="sk-ant-api03-..."
                  value={apiKey}
                  onChange={e => setApiKey(e.target.value)}
                  style={{ fontFamily: 'var(--mono)', fontSize: 13, paddingRight: 72 }}
                  autoFocus
                />
                <button
                  type="button"
                  onClick={() => setShowKey(!showKey)}
                  style={{
                    position: 'absolute', right: 10, top: '50%', transform: 'translateY(-50%)',
                    background: 'transparent', border: 'none', color: 'var(--text3)',
                    fontSize: 11, cursor: 'pointer', padding: '2px 4px',
                  }}
                >
                  {showKey ? 'Yashir' : "Ko'rsat"}
                </button>
              </div>
            </div>

            {error && (
              <div style={{ padding: '8px 12px', background: 'rgba(255,82,82,.08)', border: '1px solid rgba(255,82,82,.2)', borderRadius: 8, fontSize: 12, color: 'var(--red)', marginBottom: 14 }}>
                {error}
              </div>
            )}

            <div style={{ display: 'flex', gap: 10 }}>
              <button
                className="btn btn-ghost"
                onClick={() => setStep('choose')}
                style={{ fontSize: 13 }}
              >
                ← Orqaga
              </button>
              <button
                className="btn btn-primary"
                onClick={handleSaveKey}
                disabled={!apiKey.startsWith('sk-ant-') || saving}
                style={{ flex: 1, justifyContent: 'center', fontSize: 13 }}
              >
                {saving ? <><Loader size={13} className="spin" /> Saqlanmoqda...</> : 'Saqlash va boshlash →'}
              </button>
            </div>

            <div style={{ marginTop: 14, paddingTop: 14, borderTop: '1px solid var(--border)' }}>
              <button
                onClick={() => finishOnboarding('free')}
                style={{ background: 'transparent', border: 'none', color: 'var(--text3)', fontSize: 12, cursor: 'pointer', textDecoration: 'underline' }}
              >
                Hozircha o'tkazib yuborish (bepul rejimda davom etish)
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
