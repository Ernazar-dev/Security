import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  User, Key, Copy, Check, RefreshCw, Loader, Download,
  Shield, Bell, Link2, Monitor, Trash2, ExternalLink,
  Eye, EyeOff, MessageCircle, GitBranch, Trello,
  CheckCircle,
} from 'lucide-react'
import { api, authApi, scansApi, settingsApi, integrationsApi } from '../api/client'
import { useAuth } from '../context/AuthContext'


function Section({ icon, title, children }: {
  icon: React.ReactNode; title: string; children: React.ReactNode
}) {
  return (
    <section style={{
      background: 'var(--bg2)', border: '1px solid var(--border)',
      borderRadius: 10, padding: '20px 22px', marginBottom: 12,
    }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 18 }}>
        {icon}
        <h2 style={{ fontSize: 13, fontWeight: 600 }}>{title}</h2>
      </div>
      {children}
    </section>
  )
}

function InfoRow({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '7px 0', borderBottom: '1px solid var(--border)' }}>
      <span style={{ fontSize: 12, color: 'var(--text3)' }}>{label}</span>
      <span style={{ fontSize: 12, fontFamily: mono ? 'var(--mono)' : 'inherit', color: 'var(--text2)' }}>{value}</span>
    </div>
  )
}

function ToggleSwitch({ checked, onChange, label, sub }: {
  checked: boolean; onChange: (v: boolean) => void; label: string; sub?: string
}) {
  return (
    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '10px 0', borderBottom: '1px solid var(--border)' }}>
      <div>
        <div style={{ fontSize: 13, fontWeight: 500 }}>{label}</div>
        {sub && <div style={{ fontSize: 11, color: 'var(--text3)', marginTop: 2 }}>{sub}</div>}
      </div>
      <button
        onClick={() => onChange(!checked)}
        style={{
          width: 40, height: 22, borderRadius: 11,
          background: checked ? 'var(--accent)' : 'var(--border2)',
          border: 'none', cursor: 'pointer', position: 'relative', transition: 'background .2s',
        }}
      >
        <div style={{
          position: 'absolute', top: 3, left: checked ? 21 : 3,
          width: 16, height: 16, borderRadius: '50%', background: '#fff',
          transition: 'left .2s',
        }} />
      </button>
    </div>
  )
}

function SaveBtn({ loading, saved, disabled, onClick, label = 'Saqlash' }: {
  loading: boolean; saved: boolean; disabled?: boolean; onClick: () => void; label?: string
}) {
  return (
    <button className="btn btn-primary" style={{ fontSize: 12, padding: '7px 16px' }}
      onClick={onClick} disabled={loading || disabled}>
      {loading ? <><Loader size={12} className="spin" /> Saqlanmoqda...</> :
       saved   ? <><Check size={12} /> Saqlandi</> : label}
    </button>
  )
}

function download(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const a   = document.createElement('a')
  a.href = url; a.download = filename; a.click()
  URL.revokeObjectURL(url)
}

// ─── Asosiy komponent ─────────────────────────────────────────────────────────

export default function SettingsPage() {
  const { user, refreshUser, logout } = useAuth()
  
  // ── Profil ──────────────────────────────────────────────────────────────────
  const [name, setName]           = useState(user?.name ?? '')
  const [nameSaving, setNameSaving] = useState(false)
  const [nameSaved, setNameSaved] = useState(false)

  // ── Parol ───────────────────────────────────────────────────────────────────
  const [curPw, setCurPw]         = useState('')
  const [newPw, setNewPw]         = useState('')
  const [confPw, setConfPw]       = useState('')
  const [showPw, setShowPw]       = useState(false)
  const [pwSaving, setPwSaving]   = useState(false)
  const [pwError, setPwError]     = useState('')
  const [pwSaved, setPwSaved]     = useState(false)

  // ── AI key ──────────────────────────────────────────────────────────────────
  const [aiKey, setAiKey]           = useState('')
  const [showAiKey, setShowAiKey]   = useState(false)
  const [aiKeySaving, setAiKeySaving] = useState(false)
  const [aiKeySaved, setAiKeySaved] = useState(false)

  // ── API key ─────────────────────────────────────────────────────────────────
  const [newApiKey, setNewApiKey]   = useState<string | null>(null)
  const [rotating, setRotating]     = useState(false)
  const [copied, setCopied]         = useState(false)

  // ── Telegram verify ─────────────────────────────────────────────────────────
  const [tgChatId, setTgChatId]     = useState('')
  const [tgVerifying, setTgVerifying] = useState(false)
  const [tgResult, setTgResult]     = useState<'ok' | 'err' | null>(null)

  // ── Jira ────────────────────────────────────────────────────────────────────
  const [jiraOpen, setJiraOpen]     = useState(false)
  const [jiraForm, setJiraForm]     = useState({ host: '', email: '', token: '', projectKey: '', issueType: 'Bug' })
  const [jiraSaving, setJiraSaving] = useState(false)
  const [jiraTesting, setJiraTesting] = useState(false)
  const [jiraTestRes, setJiraTestRes] = useState<{ ok: boolean; msg: string } | null>(null)

  // ── GitHub ──────────────────────────────────────────────────────────────────
  const [ghOpen, setGhOpen]         = useState(false)
  const [ghForm, setGhForm]         = useState({ owner: '', repo: '', token: '' })
  const [ghSaving, setGhSaving]     = useState(false)
  const [ghTesting, setGhTesting]   = useState(false)
  const [ghTestRes, setGhTestRes]   = useState<{ ok: boolean; msg: string } | null>(null)

  // ── Queries ─────────────────────────────────────────────────────────────────

  const { data: aiKeyData, refetch: refetchAiKey } = useQuery({
    queryKey: ['ai-key'],
    queryFn:  () => authApi.getAiKey().then(r => r.data),
    staleTime: 60_000,
  })

  const { data: meData } = useQuery({
    queryKey: ['me'],
    queryFn:  () => authApi.me().then(r => r.data),
    staleTime: 30_000,
  })

  const { data: sessionsData, refetch: refetchSessions } = useQuery({
    queryKey: ['sessions'],
    queryFn:  () => authApi.sessions().then(r => r.data),
    staleTime: 30_000,
  })

  const { data: settingsData, refetch: refetchSettings } = useQuery({
    queryKey: ['user-settings'],
    queryFn:  () => settingsApi.get().then(r => r.data),
    staleTime: 30_000,
  })

  const { data: tgBotData } = useQuery({
    queryKey: ['telegram-bot'],
    queryFn:  () => settingsApi.telegramBot().then(r => r.data),
    staleTime: 60_000,
  })

  const { data: integrData, refetch: refetchIntegr } = useQuery({
    queryKey: ['integrations'],
    queryFn:  () => integrationsApi.list().then(r => r.data),
    staleTime: 30_000,
  })

  const currentUser = meData?.user ?? user
  const settings    = settingsData?.settings ?? {}
  const jiraActive  = integrData?.integrations.find(i => i.type === 'jira' && i.is_active)
  const ghActive    = integrData?.integrations.find(i => i.type === 'github' && i.is_active)

  // ── Handlers ─────────────────────────────────────────────────────────────────

  const saveName = async () => {
    if (!name.trim()) return
    setNameSaving(true)
    try {
      await authApi.updateProfile(name.trim())
      await refreshUser()
      setNameSaved(true)
      setTimeout(() => setNameSaved(false), 2000)
    } finally { setNameSaving(false) }
  }

  const savePassword = async () => {
    setPwError('')
    if (newPw !== confPw) { setPwError('Parollar mos emas'); return }
    if (newPw.length < 8)  { setPwError('Kamida 8 ta belgi'); return }
    setPwSaving(true)
    try {
      await authApi.changePassword(curPw, newPw)
      setCurPw(''); setNewPw(''); setConfPw('')
      setPwSaved(true)
      setTimeout(() => setPwSaved(false), 2000)
    } catch (e: any) {
      setPwError(e?.response?.data?.error ?? 'Joriy parol noto\'g\'ri')
    } finally { setPwSaving(false) }
  }

  const saveAiKey = async (remove = false) => {
    setAiKeySaving(true)
    try {
      await authApi.saveAiKey(remove ? null : aiKey)
      setAiKey(''); setAiKeySaved(true)
      refetchAiKey()
      setTimeout(() => setAiKeySaved(false), 2000)
    } finally { setAiKeySaving(false) }
  }

  const changeMode = async (mode: 'free' | 'byok' | 'premium') => {
    await api.put('/api/auth/ai-mode', { mode })
    await refreshUser()
  }

  const rotateApiKey = async () => {
    if (!confirm('API kalitni yangilash barcha mavjud integratsiyalarni uzadi. Davom etasizmi?')) return
    setRotating(true)
    try {
      const { data } = await authApi.rotateKey()
      setNewApiKey(data.api_key)
    } finally { setRotating(false) }
  }

  const copyKey = async (text: string) => {
    await navigator.clipboard.writeText(text)
    setCopied(true); setTimeout(() => setCopied(false), 1500)
  }

  const updateSetting = async (key: string, value: any) => {
    await settingsApi.update({ [key]: value })
    refetchSettings()
  }

  const verifyTelegram = async () => {
    if (!tgChatId.trim()) return
    setTgVerifying(true); setTgResult(null)
    try {
      await settingsApi.verifyTelegram(tgChatId.trim())
      setTgResult('ok'); setTgChatId('')
      refetchSettings()
    } catch { setTgResult('err') }
    finally { setTgVerifying(false) }
  }

  const revokeSession = async (id: string) => {
    await authApi.revokeSession(id)
    refetchSessions()
  }

  const saveJira = async () => {
    setJiraSaving(true)
    try {
      await integrationsApi.saveJira(jiraForm)
      setJiraOpen(false)
      refetchIntegr()
    } finally { setJiraSaving(false) }
  }

  const testJira = async () => {
    setJiraTesting(true); setJiraTestRes(null)
    try {
      const { data } = await integrationsApi.test('jira')
      setJiraTestRes({ ok: true, msg: `✓ ${data.user} — ${data.project}` })
    } catch (e: any) {
      setJiraTestRes({ ok: false, msg: e?.response?.data?.error ?? 'Ulanish xatosi' })
    } finally { setJiraTesting(false) }
  }

  const saveGithub = async () => {
    setGhSaving(true)
    try {
      await integrationsApi.saveGithub(ghForm)
      setGhOpen(false)
      refetchIntegr()
    } finally { setGhSaving(false) }
  }

  const testGithub = async () => {
    setGhTesting(true); setGhTestRes(null)
    try {
      const { data } = await integrationsApi.test('github')
      setGhTestRes({ ok: true, msg: `✓ ${data.user} — ${data.repo}` })
    } catch (e: any) {
      setGhTestRes({ ok: false, msg: e?.response?.data?.error ?? 'Ulanish xatosi' })
    } finally { setGhTesting(false) }
  }

  const exportJson = async () => {
    const { data } = await scansApi.list(100, 0)
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
    download(blob, 'scans-export.json')
  }

  const exportCsv = async () => {
    const { data } = await scansApi.list(100, 0)
    const rows = [
      ['ID', 'Target', 'Status', 'Progress', 'Created'],
      ...data.scans.map(s => [s.id, s.target_url ?? '', s.status, String(s.progress), new Date(s.created_at).toISOString()]),
    ]
    const csv = rows.map(r => r.map(v => `"${v}"`).join(',')).join('\n')
    download(new Blob([csv], { type: 'text/csv' }), 'scans-export.csv')
  }

  // ─── Render ───────────────────────────────────────────────────────────────────

  const inputStyle: React.CSSProperties = {
    width: '100%', padding: '9px 12px',
    background: 'var(--bg3)', border: '1px solid var(--border)',
    borderRadius: 6, color: 'var(--text)', fontSize: 13, outline: 'none',
  }

  return (
    <div style={{ padding: '26px 28px', maxWidth: 640 }}>
      <h1 style={{ fontSize: 20, fontWeight: 700, marginBottom: 20 }}>Sozlamalar</h1>

      {/* ── 1. Profil ─────────────────────────────────────────────────────── */}
      <Section icon={<User size={15} color="var(--accent)" />} title="Profil">
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div>
            <label style={{ fontSize: 12, color: 'var(--text2)', display: 'block', marginBottom: 5 }}>Ism</label>
            <input style={inputStyle} value={name} onChange={e => setName(e.target.value)} placeholder="Ismingiz" />
          </div>
          <div>
            <label style={{ fontSize: 12, color: 'var(--text2)', display: 'block', marginBottom: 5 }}>Email</label>
            <input style={{ ...inputStyle, opacity: .6, cursor: 'not-allowed' }} value={currentUser?.email ?? ''} disabled />
          </div>
          <SaveBtn loading={nameSaving} saved={nameSaved} disabled={!name.trim()} onClick={saveName} />
        </div>
        <div style={{ marginTop: 14, paddingTop: 14, borderTop: '1px solid var(--border)' }}>
          <InfoRow label="Plan" value={currentUser?.plan ?? 'free'} />
          <InfoRow label="A'zo bo'lingan sana" value={currentUser?.created_at ? new Date(currentUser.created_at).toLocaleDateString('uz-UZ') : '—'} />
        </div>
      </Section>

      {/* ── 2. Xavfsizlik ─────────────────────────────────────────────────── */}
      <Section icon={<Shield size={15} color="var(--accent)" />} title="Xavfsizlik">

        {/* Parol o'zgartirish */}
        <div style={{ marginBottom: 18 }}>
          <div style={{ fontSize: 12, fontWeight: 500, color: 'var(--text2)', marginBottom: 10 }}>Parol o'zgartirish</div>
          {pwError && (
            <div style={{ padding: '8px 12px', background: 'rgba(255,82,82,.08)', border: '1px solid rgba(255,82,82,.2)', borderRadius: 6, color: 'var(--red)', fontSize: 12, marginBottom: 10 }}>
              {pwError}
            </div>
          )}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div style={{ position: 'relative' }}>
              <input type={showPw ? 'text' : 'password'} style={{ ...inputStyle, paddingRight: 70 }}
                placeholder="Joriy parol" value={curPw} onChange={e => setCurPw(e.target.value)} />
              <button type="button" onClick={() => setShowPw(!showPw)}
                style={{ position: 'absolute', right: 10, top: '50%', transform: 'translateY(-50%)', background: 'none', border: 'none', color: 'var(--text3)', fontSize: 11, cursor: 'pointer' }}>
                {showPw ? <EyeOff size={13} /> : <Eye size={13} />}
              </button>
            </div>
            <input type={showPw ? 'text' : 'password'} style={inputStyle}
              placeholder="Yangi parol (kamida 8 belgi)" value={newPw} onChange={e => setNewPw(e.target.value)} />
            <input type={showPw ? 'text' : 'password'}
              style={{ ...inputStyle, borderColor: confPw && confPw !== newPw ? 'var(--red)' : 'var(--border)' }}
              placeholder="Yangi parolni tasdiqlash" value={confPw} onChange={e => setConfPw(e.target.value)} />
            <SaveBtn loading={pwSaving} saved={pwSaved} disabled={!curPw || !newPw || newPw !== confPw} onClick={savePassword} label="Parolni o'zgartirish" />
          </div>
        </div>

        {/* Aktiv sessiyalar */}
        <div>
          <div style={{ fontSize: 12, fontWeight: 500, color: 'var(--text2)', marginBottom: 10 }}>
            Aktiv sessiyalar ({sessionsData?.sessions.length ?? 0})
          </div>
          {(sessionsData?.sessions ?? []).map(s => (
            <div key={s.id} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '8px 0', borderBottom: '1px solid var(--border)' }}>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
                  <Monitor size={12} color="var(--text3)" />
                  <span style={{ color: 'var(--text2)' }}>{s.userAgent?.slice(0, 40) ?? 'Noma\'lum qurilma'}...</span>
                </div>
                <div style={{ fontSize: 11, color: 'var(--text3)', marginTop: 2 }}>
                  {s.ip ?? '—'} · {new Date(s.createdAt).toLocaleDateString('uz-UZ')}
                </div>
              </div>
              <button className="btn btn-ghost" style={{ fontSize: 11, padding: '4px 10px', color: 'var(--red)' }}
                onClick={() => revokeSession(s.id)}>
                <Trash2 size={11} /> Tugatish
              </button>
            </div>
          ))}
          {(sessionsData?.sessions.length ?? 0) > 1 && (
            <button className="btn btn-ghost" style={{ fontSize: 12, marginTop: 8, color: 'var(--red)' }}
              onClick={() => { logout(); window.location.href = '/login' }}>
              Barcha sessiyalarni tugatish
            </button>
          )}
        </div>
      </Section>

      {/* ── 3. AI rejimi ──────────────────────────────────────────────────── */}
      <Section icon={<span style={{ fontSize: 15 }}>⚡</span>} title="AI rejimi">
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 8, marginBottom: 14 }}>
          {([
            { id: 'free',    label: 'Bepul',        sub: 'AI tahlilsiz',      color: 'var(--text3)' },
            { id: 'byok',    label: "O'z kalitim",  sub: 'API kalit kiriting', color: '#7F77DD' },
            { id: 'premium', label: 'Premium',       sub: 'Tez orada',         color: '#EF9F27', disabled: true },
          ] as any[]).map(m => (
            <button key={m.id} onClick={() => !m.disabled && changeMode(m.id)} disabled={m.disabled}
              style={{
                padding: '10px 12px', borderRadius: 8, textAlign: 'left',
                border: `1px solid ${currentUser?.ai_mode === m.id ? m.color : 'var(--border)'}`,
                background: currentUser?.ai_mode === m.id ? `${m.color}18` : 'var(--bg3)',
                cursor: m.disabled ? 'not-allowed' : 'pointer', opacity: m.disabled ? 0.5 : 1,
              }}>
              <div style={{ fontSize: 12, fontWeight: 600, color: currentUser?.ai_mode === m.id ? m.color : 'var(--text)', marginBottom: 2 }}>{m.label}</div>
              <div style={{ fontSize: 11, color: 'var(--text3)' }}>{m.sub}</div>
            </button>
          ))}
        </div>

        {/* Anthropic key */}
        {aiKeyData?.hasKey ? (
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '9px 12px', background: 'rgba(0,230,118,.06)', border: '1px solid rgba(0,230,118,.15)', borderRadius: 6, marginBottom: 10 }}>
            <CheckCircle size={14} color="var(--green)" />
            <span style={{ fontSize: 12, fontFamily: 'var(--mono)', flex: 1, color: 'var(--text2)' }}>{aiKeyData.masked}</span>
            <button className="btn btn-ghost" style={{ fontSize: 11, padding: '3px 8px', color: 'var(--red)' }}
              onClick={() => saveAiKey(true)} disabled={aiKeySaving}>O'chirish</button>
          </div>
        ) : null}

        <div style={{ display: 'flex', gap: 8 }}>
          <div style={{ position: 'relative', flex: 1 }}>
            <input type={showAiKey ? 'text' : 'password'} style={{ ...inputStyle, paddingRight: 70, fontFamily: 'var(--mono)', fontSize: 12 }}
              placeholder="sk-ant-api03-..." value={aiKey} onChange={e => setAiKey(e.target.value)} />
            <button type="button" onClick={() => setShowAiKey(!showAiKey)}
              style={{ position: 'absolute', right: 8, top: '50%', transform: 'translateY(-50%)', background: 'none', border: 'none', color: 'var(--text3)', fontSize: 11, cursor: 'pointer' }}>
              {showAiKey ? 'Yashir' : "Ko'rsat"}
            </button>
          </div>
          <button className="btn btn-primary" style={{ fontSize: 12, padding: '7px 14px' }}
            disabled={!aiKey.startsWith('sk-ant-') || aiKeySaving} onClick={() => saveAiKey(false)}>
            {aiKeySaved ? '✓' : aiKeySaving ? '...' : 'Saqlash'}
          </button>
        </div>
        <p style={{ fontSize: 11, color: 'var(--text3)', marginTop: 6 }}>
          Olish: <a href="https://console.anthropic.com" target="_blank" rel="noreferrer" style={{ color: 'var(--accent)' }}>console.anthropic.com</a>
        </p>
      </Section>

      {/* ── 4. Notification ───────────────────────────────────────────────── */}
      <Section icon={<Bell size={15} color="var(--accent)" />} title="Bildirishnomalar">
        <ToggleSwitch
          checked={settings.notification_email ?? false}
          onChange={v => updateSetting('notification_email', v)}
          label="Email bildirishnoma"
          sub="Skan tugaganda email yuboriladi"
        />
        <ToggleSwitch
          checked={settings.notify_on_critical ?? true}
          onChange={v => updateSetting('notify_on_critical', v)}
          label="Kritik zaiflik — darhol xabar"
          sub="Kritik zaiflik topilganda hoziroq bildiriladi"
        />
        <ToggleSwitch
          checked={settings.weekly_report ?? false}
          onChange={v => updateSetting('weekly_report', v)}
          label="Haftalik hisobot"
          sub="Har dushanba kuni haftalik statistika"
        />

        {/* Telegram */}
        <div style={{ marginTop: 14, paddingTop: 14, borderTop: '1px solid var(--border)' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 10 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 13, fontWeight: 500 }}>
              <MessageCircle size={14} color="#29B6F6" />
              Telegram bildirishnoma
            </div>
            {settings.telegram_chat_id && (
              <span style={{ fontSize: 11, color: 'var(--green)', background: 'rgba(0,230,118,.1)', padding: '2px 8px', borderRadius: 3 }}>
                ✓ Ulangan
              </span>
            )}
          </div>

          {settings.telegram_chat_id ? (
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span style={{ fontSize: 12, color: 'var(--text2)', fontFamily: 'var(--mono)', flex: 1 }}>
                Chat ID: {settings.telegram_chat_id}
              </span>
              <ToggleSwitch
                checked={settings.notification_telegram ?? false}
                onChange={v => updateSetting('notification_telegram', v)}
                label="" sub=""
              />
              <button className="btn btn-ghost" style={{ fontSize: 11, padding: '4px 10px', color: 'var(--red)' }}
                onClick={() => settingsApi.disconnectTelegram().then(() => refetchSettings())}>
                Uzish
              </button>
            </div>
          ) : (
            <>
              {tgBotData?.configured && tgBotData.startUrl && (
                <a href={tgBotData.startUrl} target="_blank" rel="noreferrer"
                  style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12, color: '#29B6F6', textDecoration: 'none', marginBottom: 8 }}>
                  <ExternalLink size={12} /> @{tgBotData.username} — Botga o'tish va /start bosish
                </a>
              )}
              <div style={{ display: 'flex', gap: 8 }}>
                <input style={{ ...inputStyle, fontFamily: 'var(--mono)', fontSize: 12 }}
                  placeholder="Chat ID (masalan: 123456789)" value={tgChatId} onChange={e => setTgChatId(e.target.value)} />
                <button className="btn btn-primary" style={{ fontSize: 12, padding: '7px 14px', flexShrink: 0 }}
                  disabled={!tgChatId.trim() || tgVerifying} onClick={verifyTelegram}>
                  {tgVerifying ? <Loader size={12} className="spin" /> : 'Ulash'}
                </button>
              </div>
              {tgResult === 'ok' && <div style={{ fontSize: 12, color: 'var(--green)', marginTop: 6 }}>✓ Muvaffaqiyatli ulandi!</div>}
              {tgResult === 'err' && <div style={{ fontSize: 12, color: 'var(--red)', marginTop: 6 }}>Xato. Chat ID noto'g'ri yoki botga /start yozmadingiz.</div>}
              {!tgBotData?.configured && (
                <div style={{ fontSize: 11, color: 'var(--text3)', marginTop: 6 }}>
                  ⚠ TELEGRAM_BOT_TOKEN sozlanmagan. .env ga qo'shing.
                </div>
              )}
            </>
          )}
        </div>
      </Section>

      {/* ── 5. Integratsiyalar ─────────────────────────────────────────────── */}
      <Section icon={<Link2 size={15} color="var(--accent)" />} title="Integratsiyalar">

        {/* Jira */}
        <div style={{ marginBottom: 14 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 8 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 13, fontWeight: 500 }}>
              <Trello size={14} color="#0052CC" /> Jira
              {jiraActive && <span style={{ fontSize: 11, color: 'var(--green)', background: 'rgba(0,230,118,.1)', padding: '2px 8px', borderRadius: 3 }}>Faol</span>}
            </div>
            <div style={{ display: 'flex', gap: 6 }}>
              {jiraActive && (
                <button className="btn btn-ghost" style={{ fontSize: 11, padding: '4px 10px' }}
                  onClick={testJira} disabled={jiraTesting}>
                  {jiraTesting ? <Loader size={10} className="spin" /> : 'Test'}
                </button>
              )}
              <button className="btn btn-ghost" style={{ fontSize: 11, padding: '4px 10px' }}
                onClick={() => setJiraOpen(!jiraOpen)}>
                {jiraOpen ? 'Yopish' : jiraActive ? 'Tahrirlash' : 'Ulash'}
              </button>
              {jiraActive && (
                <button className="btn btn-ghost" style={{ fontSize: 11, padding: '4px 10px', color: 'var(--red)' }}
                  onClick={() => integrationsApi.remove('jira').then(() => refetchIntegr())}>
                  <Trash2 size={11} />
                </button>
              )}
            </div>
          </div>
          {jiraTestRes && (
            <div style={{ fontSize: 12, color: jiraTestRes.ok ? 'var(--green)' : 'var(--red)', marginBottom: 8 }}>
              {jiraTestRes.msg}
            </div>
          )}
          {jiraOpen && (
            <div style={{ background: 'var(--bg3)', border: '1px solid var(--border)', borderRadius: 8, padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: 8 }}>
              {[
                { key: 'host', label: 'Jira URL', placeholder: 'https://company.atlassian.net' },
                { key: 'email', label: 'Email', placeholder: 'you@company.com' },
                { key: 'token', label: 'API Token', placeholder: 'Atlassian API token', type: 'password' },
                { key: 'projectKey', label: 'Loyiha kaliti', placeholder: 'PROJ' },
                { key: 'issueType', label: 'Issue turi', placeholder: 'Bug' },
              ].map(f => (
                <div key={f.key}>
                  <label style={{ fontSize: 11, color: 'var(--text3)', display: 'block', marginBottom: 3 }}>{f.label}</label>
                  <input type={(f as any).type || 'text'} style={{ ...inputStyle, fontSize: 12 }}
                    placeholder={f.placeholder} value={(jiraForm as any)[f.key]}
                    onChange={e => setJiraForm(p => ({ ...p, [f.key]: e.target.value }))} />
                </div>
              ))}
              <div style={{ display: 'flex', gap: 8, marginTop: 4 }}>
                <button className="btn btn-primary" style={{ fontSize: 12 }} onClick={saveJira} disabled={jiraSaving}>
                  {jiraSaving ? 'Saqlanmoqda...' : 'Saqlash'}
                </button>
                <button className="btn btn-ghost" style={{ fontSize: 12 }} onClick={testJira} disabled={jiraTesting}>
                  {jiraTesting ? <Loader size={12} className="spin" /> : 'Ulanishni tekshirish'}
                </button>
              </div>
              {jiraTestRes && (
                <div style={{ fontSize: 12, color: jiraTestRes.ok ? 'var(--green)' : 'var(--red)' }}>{jiraTestRes.msg}</div>
              )}
            </div>
          )}
        </div>

        {/* GitHub */}
        <div>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 8 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 13, fontWeight: 500 }}>
              <GitBranch size={14} /> GitHub Issues
              {ghActive && <span style={{ fontSize: 11, color: 'var(--green)', background: 'rgba(0,230,118,.1)', padding: '2px 8px', borderRadius: 3 }}>Faol</span>}
            </div>
            <div style={{ display: 'flex', gap: 6 }}>
              {ghActive && (
                <button className="btn btn-ghost" style={{ fontSize: 11, padding: '4px 10px' }}
                  onClick={testGithub} disabled={ghTesting}>
                  {ghTesting ? <Loader size={10} className="spin" /> : 'Test'}
                </button>
              )}
              <button className="btn btn-ghost" style={{ fontSize: 11, padding: '4px 10px' }}
                onClick={() => setGhOpen(!ghOpen)}>
                {ghOpen ? 'Yopish' : ghActive ? 'Tahrirlash' : 'Ulash'}
              </button>
              {ghActive && (
                <button className="btn btn-ghost" style={{ fontSize: 11, padding: '4px 10px', color: 'var(--red)' }}
                  onClick={() => integrationsApi.remove('github').then(() => refetchIntegr())}>
                  <Trash2 size={11} />
                </button>
              )}
            </div>
          </div>
          {ghTestRes && (
            <div style={{ fontSize: 12, color: ghTestRes.ok ? 'var(--green)' : 'var(--red)', marginBottom: 8 }}>
              {ghTestRes.msg}
            </div>
          )}
          {ghOpen && (
            <div style={{ background: 'var(--bg3)', border: '1px solid var(--border)', borderRadius: 8, padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: 8 }}>
              {[
                { key: 'owner', label: 'GitHub username / org', placeholder: 'username' },
                { key: 'repo',  label: 'Repository', placeholder: 'repo-name' },
                { key: 'token', label: 'Personal Access Token', placeholder: 'ghp_...', type: 'password' },
              ].map(f => (
                <div key={f.key}>
                  <label style={{ fontSize: 11, color: 'var(--text3)', display: 'block', marginBottom: 3 }}>{f.label}</label>
                  <input type={(f as any).type || 'text'} style={{ ...inputStyle, fontSize: 12 }}
                    placeholder={f.placeholder} value={(ghForm as any)[f.key]}
                    onChange={e => setGhForm(p => ({ ...p, [f.key]: e.target.value }))} />
                </div>
              ))}
              <div style={{ display: 'flex', gap: 8, marginTop: 4 }}>
                <button className="btn btn-primary" style={{ fontSize: 12 }} onClick={saveGithub} disabled={ghSaving}>
                  {ghSaving ? 'Saqlanmoqda...' : 'Saqlash'}
                </button>
                <button className="btn btn-ghost" style={{ fontSize: 12 }} onClick={testGithub} disabled={ghTesting}>
                  {ghTesting ? <Loader size={12} className="spin" /> : 'Ulanishni tekshirish'}
                </button>
              </div>
              {ghTestRes && (
                <div style={{ fontSize: 12, color: ghTestRes.ok ? 'var(--green)' : 'var(--red)' }}>{ghTestRes.msg}</div>
              )}
            </div>
          )}
        </div>
      </Section>

      {/* ── 6. API kalit ──────────────────────────────────────────────────── */}
      <Section icon={<Key size={15} color="var(--accent)" />} title="API Kalit">
        {newApiKey ? (
          <div style={{ marginBottom: 12 }}>
            <div style={{ padding: '10px 12px', background: 'var(--bg3)', border: '1px solid var(--border2)', borderRadius: 6, fontFamily: 'var(--mono)', fontSize: 12, color: 'var(--green)', wordBreak: 'break-all', marginBottom: 8 }}>
              {newApiKey}
            </div>
            <div style={{ fontSize: 11, color: 'var(--orange)', marginBottom: 8 }}>
              ⚠ Bu safar ko'rsatilmoqda — saqlang!
            </div>
            <button className="btn btn-ghost" style={{ fontSize: 12, padding: '6px 12px' }} onClick={() => copyKey(newApiKey)}>
              {copied ? <><Check size={12} /> Nusxalandi</> : <><Copy size={12} /> Nusxalash</>}
            </button>
          </div>
        ) : (
          <div style={{ padding: '10px 12px', background: 'var(--bg3)', border: '1px solid var(--border)', borderRadius: 6, fontFamily: 'var(--mono)', fontSize: 12, color: 'var(--text3)', marginBottom: 12 }}>
            {'•'.repeat(48)}
          </div>
        )}
        <button className="btn btn-ghost" style={{ fontSize: 12, padding: '6px 12px' }} onClick={rotateApiKey} disabled={rotating}>
          {rotating ? <><Loader size={12} className="spin" /> ...</> : <><RefreshCw size={12} /> Kalitni yangilash</>}
        </button>
        <p style={{ fontSize: 11, color: 'var(--text3)', marginTop: 8 }}>
          API kalit orqali <code>Authorization: ApiKey &lt;key&gt;</code> headerida so'rov yuborishingiz mumkin.
        </p>
      </Section>

      {/* ── 7. Eksport ────────────────────────────────────────────────────── */}
      <Section icon={<Download size={15} color="var(--accent)" />} title="Ma'lumotlarni eksport">
        <div style={{ display: 'flex', gap: 8 }}>
          <button className="btn btn-ghost" style={{ fontSize: 12, padding: '6px 14px' }} onClick={exportJson}>
            <Download size={12} /> JSON
          </button>
          <button className="btn btn-ghost" style={{ fontSize: 12, padding: '6px 14px' }} onClick={exportCsv}>
            <Download size={12} /> CSV
          </button>
        </div>
        <p style={{ fontSize: 11, color: 'var(--text3)', marginTop: 8 }}>
          Barcha skanlaringiz tarixi va natijalari yuklab olinadi.
        </p>
      </Section>

    </div>
  )
}
