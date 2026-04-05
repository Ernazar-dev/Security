import { Outlet, NavLink, useNavigate } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'
import { useLang, type Lang } from '../i18n/LangContext'
import {
  Shield, LayoutDashboard, Plus, LogOut, Settings,
  Github, Crosshair, Radio, BarChart2, ChevronRight,
} from 'lucide-react'

const LANG_FLAGS: Record<Lang, string> = { uz: '🇺🇿', ru: '🇷🇺', en: '🇬🇧' }
const LANG_LABELS: Record<Lang, string> = { uz: "O'Z", ru: 'РУ', en: 'EN' }

export default function Layout() {
  const { user, logout } = useAuth()
  const { lang, setLang, t } = useLang()
  const navigate = useNavigate()

  const handleLogout = () => { logout(); navigate('/login') }

  const initials = user?.name
    ? user.name.split(' ').map(w => w[0]).join('').slice(0, 2).toUpperCase()
    : user?.email?.[0]?.toUpperCase() ?? '?'

  return (
    <div style={{ display: 'flex', height: '100vh', overflow: 'hidden', position: 'relative', zIndex: 1 }}>
      <aside style={{
        width: 220,
        background: 'var(--bg1)',
        borderRight: '1px solid var(--border)',
        display: 'flex',
        flexDirection: 'column',
        flexShrink: 0,
        position: 'relative',
        zIndex: 2,
      }}>
        <div style={{
          position: 'absolute',
          top: 0, bottom: 0, right: -1,
          width: 1,
          background: 'linear-gradient(to bottom, transparent, var(--accent2) 30%, var(--accent2) 70%, transparent)',
          opacity: .25,
        }} />

        <div style={{
          padding: '16px 16px 14px',
          borderBottom: '1px solid var(--border)',
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <div style={{
              width: 34, height: 34,
              background: 'linear-gradient(135deg, var(--accent2), var(--accent))',
              borderRadius: 7,
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              boxShadow: '0 0 16px rgba(5,217,232,.2)',
              flexShrink: 0,
            }}>
              <Shield size={16} color="#040810" strokeWidth={2.5} />
            </div>
            <div style={{ minWidth: 0 }}>
              <div style={{
                fontSize: 13, fontWeight: 700,
                letterSpacing: '.01em', lineHeight: 1.2,
                color: 'var(--text)',
              }}>
                DefenseAI
              </div>
              <div style={{
                fontSize: 9, color: 'var(--accent)',
                fontFamily: 'var(--mono)',
                letterSpacing: '.14em',
                marginTop: 1,
              }}>
                
              </div>
            </div>
          </div>
        </div>

        {/* Nav */}
        <nav style={{ flex: 1, padding: '8px 0', overflowY: 'auto' }}>
          <div style={{ padding: '8px 16px 4px' }}>
            <span className="section-label" style={{ fontSize: 9 }}>Menyu</span>
          </div>
          <NavItem to="/dashboard"  icon={<LayoutDashboard size={14} />} label={t('dashboard')} />
          <NavItem to="/scans/new"  icon={<Plus size={14} />}            label={t('newScan')} highlight />
          <NavItem to="/github"     icon={<Github size={14} />}          label="GitHub" />
          <NavItem to="/pentest"    icon={<Crosshair size={14} />}       label="Pentest" />
          <NavItem to="/proxy"      icon={<Radio size={14} />}           label="Proxy" />

          <div style={{ padding: '12px 16px 4px', marginTop: 4 }}>
            <span className="section-label" style={{ fontSize: 9 }}>Tahlil</span>
          </div>
          <NavItem to="/analytics"  icon={<BarChart2 size={14} />}       label="Analitika" />

          <div style={{ padding: '12px 16px 4px', marginTop: 4 }}>
            <span className="section-label" style={{ fontSize: 9 }}>Tizim</span>
          </div>
          <NavItem to="/settings"   icon={<Settings size={14} />}        label={t('settings')} />
        </nav>

        {/* Language switcher */}
        <div style={{
          padding: '10px 12px',
          borderTop: '1px solid var(--border)',
        }}>
          <div style={{
            fontSize: 9, color: 'var(--text4)',
            letterSpacing: '.08em', textTransform: 'uppercase',
            fontFamily: 'var(--mono)',
            marginBottom: 6,
          }}>
            Til
          </div>
          <div style={{ display: 'flex', gap: 4 }}>
            {(['uz', 'ru', 'en'] as Lang[]).map(l => (
              <button
                key={l}
                onClick={() => setLang(l)}
                style={{
                  flex: 1,
                  padding: '5px 4px',
                  borderRadius: 4,
                  border: `1px solid ${lang === l ? 'var(--accent2)' : 'var(--border)'}`,
                  background: lang === l ? 'rgba(5,217,232,.1)' : 'transparent',
                  color: lang === l ? 'var(--accent)' : 'var(--text3)',
                  fontSize: 10,
                  fontWeight: 600,
                  cursor: 'pointer',
                  transition: 'all .15s',
                  letterSpacing: '.03em',
                  fontFamily: 'var(--mono)',
                }}
              >
                {LANG_FLAGS[l]}
              </button>
            ))}
          </div>
        </div>

        {/* User */}
        <div style={{
          padding: '10px 12px 14px',
          borderTop: '1px solid var(--border)',
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8 }}>
            {/* Avatar */}
            <div style={{
              width: 30, height: 30,
              background: 'linear-gradient(135deg, var(--bg3), var(--bg4))',
              borderRadius: 6,
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              fontSize: 11, fontWeight: 700, color: 'var(--accent)',
              border: '1px solid var(--border2)',
              flexShrink: 0,
              fontFamily: 'var(--mono)',
            }}>
              {initials}
            </div>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{
                fontSize: 12, fontWeight: 600,
                overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                color: 'var(--text)',
              }}>
                {user?.name ?? user?.email}
              </div>
              <div style={{
                fontSize: 10, color: 'var(--text3)',
                fontFamily: 'var(--mono)',
                letterSpacing: '.04em',
              }}>
                {user?.plan?.toUpperCase() ?? 'FREE'}
              </div>
            </div>
          </div>
          <button
            className="btn btn-ghost"
            style={{
              width: '100%',
              justifyContent: 'flex-start',
              padding: '6px 8px',
              fontSize: 12,
              color: 'var(--text3)',
            }}
            onClick={handleLogout}
          >
            <LogOut size={12} />
            {t('logout')}
          </button>
        </div>
      </aside>

      {/* ── Main content ──────────────────────────────────────── */}
      <main style={{
        flex: 1,
        overflow: 'auto',
        position: 'relative',
        zIndex: 1,
      }}>
        <Outlet />
      </main>
    </div>
  )
}

function NavItem({
  to, icon, label, highlight,
}: {
  to: string
  icon: React.ReactNode
  label: string
  highlight?: boolean
}) {
  return (
    <NavLink
      to={to}
      style={({ isActive }) => ({
        display: 'flex',
        alignItems: 'center',
        gap: 8,
        padding: '7px 16px',
        fontSize: 13,
        fontWeight: isActive ? 600 : 400,
        color: isActive ? 'var(--accent)' : highlight ? 'var(--text)' : 'var(--text2)',
        background: isActive ? 'rgba(5,217,232,.07)' : 'transparent',
        borderLeft: `2px solid ${isActive ? 'var(--accent)' : 'transparent'}`,
        transition: 'all .12s',
        textDecoration: 'none',
        letterSpacing: isActive ? '.01em' : 0,
      })}
    >
      {icon}
      <span style={{ flex: 1 }}>{label}</span>
    </NavLink>
  )
}