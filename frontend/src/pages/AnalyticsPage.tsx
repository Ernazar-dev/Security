import { useQuery } from '@tanstack/react-query'
import {
  LineChart, Line, BarChart, Bar, PieChart, Pie, Cell,
  XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid,
} from 'recharts'
import { analyticsApi } from '../api/client'
import { TrendingDown, TrendingUp, Minus } from 'lucide-react'


function StatCard({
  label, value, sub, trend, color = 'var(--accent)',
}: {
  label: string; value: string | number; sub?: string
  trend?: { value: number; improving: boolean }
  color?: string
}) {
  return (
    <div style={{
      background: 'var(--bg2)', border: '1px solid var(--border)',
      borderRadius: 10, padding: '16px 20px',
    }}>
      <div style={{ fontSize: 11, color: 'var(--text2)', marginBottom: 8, textTransform: 'uppercase', letterSpacing: '.06em' }}>
        {label}
      </div>
      <div style={{ fontSize: 28, fontWeight: 600, color, lineHeight: 1 }}>
        {value}
      </div>
      {sub && (
        <div style={{ fontSize: 12, color: 'var(--text3)', marginTop: 4 }}>{sub}</div>
      )}
      {trend && (
        <div style={{
          display: 'flex', alignItems: 'center', gap: 4, marginTop: 8,
          fontSize: 12,
          color: trend.improving ? 'var(--green)' : trend.value === 0 ? 'var(--text3)' : 'var(--red)',
        }}>
          {trend.value === 0 ? <Minus size={12} /> :
           trend.improving ? <TrendingDown size={12} /> : <TrendingUp size={12} />}
          {trend.value === 0 ? "O'zgarish yo'q" :
           `${Math.abs(trend.value)}% ${trend.improving ? 'yaxshilandi' : 'yomonlashdi'}`}
        </div>
      )}
    </div>
  )
}

function SectionTitle({ children }: { children: React.ReactNode }) {
  return (
    <div style={{
      fontSize: 13, fontWeight: 600, color: 'var(--text2)',
      textTransform: 'uppercase', letterSpacing: '.06em',
      marginBottom: 12,
    }}>
      {children}
    </div>
  )
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: 'var(--crit)',
  high:     'var(--high)',
  medium:   'var(--med)',
  low:      'var(--low)',
  info:     'var(--info)',
}

const CHART_COLORS = ['#00d4ff','#00e676','#ff9100','#ff5252','#7c4dff','#ff4081']

// ─── Custom Tooltip ───────────────────────────────────────────────────────────

function CustomTooltip({ active, payload, label }: any) {
  if (!active || !payload?.length) return null
  return (
    <div style={{
      background: 'var(--bg3)', border: '1px solid var(--border2)',
      borderRadius: 8, padding: '10px 14px', fontSize: 12,
    }}>
      <div style={{ color: 'var(--text2)', marginBottom: 6 }}>{label}</div>
      {payload.map((p: any, i: number) => (
        <div key={i} style={{ color: p.color || 'var(--text)', marginBottom: 2 }}>
          {p.name}: <strong>{p.value}</strong>
        </div>
      ))}
    </div>
  )
}

// ─── Asosiy sahifa ────────────────────────────────────────────────────────────

export default function AnalyticsPage() {

  const { data: overview, isLoading: loadingOverview } = useQuery({
    queryKey: ['analytics-overview'],
    queryFn:  () => analyticsApi.overview().then(r => r.data),
    refetchInterval: 60_000,
  })

  const { data: trendData } = useQuery({
    queryKey: ['analytics-trend', 90],
    queryFn:  () => analyticsApi.trend(90).then(r => r.data),
  })

  const { data: domainsData } = useQuery({
    queryKey: ['analytics-domains'],
    queryFn:  () => analyticsApi.domains().then(r => r.data),
  })

  const { data: vulnTypesData } = useQuery({
    queryKey: ['analytics-vuln-types'],
    queryFn:  () => analyticsApi.vulnTypes().then(r => r.data),
  })

  const { data: weeklyData } = useQuery({
    queryKey: ['analytics-weekly'],
    queryFn:  () => analyticsApi.weekly().then(r => r.data),
  })

  // Trend grafikga tayyorlash
  const trendPoints = (trendData?.points ?? []).map(p => ({
    date:     new Date(p.created_at).toLocaleDateString('uz-UZ', { month: 'short', day: 'numeric' }),
    risk:     p.risk_score,
    vulns:    p.total_vulns,
    critical: p.critical_count,
    url:      p.target_url?.replace(/^https?:\/\//, '').slice(0, 30),
  }))

  // Haftalik bar chart
  const weeklyPoints = (weeklyData?.weeks ?? []).slice(0, 8).reverse().map(w => ({
    week:     new Date(w.week_start).toLocaleDateString('uz-UZ', { month: 'short', day: 'numeric' }),
    skanlar:  w.scans_count,
    zaifliklar: w.total_vulns_found,
    kritik:   w.critical_found,
  }))

  // Severity pie chart
  const severityPie = Object.entries(vulnTypesData?.bySeverity ?? {})
    .map(([name, value]) => ({ name, value: value as number }))
    .filter(d => d.value > 0)
    .sort((a, b) => b.value - a.value)

  if (loadingOverview) {
    return (
      <div style={{ display: 'flex', justifyContent: 'center', padding: 80, color: 'var(--text2)' }}>
        Yuklanmoqda...
      </div>
    )
  }

  const ov = overview?.overview
  const tr = overview?.trend

  return (
    <div style={{ padding: '24px 28px', maxWidth: 1100 }}>

      {/* Sarlavha */}
      <div style={{ marginBottom: 24 }}>
        <div style={{ fontSize: 20, fontWeight: 600 }}>Analitika</div>
        <div style={{ fontSize: 13, color: 'var(--text2)', marginTop: 4 }}>
          Xavfsizlik tendensiyasi va statistika
        </div>
      </div>

      {/* Overview cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 12, marginBottom: 28 }}>
        <StatCard
          label="Jami skanlar"
          value={ov?.totalScans ?? 0}
          sub={`Bu hafta: ${ov?.scansThisWeek ?? 0} ta`}
          color="var(--accent)"
        />
        <StatCard
          label="Topilgan zaifliklar"
          value={ov?.totalVulns ?? 0}
          sub={`Kritik: ${ov?.totalCritical ?? 0} ta`}
          trend={tr ? { value: Math.abs(tr.vulnsChange), improving: tr.improving } : undefined}
          color="var(--red)"
        />
        <StatCard
          label="O'rtacha risk ball"
          value={`${ov?.avgRiskScore ?? 0}/100`}
          sub={`${ov?.uniqueDomains ?? 0} ta noyob domen`}
          trend={tr ? { value: Math.abs(tr.riskChange), improving: tr.improving } : undefined}
          color={
            (ov?.avgRiskScore ?? 0) >= 70 ? 'var(--crit)' :
            (ov?.avgRiskScore ?? 0) >= 40 ? 'var(--med)' : 'var(--green)'
          }
        />
      </div>

      {/* Risk tendensiya grafigi */}
      {trendPoints.length > 0 && (
        <div style={{
          background: 'var(--bg2)', border: '1px solid var(--border)',
          borderRadius: 10, padding: '20px 24px', marginBottom: 20,
        }}>
          <SectionTitle>Risk balli tendensiyasi (90 kun)</SectionTitle>
          <ResponsiveContainer width="100%" height={200}>
            <LineChart data={trendPoints} margin={{ top: 5, right: 10, bottom: 5, left: -10 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
              <XAxis dataKey="date" tick={{ fontSize: 11, fill: 'var(--text3)' }} />
              <YAxis domain={[0, 100]} tick={{ fontSize: 11, fill: 'var(--text3)' }} />
              <Tooltip content={<CustomTooltip />} />
              <Line
                type="monotone" dataKey="risk" name="Risk ball"
                stroke="var(--accent)" strokeWidth={2}
                dot={{ r: 3, fill: 'var(--accent)' }}
                activeDot={{ r: 5 }}
              />
              <Line
                type="monotone" dataKey="critical" name="Kritik"
                stroke="var(--crit)" strokeWidth={1.5} strokeDasharray="4 4"
                dot={false}
              />
            </LineChart>
          </ResponsiveContainer>
        </div>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16, marginBottom: 20 }}>

        {/* Haftalik skanlar */}
        {weeklyPoints.length > 0 && (
          <div style={{
            background: 'var(--bg2)', border: '1px solid var(--border)',
            borderRadius: 10, padding: '20px 24px',
          }}>
            <SectionTitle>Haftalik faollik</SectionTitle>
            <ResponsiveContainer width="100%" height={180}>
              <BarChart data={weeklyPoints} margin={{ top: 5, right: 5, bottom: 5, left: -15 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                <XAxis dataKey="week" tick={{ fontSize: 10, fill: 'var(--text3)' }} />
                <YAxis tick={{ fontSize: 10, fill: 'var(--text3)' }} />
                <Tooltip content={<CustomTooltip />} />
                <Bar dataKey="skanlar"    fill="var(--accent)" radius={[3,3,0,0]} />
                <Bar dataKey="zaifliklar" fill="var(--med)"    radius={[3,3,0,0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}

        {/* Severity taqsimoti */}
        {severityPie.length > 0 && (
          <div style={{
            background: 'var(--bg2)', border: '1px solid var(--border)',
            borderRadius: 10, padding: '20px 24px',
          }}>
            <SectionTitle>Jiddiylik bo'yicha taqsimot</SectionTitle>
            <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
              <ResponsiveContainer width={160} height={160}>
                <PieChart>
                  <Pie data={severityPie} cx="50%" cy="50%" innerRadius={45} outerRadius={70}
                    paddingAngle={3} dataKey="value">
                    {severityPie.map((entry) => (
                      <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] || 'var(--text3)'} />
                    ))}
                  </Pie>
                  <Tooltip content={<CustomTooltip />} />
                </PieChart>
              </ResponsiveContainer>
              <div style={{ flex: 1 }}>
                {severityPie.map(d => (
                  <div key={d.name} style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 6 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <div style={{ width: 8, height: 8, borderRadius: 2, background: SEVERITY_COLORS[d.name] }} />
                      <span style={{ fontSize: 12, textTransform: 'capitalize' }}>{d.name}</span>
                    </div>
                    <span style={{ fontSize: 12, fontWeight: 600 }}>{d.value}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Domenlar jadvali */}
      {(domainsData?.domains.length ?? 0) > 0 && (
        <div style={{
          background: 'var(--bg2)', border: '1px solid var(--border)',
          borderRadius: 10, padding: '20px 24px', marginBottom: 20,
        }}>
          <SectionTitle>Domenlar xavfsizlik holati</SectionTitle>
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
              <thead>
                <tr style={{ borderBottom: '1px solid var(--border)' }}>
                  {['Domen', 'Skanlar', 'Oxirgi skan', 'Risk ball', 'Kritik', 'Tendensiya'].map(h => (
                    <th key={h} style={{ padding: '8px 12px', textAlign: 'left', color: 'var(--text2)', fontWeight: 500, fontSize: 11 }}>
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {domainsData!.domains.map(d => (
                  <tr key={d.domain} style={{ borderBottom: '1px solid var(--border)' }}>
                    <td style={{ padding: '10px 12px', fontFamily: 'var(--mono)', fontSize: 12 }}>
                      {d.domain}
                    </td>
                    <td style={{ padding: '10px 12px', color: 'var(--text2)' }}>{d.scan_count}</td>
                    <td style={{ padding: '10px 12px', color: 'var(--text2)', fontSize: 12 }}>
                      {new Date(d.last_scan).toLocaleDateString('uz-UZ')}
                    </td>
                    <td style={{ padding: '10px 12px' }}>
                      <span style={{
                        color: d.latest_risk_score >= 70 ? 'var(--crit)' :
                               d.latest_risk_score >= 40 ? 'var(--med)' : 'var(--green)',
                        fontWeight: 600,
                      }}>
                        {d.latest_risk_score}
                      </span>
                    </td>
                    <td style={{ padding: '10px 12px', color: d.total_critical > 0 ? 'var(--crit)' : 'var(--text2)' }}>
                      {d.total_critical}
                    </td>
                    <td style={{ padding: '10px 12px' }}>
                      {d.risk_improvement !== null && (
                        <span style={{
                          display: 'flex', alignItems: 'center', gap: 4, fontSize: 12,
                          color: d.risk_improvement < 0 ? 'var(--green)' :
                                 d.risk_improvement > 0 ? 'var(--red)' : 'var(--text3)',
                        }}>
                          {d.risk_improvement < 0 ? <TrendingDown size={12} /> :
                           d.risk_improvement > 0 ? <TrendingUp size={12} /> : <Minus size={12} />}
                          {d.risk_improvement !== 0 ? Math.abs(d.risk_improvement) : '—'}
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Top zaiflik turlari */}
      {(vulnTypesData?.byType.length ?? 0) > 0 && (
        <div style={{
          background: 'var(--bg2)', border: '1px solid var(--border)',
          borderRadius: 10, padding: '20px 24px',
        }}>
          <SectionTitle>Eng ko'p topilgan zaiflik turlari</SectionTitle>
          <ResponsiveContainer width="100%" height={200}>
            <BarChart
              data={vulnTypesData!.byType.slice(0, 10)}
              layout="vertical"
              margin={{ top: 0, right: 20, bottom: 0, left: 80 }}
            >
              <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" horizontal={false} />
              <XAxis type="number" tick={{ fontSize: 11, fill: 'var(--text3)' }} />
              <YAxis type="category" dataKey="type" tick={{ fontSize: 11, fill: 'var(--text2)' }} width={80} />
              <Tooltip content={<CustomTooltip />} />
              <Bar dataKey="count" name="Soni" radius={[0,3,3,0]}>
                {vulnTypesData!.byType.slice(0, 10).map((_, i) => (
                  <Cell key={i} fill={CHART_COLORS[i % CHART_COLORS.length]} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}

    </div>
  )
}
