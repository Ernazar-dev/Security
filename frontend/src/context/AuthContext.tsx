
import {
  createContext, useContext, useState, useCallback,
  useEffect, useRef, type ReactNode,
} from 'react'
import { authApi, api, type User } from '../api/client'

interface AuthCtx {
  user:         User | null
  token:        string | null   
  isLoading:    boolean
  login:        (email: string, password: string) => Promise<void>
  register:     (email: string, password: string, name: string) => Promise<void>
  logout:       () => Promise<void>
  refreshUser:  () => Promise<void>
}

const Ctx = createContext<AuthCtx | null>(null)


const storage = {
  getAccess:   () => localStorage.getItem('accessToken') || localStorage.getItem('token'),
  getRefresh:  () => localStorage.getItem('refreshToken'),
  getUser:     (): User | null => {
    try { return JSON.parse(localStorage.getItem('user') ?? 'null') } catch { return null }
  },
  setTokens: (access: string, refresh: string) => {
    localStorage.setItem('accessToken', access)
    localStorage.setItem('token', access)        
    localStorage.setItem('refreshToken', refresh)
  },
  setUser: (u: User) => localStorage.setItem('user', JSON.stringify(u)),
  clear: () => {
    localStorage.removeItem('accessToken')
    localStorage.removeItem('token')
    localStorage.removeItem('refreshToken')
    localStorage.removeItem('user')
  },
}

// ─── Provider ─────────────────────────────────────────────────────────────────

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user,      setUser]      = useState<User | null>(storage.getUser)
  const [token,     setToken]     = useState<string | null>(storage.getAccess)
  const [isLoading, _setIsLoading] = useState(false)
  const refreshingRef = useRef(false)
  const interceptorRef = useRef<number | null>(null)

  // ── Tokenlarni saqlash ────────────────────────────────────────────────────

  const saveSession = useCallback((u: User, accessToken: string, refreshToken: string) => {
    setUser(u)
    setToken(accessToken)
    storage.setTokens(accessToken, refreshToken)
    storage.setUser(u)
  }, [])

  // ── Access token yangilash ────────────────────────────────────────────────

  const tryRefresh = useCallback(async (): Promise<string | null> => {
    if (refreshingRef.current) return null
    const refreshToken = storage.getRefresh()
    if (!refreshToken) return null

    refreshingRef.current = true
    try {
      const { data } = await authApi.refresh(refreshToken)
      setToken(data.accessToken)
      localStorage.setItem('accessToken', data.accessToken)
      localStorage.setItem('token', data.accessToken)
      return data.accessToken
    } catch {
      // Refresh ham ishlamadi — chiqish
      storage.clear()
      setUser(null)
      setToken(null)
      return null
    } finally {
      refreshingRef.current = false
    }
  }, [])

  // ── Axios interceptor — 401 da avtomatik refresh ──────────────────────────

  useEffect(() => {
    // Request interceptor — har so'rovga token qo'shish
    const reqId = api.interceptors.request.use(cfg => {
      const t = storage.getAccess()
      if (t) cfg.headers.Authorization = `Bearer ${t}`
      return cfg
    })

    // Response interceptor — 401 da refresh
    const resId = api.interceptors.response.use(
      r => r,
      async err => {
        const original = err.config
        if (
          err.response?.status === 401 &&
          !original._retry &&
          !original.url?.includes('/auth/refresh') &&
          !original.url?.includes('/auth/login')
        ) {
          original._retry = true
          const newToken = await tryRefresh()
          if (newToken) {
            original.headers.Authorization = `Bearer ${newToken}`
            return api(original)
          }
          // Refresh ham muvaffaqiyatsiz — login sahifasiga
          if (!window.location.pathname.includes('/login')) {
            window.location.href = '/login'
          }
        }
        return Promise.reject(err)
      }
    )

    interceptorRef.current = resId

    return () => {
      api.interceptors.request.eject(reqId)
      api.interceptors.response.eject(resId)
    }
  }, [tryRefresh])

  // ── Sahifa ochilganda token tekshirish ────────────────────────────────────

  useEffect(() => {
    const accessToken = storage.getAccess()
    if (!accessToken && storage.getRefresh()) {
      // Access token yo'q, lekin refresh bor — yangilash
      tryRefresh()
    }
  }, [tryRefresh])

  // ── Auth metodlari ────────────────────────────────────────────────────────

  const login = useCallback(async (email: string, password: string) => {
    const { data } = await authApi.login(email, password)
    saveSession(data.user, data.accessToken, data.refreshToken)
  }, [saveSession])

  const register = useCallback(async (email: string, password: string, name: string) => {
    const { data } = await authApi.register(email, password, name)
    saveSession(data.user, data.accessToken, data.refreshToken)
  }, [saveSession])

  const logout = useCallback(async () => {
    const refreshToken = storage.getRefresh()
    try {
      await authApi.logout(refreshToken ?? undefined)
    } catch { /* server xatosi bo'lsa ham chiqamiz */ }
    storage.clear()
    setUser(null)
    setToken(null)
  }, [])

  const refreshUser = useCallback(async () => {
    try {
      const { data } = await authApi.me()
      setUser(data.user)
      storage.setUser(data.user)
    } catch { /* ignore */ }
  }, [])

  return (
    <Ctx.Provider value={{ user, token, isLoading, login, register, logout, refreshUser }}>
      {children}
    </Ctx.Provider>
  )
}

export const useAuth = () => {
  const ctx = useContext(Ctx)
  if (!ctx) throw new Error('useAuth must be inside AuthProvider')
  return ctx
}
