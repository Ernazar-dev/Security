
import { useEffect, useRef, useCallback, useState } from 'react'

export interface ScanProgressEvent {
  scanId:   string
  status:   string
  progress: number
  phase?:   string
}

export interface ScanDoneEvent {
  scanId:    string
  targetUrl: string
  counts:    { critical: number; high: number; medium: number; low: number; info: number }
  duration:  number
}

interface UseWebSocketOptions {
  onScanProgress?: (event: ScanProgressEvent) => void
  onScanDone?:     (event: ScanDoneEvent) => void
  onScanFailed?:   (event: { scanId: string; error: string }) => void
  onVulnFound?:    (event: { scanId: string; severity: string; title: string }) => void
}

export function useWebSocket(options: UseWebSocketOptions = {}) {
  const socketRef    = useRef<any>(null)
  const [connected, setConnected]   = useState(false)
  const [error, setError]           = useState<string | null>(null)
  const subscribedScans             = useRef(new Set<string>())

  const connect = useCallback(async () => {
    const token = localStorage.getItem('accessToken') || localStorage.getItem('token')
    if (!token) return

    try {
      // Lazy import — bundle hajmini kamaytirish
      const { io } = await import('socket.io-client')

      const socket = io(window.location.origin, {
        auth:       { token },
        transports: ['websocket', 'polling'],
        reconnectionAttempts: 5,
        reconnectionDelay:    2000,
      })

      socket.on('connect', () => {
        setConnected(true)
        setError(null)

        // Avval obuna bo'lingan scan'larni qayta obuna qilish
        subscribedScans.current.forEach(scanId => {
          socket.emit('subscribe:scan', scanId)
        })
      })

      socket.on('disconnect', () => setConnected(false))
      socket.on('connect_error', (err: Error) => {
        setError(err.message)
        setConnected(false)
      })

      if (options.onScanProgress) socket.on('scan:progress', options.onScanProgress as (...args: any[]) => void)
      if (options.onScanDone)     socket.on('scan:done',     options.onScanDone     as (...args: any[]) => void)
      if (options.onScanFailed)   socket.on('scan:failed',   options.onScanFailed   as (...args: any[]) => void)
      if (options.onVulnFound)    socket.on('scan:vuln',     options.onVulnFound    as (...args: any[]) => void)

      socketRef.current = socket
    } catch {
      setError('WebSocket yuklanmadi')
    }
  }, []) // eslint-disable-line

  const disconnect = useCallback(() => {
    socketRef.current?.disconnect()
    socketRef.current = null
    setConnected(false)
  }, [])

  const subscribeScan = useCallback((scanId: string) => {
    subscribedScans.current.add(scanId)
    socketRef.current?.emit('subscribe:scan', scanId)
  }, [])

  const unsubscribeScan = useCallback((scanId: string) => {
    subscribedScans.current.delete(scanId)
    socketRef.current?.emit('unsubscribe:scan', scanId)
  }, [])

  useEffect(() => {
    connect()
    return () => disconnect()
  }, []) // eslint-disable-line

  // Callback'lar o'zgarganda socket handler'larni yangilash
  useEffect(() => {
    if (!socketRef.current) return
    const s = socketRef.current
    if (options.onScanProgress) s.off('scan:progress').on('scan:progress', options.onScanProgress)
    if (options.onScanDone)     s.off('scan:done').on('scan:done', options.onScanDone)
    if (options.onScanFailed)   s.off('scan:failed').on('scan:failed', options.onScanFailed)
    if (options.onVulnFound)    s.off('scan:vuln').on('scan:vuln', options.onVulnFound)
  }, [options.onScanProgress, options.onScanDone, options.onScanFailed, options.onVulnFound])

  return { connected, error, subscribeScan, unsubscribeScan }
}

// ─── SSE Fallback hook (WebSocket ishlamasa) ──────────────────────────────────

export function useScanProgress(
  scanId: string,
  enabled: boolean,
  onUpdate: (data: { status: string; progress: number }) => void
) {
  useEffect(() => {
    if (!enabled || !scanId) return

    const token = localStorage.getItem('accessToken') || localStorage.getItem('token')
    const url   = `/api/scans/${scanId}/progress${token ? `?token=${token}` : ''}`
    const es    = new EventSource(url)

    es.onmessage = (e) => {
      try {
        const data = JSON.parse(e.data)
        onUpdate(data)
        if (data.status === 'done' || data.status === 'failed') {
          es.close()
        }
      } catch {}
    }

    es.onerror = () => es.close()

    return () => es.close()
  }, [scanId, enabled]) // eslint-disable-line
}
