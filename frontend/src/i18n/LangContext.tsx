import { createContext, useContext, useState, useCallback, type ReactNode } from 'react'
import { translations, type Lang, type TranslationKey } from './translations'

interface LangCtx {
  lang: Lang
  setLang: (l: Lang) => void
  t: (key: TranslationKey) => string
}

const Ctx = createContext<LangCtx | null>(null)

export function LangProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(() => {
    const saved = localStorage.getItem('lang') as Lang
    return saved && ['uz', 'ru', 'en'].includes(saved) ? saved : 'uz'
  })

  const setLang = useCallback((l: Lang) => {
    setLangState(l)
    localStorage.setItem('lang', l)
  }, [])

  const t = useCallback((key: TranslationKey): string => {
    return translations[lang][key] ?? translations.en[key] ?? key
  }, [lang])

  return <Ctx.Provider value={{ lang, setLang, t }}>{children}</Ctx.Provider>
}

export const useLang = () => {
  const ctx = useContext(Ctx)
  if (!ctx) throw new Error('useLang must be inside LangProvider')
  return ctx
}

export type { Lang }
