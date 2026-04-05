# AI Security Copilot — Frontend

React + TypeScript + Vite dashboard for the AI Security Copilot backend.

## Stack

- **React 18** + **TypeScript**
- **React Router v6** — client-side routing
- **TanStack Query v5** — server state, caching, auto-refetch
- **Axios** — HTTP client with JWT interceptors
- **Recharts** — charts (optional, installed)
- **Lucide React** — icons


```bash
npm install
```


Backend (`http://localhost:3000`)

```bash
# Development
npm run dev
# → http://localhost:5173

# Production build
npm run build
npm run preview
```

## Environment

`.env` faylidi jaratin' (`.env.example` asosida):

```env
VITE_API_URL=http://localhost:3000
```


|-------|--------|
| `/login` 
| `/register`
| `/dashboard` 
| `/scans/new` 
| `/scans/:id` 


- **Real-time progress** — SSE 
- **AI vulnerability analysis** —
- **Code diff** — 
- **Risk score gauge** — 
- **Severity filtering** — ch
- **JWT auth** — 
