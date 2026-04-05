
---



```powershell
npm install
```


```powershell
npx playwright install chromium
```

```powershell
$env:PLAYWRIGHT_DOWNLOAD_CONNECTION_TIMEOUT = "300000"
npx playwright install chromium
```


```env
PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH=C:\Program Files\Google\Chrome\Application\chrome.exe

PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH=C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe
```


```powershell
copy .env.example .env
```

```
JWT_SECRET=<kamida 32 belgidan iborat tasodifiy string>
ANTHROPIC_API_KEY=<sizning kalitingiz>
```

JWT_SECRET generatsiya qilish (PowerShell):
```powershell
-join ((1..64) | ForEach-Object { '{0:x}' -f (Get-Random -Max 16) })
```


Agar Docker yo'q bo'lsa: https://www.docker.com/products/docker-desktop/

O'rnatgandan keyin Docker Desktop ni ishga tushiring, keyin:

```powershell
docker compose up -d

docker-compose up -d
```

```powershell
docker compose ps
```


```powershell
npm run dev

npm run worker
```

Tekshirish:
```powershell
curl http://localhost:3000/health
# {"status":"ok","timestamp":"..."}
```

---


### Auth
|--------|-----|--------|
| POST | /api/auth/register |  |
| POST | /api/auth/login |  |
| POST | /api/auth/rotate-key |  |

### Skanlar
| Method | URL | Tavsif |
|--------|-----|--------|
| POST | /api/scans |  |
| GET | /api/scans | Skanlar ro'yxati |
| GET | /api/scans/:id | Skan holati |
| GET | /api/scans/:id/surface | Topilgan attack surface |
| GET | /api/scans/:id/vulnerabilities | Zaifliklar ro'yxati |
| GET | /api/scans/:id/vulnerabilities/:vulnId | Bitta zaiflik + AI tahlil |
| GET | /api/scans/:id/progress | SSE progress stream |
| DELETE | /api/scans/:id | Skanni o'chirish |

### Hisobotlar
| Method | URL | Tavsif |
|--------|-----|--------|
| GET | /api/reports/:scanId 
| GET | /api/reports/:scanId/summary 

---



```powershell

Invoke-RestMethod -Method POST -Uri "http://localhost:3000/api/auth/register" `
  -ContentType "application/json" `
  -Body '{"email":"dev@example.com","password":"mypassword123","name":"Dev"}'


$token = "YOUR_JWT_TOKEN"
Invoke-RestMethod -Method POST -Uri "http://localhost:3000/api/scans" `
  -Headers @{ Authorization = "Bearer $token" } `
  -ContentType "application/json" `
  -Body '{"targetType":"url","targetUrl":"https://example.com"}'

# 3. Zaifliklarni ko'rish
Invoke-RestMethod -Uri "http://localhost:3000/api/scans/SCAN_ID/vulnerabilities" `
  -Headers @{ Authorization = "Bearer $token" }
```

---


- **Bull Board** (queue monitor): http://localhost:3001
- **Health check**: http://localhost:3000/health

---


```powershell
docker --version
docker compose up -d
```

```powershell
docker compose ps
docker compose logs postgres
```

```powershell
# .env faylida:
# PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH=C:\Program Files\Google\Chrome\Application\chrome.exe
```

### Port band
```powershell
netstat -ano | findstr :3000
taskkill /PID <PID_RAQAMI> /F
```
