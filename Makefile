

.PHONY: help up down build logs restart clean status setup

# Default
help:
	@echo ""
	@echo "  AI Security Copilot — buyruqlar:"
	@echo ""
	@echo "  make setup    — birinchi marta o'rnatiw"
	@echo "  make up       — ishga tushirish"
	@echo "  make down     — to'xtatish"
	@echo "  make restart  — qayta ishga tusiriw"
	@echo "  make logs     — loglar"
	@echo "  make status   — jag'day tekshirish"
	@echo "  make build    — qayta build qilish"
	@echo "  make clean    — hamma narsani o'chirish (ma'lumotlar ham!)"
	@echo ""

setup:
	@echo "▶ .env.docker fayl tekserildi."
	@if [ ! -f .env.docker ]; then \
		echo "❌ .env.docker tabilmadi!"; \
		echo "   Qiling: copy .env.docker.example .env.docker"; \
		echo "   Keyin ANTHROPIC_API_KEY va JWT_SECRET ni to'ldiring"; \
		exit 1; \
	fi
	@echo "▶ Qurilmoqda (birinchi marta 5-10 daqiqa ketadi)..."
	docker compose build --no-cache
	@echo "▶ Isge tusirildi"
	docker compose up -d
	@echo ""
	@echo "✅ Tayin! http://localhost ga boring"

# Ishga tushirish
up:
	docker compose up -d
	@echo "✅ isge tusti → http://localhost"

# To'xtatish
down:
	docker compose down

# Qayta ishga tushirish
restart:
	docker compose down
	docker compose up -d

# Loglar (barcha konteynerlar)
logs:
	docker compose logs -f --tail=100

# Backend loglari
logs-backend:
	docker compose logs -f backend --tail=100

# Worker loglari
logs-worker:
	docker compose logs -f worker --tail=100

# Holat
status:
	docker compose ps

# Qayta build (kod o'zgarsa)
build:
	docker compose build
	docker compose up -d

# To'liq tozalash (DIQQAT: ma'lumotlar o'chadi!)
clean:
	@echo "⚠  Bu barcha ma'lumotlarni o'chiradi!"
	@read -p "Davom etasizmi? (yes/no): " confirm && [ "$$confirm" = "yes" ]
	docker compose down -v --rmi all
	@echo "✅ Tazalandi"

# DB ga kirish
db:
	docker compose exec postgres psql -U sc_user -d security_copilot

# Backend shell
shell-backend:
	docker compose exec backend sh

# Worker shell  
shell-worker:
	docker compose exec worker sh
