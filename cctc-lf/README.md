
# CCTC Lost & Found

## Setup (lahat libre)
1. **Database (Neon)**: neon.tech -> gumawa ng project -> kopyahin ang *connection string* (postgresql://...).
   (Pwede rin Supabase.) Huwag gumamit ng Render Postgres: nag-e-expire ito pagkalipas ng 30 araw.
2. **GitHub**: i-push ang folder na ito sa bagong repo.
3. **Render**: New -> Web Service -> piliin ang repo. (O New -> Blueprint, gagamitin ang render.yaml.)
   Build: `npm install` · Start: `node server.js` · Plan: Free.
4. **Environment variables sa Render**:
   - `DATABASE_URL` = connection string mula sa Neon
   - `ADMIN_PASSWORD` = password mo bilang admin
   - `TOKEN_SECRET` = kahit anong mahabang random text
   - (optional) `EXPIRE_DAYS` = ilang araw bago mabura ang lumang post (default 60)
5. Buksan ang URL na ibinigay ng Render. Admin: i-click ang maliit na "•" sa footer.

## Tungkol sa free tier ng Render
Natutulog ang free service pagkalipas ng 15 minuto na walang bisita at ~1 minuto bago magising.
Para iwas-antok sa CSS day, i-set ang UptimeRobot (libre) na mag-ping sa `/healthz` kada 5 minuto,
o buksan mo ang site ilang minuto bago mag-start.

## Local test
`DATABASE_URL=... ADMIN_PASSWORD=test npm install && npm start` -> http://localhost:3000
