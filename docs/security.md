# Säkerhet – Utpost

*Mall (M8). Byt ut exempelraderna mot era egna fynd. Minst tre rader ska ha ett riktigt fynd, en fix i en PR och ett test som var rött före fixen. "Gäller inte oss, för …" är också ett svar – men bara om det är sant. Listan följer OWASP Top 10 (2025).*

**Datum:** 2026-12-10
**Hotbilden i en mening:** ______ (vad är värt att skydda i Utpost, och vem är angriparen? Användarnas turer och bilder, redaktionens guider, och – när vi lanserar – kontona. Angriparen är oftast ett skript, inte en person.)

## Autentiseringen (M8)

- Lösenord: ______ (hur lagras de, med vilket schema? Var i koden?)
- Token: ______ (vad står i den, hur länge gäller den, var ligger den i klienten, vad händer vid omladdning?)
- Skyddade routes: ______ (vilka anrop kräver token, vilka kräver rollen editor, och var sitter kontrollen – i klientens router eller i API:et?)

## OWASP Top 10 – genomgång

| # | Risk | Gäller oss? | Vad vi hittade (fil, endpoint) | Vad vi gjorde (PR) | Kontroll (testet som var rött före fixen, eller curl) |
|---|---|---|---|---|---|
| A01 | Broken Access Control | ja | `PUT /api/guides/:id` i `api/src/routes/guides.ts` saknade autentisering, rollkontroll och indatavalidering – vem som helst kunde ändra redaktionens guider | Lade till `requireUser`, `requireRole('editor')`, `validate(guideUpdateSchema)` och `idParam`-kontroll i `api/src/routes/guides.ts` och `api/src/lib/schemas.js` ([PR #1](https://github.com/YoViking/utpost-sakrad-joakim/pull/1)) | Testerna *PUT /api/guides/:id utan token ger 401*, *en medlem får inte ändra guider (403) – bara rollen editor* och *en redaktör kan ändra – och får en validerad guide tillbaka* i `api/src/routes/routes.test.js` ([röd Integration-körning före fix](https://github.com/YoViking/utpost-sakrad-joakim/actions/runs/48615381626/job/149398702322)) |
| A02 | Security Misconfiguration | ja | `app.use(cors())` i `api/src/app.js` skickade `Access-Control-Allow-Origin: *`; inga säkerhetsheaders från nginx; `server_tokens` på; `api/Dockerfile` och `client/Dockerfile` körde som root (Trivy `DS-0002`) | Tog bort `cors` och `@types/cors` ([PR #1](https://github.com/YoViking/utpost-sakrad-joakim/pull/1)); lade till `client/security-headers.conf` inkluderad i varje location i `client/nginx.conf.template`, `server_tokens off`, `Cache-Control: no-store` på `/api/` och `/graphql`, `USER node` i `api/Dockerfile` samt motiverat undantag för nginx i `.trivyignore` ([PR #2](https://github.com/YoViking/utpost-sakrad-joakim/pull/2)) | Testet *API:et skickar ingen Access-Control-Allow-Origin – ingen annan sajt får läsa svaren* ([röd körning](https://github.com/YoViking/utpost-sakrad-joakim/actions/runs/48615381626/job/149398702322)); ZAP baseline (`10038`, `10021`, `10020`, `10036` = FAIL i `.zap/rules.tsv`); `docker compose exec api id` ger `uid=1000(node)`; `curl -I` mot `/`, `/assets/*.js` och `/api/health` visar CSP, `X-Content-Type-Options: nosniff` och `Server: nginx` utan version |
| A03 | Software Supply Chain Failures | ja | `npm audit --omit=dev` hittade 9 sårbarheter (1 moderate, 6 high, 2 critical), värst `mongodb` (critical, direkt, major-fix till 7.10.0), `proxy-addr` (critical, transitiv via `express`, fix via `npm audit fix`) och `drizzle-orm` (high, direkt, major-fix till 0.45.4). Basimagen `node:22-alpine` innehöll dessutom `npm` med kända sårbarheter i `utpost-api` | Körde `npm audit fix`, uppgraderade `drizzle-orm@^0.45.4` och `mongodb@^7.10.0` (0 sårbarheter i produktionsberoenden) samt tog bort `npm`/`npx` ur `api/Dockerfile` efter installation ([PR #2](https://github.com/YoViking/utpost-sakrad-joakim/pull/2)) | Jobbet *Säkerhet* (`npm audit --omit=dev --audit-level=high` + Trivy `fs` och `image`) är grönt på `main`; verifierat att skannern säger nej i [PR #3](https://github.com/YoViking/utpost-sakrad-joakim/pull/3) (`express@4.17.1`, rött på *Beroenden – npm audit*, stängd utan merge) |
| A04 | Cryptographic Failures | | | | |
| A05 | Injection | | | | |
| A06 | Insecure Design | | | | |
| A07 | Authentication Failures | | | | |
| A08 | Software or Data Integrity Failures | | | | |
| A09 | Security Logging & Alerting Failures | | | | |
| A10 | Mishandling of Exceptional Conditions | | | | |

## Validering av indata

______ (var sitter valideringen, vilka scheman finns, vad händer vid ogiltig indata – svarskoden och formen på svaret?)

## Headers vi sätter (nginx)

Alla säkerhetsheaders ligger i `client/security-headers.conf` och inkluderas i varje `location`-block (`/`, `/assets/`, `/api/`, `/graphql`) i `client/nginx.conf.template`, eftersom nginx inte ärver `add_header` från `server`-blocket när en `location` har egna `add_header`-direktiv:

- `Content-Security-Policy`: tillåter bara egna skript och resurser (`default-src 'self'; script-src 'self'; frame-ancestors 'none'; object-src 'none'`), med `'unsafe-inline'` för stilar och `data:` för bilder.
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Permissions-Policy: camera=(), microphone=(), geolocation=()`
- `server_tokens off` i `client/nginx.conf.template` så att `Server: nginx` inte läcker versionsnummer.
- `Cache-Control: no-store` på `/api/` och `/graphql` så svar med token eller personuppgifter inte cachas.

## Skanning i pipelinen

Jobbet **Säkerhet** i `.github/workflows/ci.yml` körs på varje PR och på `main` (~3 min totalt; imagebygget och ZAP:s 1-minutersspindel dominerar) med tre verktyg i fyra steg:

1. **npm audit** (`npm audit --omit=dev --audit-level=high`) – SCA på produktionsberoenden i `package-lock.json`. Stoppar på `high` och `critical`.
2. **Trivy `fs`** (`vuln,secret,misconfig`, `HIGH,CRITICAL`, `ignore-unfixed: true`) – skannar beroenden, eventuella hemligheter i repot och Dockerfiles (hittade `DS-0002` root-användare i båda Dockerfilerna; `api/Dockerfile` fick `USER node`, och `client/Dockerfile` har motiverat undantag i `.trivyignore`).
3. **Trivy `image`** på `utpost-api` (byggd via `docker compose up -d --build --wait`) – skannar OS-/Alpine-paket, Node och kvarvarande npm-paket i den färdiga imagen (`npm` togs bort ur `api/Dockerfile` efter `npm ci`).
4. **ZAP baseline** (DAST) mot den körande appen på `http://localhost:3001` – spindlar appen och kontrollerar passiva säkerhetsregler enligt `.zap/rules.tsv`. Reglerna `10038` (CSP), `10021` (X-Content-Type-Options), `10020` (X-Frame-Options/frame-ancestors) och `10036` (Server-version) ger `FAIL` och stoppar jobbet; `WARN` stoppar inte (`-I`), och medvetna undantag står som `IGNORE` med motivering i `.zap/rules.tsv`. Rapporten laddas upp som artefakten `zap-rapport`.

## Kända brister (medvetet kvar)

______ (det ni valt att inte laga än, och varför. Ärlighet ger poäng: en omladdning loggar ut – refresh-token är inte byggt; bytes lämnar inte browsern; …)
