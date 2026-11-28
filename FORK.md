# LC-920/CloudTAK forkas

Tai [dfpc-coe/CloudTAK](https://github.com/dfpc-coe/CloudTAK) forkas su mūsų pakeitimais. Serveryje visada diegiama šio forko `main` šaka.

Pilna serverio diegimo instrukcija (TAK, MediaMTX, CloudTAK, nginx-proxy) laikoma atskirai, ne šioje repozitorijoje.

## Bazinė versija

| Forko `main` | Originalo versija |
| --- | --- |
| 2026-11-28 | `v14.4.2` |

Atnaujinus forką iš originalo, šią lentelę reikia papildyti.

## Mūsų pakeitimai

Pakeitimų laikoma kuo mažiau ir daugiausia naujuose failuose, kad originalo naujienos įsilietų be konfliktų.

### Prisijungimas su TAK duomenų paketu (PR #1)

Vartotojas prisijungimo puslapyje įkelia savo ATAK `.zip` paketą arba `.p12` sertifikatą ir prisijungia be atskiro TAK slaptažodžio.

| Failas | Kas tai |
| --- | --- |
| `api/stateless/lib/certificate-package.ts` | naujas: zip/`config.pref` skaitymas, `.p12` atidarymas per `openssl` |
| `api/stateless/routes/login-certificate.ts` | naujas: `POST /api/login/certificate` |
| `api/test/login-certificate.srv.test.ts` | naujas: testai |
| `api/test/fixtures/get_schema.json` | viena nauja eilutė (`POST /login/certificate`) |
| `app/src/components/Login.vue` | mygtukas „Sign in with TAK Data Package“ ir jo funkcijos |

Veikimas:

- Sertifikatas ir jo slaptažodis imami iš `config.pref` (`certificateLocation0` ir `clientPassword0`, arba `certificateLocation` ir `clientPassword`). Truststore failai praleidžiami.
- Sertifikatą turi priimti TAK serveris (`Provider.valid`). Atmestas sertifikatas niekur neišsaugomas.
- Vartotojo vardas yra sertifikato CN. Profilis sukuriamas, jei jo nėra.
- Į `tak::callsign`, `tak::group` ir `tak::role` perkeliami `locationCallsign`, `locationTeam` ir `atakRoleType`.
- Jei įjungtas privalomas OIDC, šis būdas išjungtas.

Žemėlapiai iš paketo sąmoningai neimportuojami. Administratorius juos prideda centriškai per Basemaps.

## Atnaujinimas iš originalo

Atnaujinama tik į išleistas originalo versijas (tag'us), kartą per mėnesį arba kai išleidžiama saugumo pataisa.

### Paprastas būdas

GitHub puslapyje spauskite **Sync fork → Update branch**. Jei GitHub rodo konfliktą, nieko nespauskite ir atnaujinkite per atskirą šaką, kaip aprašyta žemiau.

### Per atskirą šaką su testais

```sh
git remote add upstream https://github.com/dfpc-coe/CloudTAK.git   # tik pirmą kartą
git fetch upstream --tags
git checkout -b sync/vX.Y.Z origin/main
git merge vX.Y.Z
```

Konfliktai dažniausiai būna tik `app/src/components/Login.vue` (mūsų blokas yra prieš `certRenewal` šabloną ir prieš `onUnmounted`) ir `api/test/fixtures/get_schema.json` (paliekama originalo versija ir pridedama mūsų eilutė).

Tada paleiskite patikras ir atidarykite PR į `main`:

```sh
cd api && npm ci && npx tsc --noEmit && npm run lint
POSTGRES=postgres://postgres:postgres@localhost:5432/tak_ps_etl_test \
  npx tsx --test --test-force-exit test/login-certificate.srv.test.ts test/login.srv.test.ts test/schema.srv.test.ts
cd ../app && npm ci && npx vue-tsc --noEmit && npx eslint src/components/Login.vue
```

API testams reikia PostgreSQL su PostGIS.

### Diegimas serveryje

1. Pasidarykite DB atsarginę kopiją.
2. `git pull`.
3. `docker compose build api tiles events`.
4. `docker compose up -d api tiles events`.

Komandos ir atstatymo eiga yra serverio diegimo instrukcijoje („CloudTAK → Atnaujinimo planas“).
