# Lansarea pe serverul real

*(Launch guide for one real server, in Romanian. The commands and files are in `infra/production/`.)*

Acest ghid duce platforma de la un server gol la primii utilizatori. Instalarea este pornită, verificată,
„pierdută” și restaurată automat în CI la fiecare schimbare (`infra/production/smoke_test.sh`), dar **nu a
fost făcută încă pe un server real**, cu domeniu, furnizori și certificat real.

## 1. Ce trebuie să aduceți dumneavoastră

Nimic din listă nu poate fi generat de platformă.

| Ce | Detalii |
|---|---|
| Server | Linux cu Docker și Compose, în UE; minimum 4 procesoare, 16 GB memorie, 200 GB disc; adresă IPv4 publică. Porturile 80 și 443 deschise, SSH doar pentru administratori |
| Domeniu | înregistrare A către server; **fără** AAAA (serverul răspunde doar pe IPv4) |
| Stocare fișiere (S3) | bucket privat, cu „versioning” pornit, în UE. Două chei: una pentru aplicație (citire, scriere, ștergere, inclusiv a versiunilor), una **doar de citire** pentru copii |
| Arhiva copiilor (S3) | alt furnizor sau alt cont; bucket creat cu Object Lock și păstrare implicită COMPLIANCE (de exemplu 35 de zile). Cheie fără drept de ștergere |
| E-mail (SMTP) | furnizor cu STARTTLS (port 587) și autentificare; înregistrările SPF, DKIM și DMARC pe care vi le dă |
| Certificat calificat | pentru fiecare auditor care semnează, de la un furnizor din lista de încredere (de exemplu certSIGN, DigiSign, Trans Sped), cu marcă temporală |
| Jurist | aprobă textele paginilor Confidențialitate, Termeni și Cookie-uri și contractele cu clienții |
| Test de securitate independent | făcut de altcineva, înaintea primului client real |
| Specialiști | confirmă întrebările, metodologia de risc și termenele de păstrare (R55, R57, R69) |

## 2. Instalarea

Ca administrator (root) pe server, din copia proiectului:

```bash
cp infra/production/production.env.example infra/production/.env
```

Completați fiecare valoare din `.env`. Nu puneți acolo parole.

```bash
infra/production/build.sh
```

```bash
infra/production/init-secrets.sh
```

A doua comandă generează cheile și parolele în `infra/production/secrets` și spune ce fișiere completați:
cheile de la furnizorii S3 și datele SMTP.

> **Înainte de primele date reale**, puneți într-un loc sigur, în afara serverului, o copie a fișierelor
> `ca_encryption_key`, `ca_storage_encryption_key` și `backup_passphrase`. Fără ele, nici fișierele, nici
> copiile de siguranță nu se mai pot deschide. Nimeni nu le poate recupera.

```bash
docker compose -f infra/production/compose.yml up -d
```

Prima pornire durează câteva minute (antivirusul își încarcă semnăturile).

**Certificatul site-ului.** `.env` pornește cu serverul de probă Let's Encrypt. După ce site-ul răspunde
(cu avertisment în browser), puneți adresa de producție din comentariul din `.env`, apoi:

```bash
docker compose -f infra/production/compose.yml rm -sf acme && docker volume rm cyberaudit-production_acmestate && docker compose -f infra/production/compose.yml up -d
```

## 3. Primii pași în platformă

1. Listele europene de încredere (apoi se actualizează singure):

```bash
docker compose -f infra/production/compose.yml run --rm cli python -m app.cli trusted-lists-sync
```

2. Doi administratori ai platformei, persoane diferite (câte o comandă pentru fiecare; parola se cere pe ecran):

```bash
docker compose -f infra/production/compose.yml run --rm cli python -m app.cli create-platform-admin --email adresa@firma.ro --name "Nume Prenume"
```

3. Fiecare intră, își setează al doilea pas și adaugă două chei de acces. Apoi puneți
   `CA_PLATFORM_ADMIN_KEY_REQUIRED=true` în `.env` și repetați `up -d`.
4. Un administrator creează firma de audit și îi invită administratorii.
5. În **Semnarea rapoartelor**, un administrator al firmei înregistrează certificatul fiecărui auditor care semnează.

## 4. Verificarea înainte de deschidere

```bash
infra/production/check.sh --mail-to adresa@firma.ro
```

Întreabă pe rând fiecare serviciu și descarcă și verifică copiile din arhivă.

- `PASS` – verificat, în ordine;
- `FAIL` – platforma nu se deschide așa;
- `TODO` – funcționează, dar mai este ceva de făcut de o persoană.

Imediat după prima pornire, linia despre semnăturile antivirusului poate fi `FAIL`: semnăturile noi se încarcă
singure în cel mult 10 minute.

Prima copie se face noaptea, la 02:00 UTC. Pentru una imediată:

```bash
docker compose -f infra/production/compose.yml exec backup python3 /opt/with_secrets.py -- bash /backup/backup.sh
```

Dacă adresa publică nu poate fi deschisă chiar de pe server (unele rețele nu permit), liniile despre site apar
`FAIL` deși site-ul merge din afară; verificați-le atunci dintr-un browser.

**Deschiderea se face doar când:** `check.sh` nu are niciun `FAIL`; un raport de probă a fost semnat cu un
certificat calificat real și publicat; o restaurare a fost făcută pe alt server (§6); testul independent nu are
probleme grave deschise; juristul a aprobat textele.

## 5. După deschidere

- **Copii de siguranță:** zilnic, criptate, cu fișierele și baza de date; în plus, jurnalul bazei de date pleacă
  spre arhivă la fiecare minut. Un serviciu extern (`CA_BACKUP_PING_URL`) anunță când o copie lipsește.
- **Supravegherea:** un serviciu extern cere la fiecare minut `https://<domeniu>/api/v1/health/ready` și anunță
  când nu primește 200. Rulați `check.sh` săptămânal și după orice schimbare.
- **Versiune nouă:** o copie imediată, apoi `git pull`, `build.sh`, `up -d`, `check.sh`.
- **Actualizările sistemului:** cele de securitate, automat; repornirea serverului pornește singură platforma.
- **Spațiul pe disc:** dacă arhiva nu răspunde, jurnalul se adună pe server. Urmăriți spațiul liber.

## 6. Restaurarea

Pe un server **nou**, cu `.env` completat, cu `secrets` de la serverul pierdut (din copia dumneavoastră și cheile
de la furnizori) și cu un bucket de fișiere **gol**:

```bash
infra/production/restore.sh
```

arată copiile; apoi, cu numele uneia:

```bash
infra/production/restore.sh cyberaudit-AAAALLZZTHHMMSSZ
```

Peste date existente refuză să lucreze. Aduce starea din momentul copiei. Pentru orele de după ea există
jurnalul din arhivă; procedura este în `docs/OPERATIONS.md` §24.2 și **nu a fost încercată pe această
instalare**.

Un fișier `secrets` se reface astfel: rulați `init-secrets.sh`, apoi înlocuiți valorile celor trei chei
(și `backup_passphrase.wal`, copia lui `backup_passphrase`) cu cele păstrate, fără să schimbați proprietarul
fișierelor. Agenții locali trebuie înrolați din nou, dacă nu ați păstrat și `agent_ca_key`, `agent_ca_cert`,
`task_signing_key` și `agent_gateway_secret`.

## 7. Teste tehnice din cloud (opțional)

`COMPOSE_PROFILES=technical` și `CA_AGENTS_DOMAIN` în `.env` (alt nume, tot cu înregistrare A), portul 8443
deschis, apoi `up -d`. Înrolarea scanerului, cu jetonul din platformă în `token.txt`:

```bash
docker compose -f infra/production/compose.yml run --rm -T cloud-scanner enroll --mode cloud --server https://agents.domeniu.ro:8443/api/v1/agent --token-file - < token.txt
```

## 8. Ce nu are această instalare

- **Vault.** Secretele stau în fișiere citite doar de containerul care le folosește. Cine controlează serverul le
  poate citi (R152).
- **Criptare între containere.** Legăturile interne nu părăsesc serverul.
- **Un al doilea server.** Dacă serverul cade, platforma este oprită până la restaurare.
- **Colectare centrală a jurnalelor și alarme proprii.** Jurnalul de securitate este în baza de date și în copii.
- **Copii mai mari de 5 GB pe fișier.** Arhivarea trimite fiecare fișier al copiei dintr-o dată; peste această
  mărime furnizorii S3 refuză, iar copia apare ca nereușită (R153).

Instalarea pilot cu Vault (`infra/pilot`) rămâne separată și neschimbată.

## 9. Ce s-a verificat și ce nu

| Ce | Stare |
|---|---|
| Pornirea, `launch-check`, copia în arhiva blocată, pierderea datelor și restaurarea, pe o mașină de probă în CI (rularea 53033283611) | PASS |
| Semnarea cu certificat propriu, cu o autoritate de certificare de test | PASS |
| Paginile publice, în română și engleză, inclusiv accesibilitatea | PASS |
| Un certificat calificat real | NOT EXECUTED |
| Un server real, domeniu, certificat public, furnizori S3 și SMTP reali | NOT EXECUTED |
| Restaurarea la o oră anume (jurnalul bazei de date) pe această instalare | NOT EXECUTED |
| Testul de securitate independent; aprobarea textelor de un jurist | NOT EXECUTED |
| Semnarea la distanță printr-un furnizor cu contract | NOT IMPLEMENTED |

Platforma **nu este gata de producție** până când condițiile din §4 nu sunt îndeplinite.
