# Módszertani napló

A dolgozat 3. fejezetéhez tartozó részletek: hogyan futott a mérés, és melyik fájl melyik eredményt adja. A fejezet- és táblázatszámok a dolgozatra utalnak.

**A dolgozat számai:**
- a számolás szabályait a `reports/SZAMITASOK.md` írja le;
- újraszámolni és összevetni a `python3 scripts/ellenoriz.py` paranccsal lehet.

## Környezet (3.2)

| Elem | Verzió, beállítás | Bizonyíték |
|---|---|---|
| Virtuális gép | Oracle VirtualBox, 8 vCPU, 8 GB RAM | `summary.json` → `vm` |
| Operációs rendszer | Kali GNU/Linux Rolling 2025.2, kernel 6.12.25 | `environment/os-release.txt`, `kernel.txt` |
| Webszerver, adatbázis, PHP | Apache 2.4.69, MariaDB 11.8.9, PHP 8.4.27 | `environment/apache-version.txt`, `mariadb-version.txt`, `php-version.txt` |
| DVWA | commit `502ac150ce37c20ca6e04cab7c5ca959f315f2d0`, csak a `http://127.0.0.1/DVWA` címen | `environment/dvwa-commit.txt` |
| ZAP | 2.17.0 (ascanrules 84, pscanrules 79), GUI, saját profil (`zap-profile/`) | `environment/zap.txt`, `zap-profile/add-ons-state.xml` |
| Böngésző a ZAP-futásokhoz és a szkriptes ismétléshez | Firefox ESR 128.10.1, geckodriver 0.37.1 | `environment/firefox-geckodriver.txt` |
| Kézi teszt | Burp Suite Community Edition 2026.4.2, beépített Chromium-alapú böngésző | `bizonyitek/burp-history-20261122.xml` |

## A mérés menete (3.3)

A `scripts/run_rounds.sh 1 2 3` három kört futtat. Körönként:
1. friss ZAP-indítás;
2. szintenként (Low, Medium, High) a `scripts/zap_level.py`;
3. a kézi technikák szkriptes ismétlése (`scripts/manual_tests.py`).

Egyszerre mindig csak egy lépés fut.

**Egy szint lépései:**
1. Az adatbázis visszaállítása a `backups/original-dvwa.sql` mentésből (`scripts/db.sh`, ellenőrzőösszeggel).
2. Látható belépés: a ZAP proxyján át futó Firefox (`scripts/wd.py`) belép (`admin` / `password`), majd a `security.php` oldalon kiválasztja a szintet.
3. A ZAP átveszi a munkamenetet: HTTP Sessions (`PHPSESSID`, `security`), Manual Authentication a `DVWA` kontextusban, forced user. Egy hitelesített próbakérés ellenőrzi a belépést és a szintet.
4. Bejárás: hagyományos spider, majd AJAX spider (1 böngésző, legfeljebb 4 perc).
5. Aktív szkennelés a `DVWA-thesis` profillal, 8 szál/host, 1 host/szkennelés.
6. Kimenet a `reports/runs/runN/level-<szint>/` mappába:
   - `run.log`: a szint naplója, benne az adatbázis visszaállítása;
   - `summary.json`: kérésszám, időtartamok, riasztások kockázat szerint;
   - `alerts-raw.json`: a nyers riasztások;
   - `ascan-progress.json`: szabályonkénti futásidő és kérésszám;
   - `scan-policy-scanners.json`: a ténylegesen használt szabálylista;
   - a ZAP HTML-, JSON- és MD-riportja.

**A szkriptes ismétlés eredménye:** `reports/runs/runN/manual/` (`results.json`, `run.log`, képernyőképek).

**A Blind SQLi ismétlése:** ugyanez a teszt külön is lefutott három körben, mindhárom szinten (`scripts/run_blind.sh` → `scripts/manual_blind.py` → `reports/runs/runN/manual-blind/`).

**A sikeres kihasználás feltétele a szkriptekben szigorúbb**, mint a dolgozat 3.5 pontjában leírt legkisebb feltétel:
- SQLi: az admin jelszóhash-e is kiolvasható;
- CSRF: az admin jelszava az adatbázisban ténylegesen megváltozik.

## ZAP-beállítások (3.4, M1)

**A `DVWA-thesis` profil** (`zap-profile/policies/DVWA-thesis.policy`) az alapértelmezett profil (`Default Policy.policy`) másolata: 53 kereső, MEDIUM küszöb és erősség. Egyetlen eltérés, hogy a DOM-alapú XSS-kereső (40026) ki van kapcsolva (3.8). A futás közben lekért szabálylista futásonként a `scan-policy-scanners.json`-ban van.

| Kizárt minta | Ok |
|---|---|
| `logout.php`, `login.php`, `setup.php`, `security.php` | kijelentkeztetne, adatbázist állítana vissza, szintet váltana |
| `vulnerabilities/csrf/test_credentials.php` | bejelentkezési próbát végez |
| `vulnerabilities/captcha` | a reCAPTCHA kulcsai nincsenek beállítva, a modul nem működik |
| `vulnerabilities/brute` | Medium szinten minden rossz belépés 2 mp-et alszik a munkamenet-zár alatt, ez a szkenner minden kérését feltartja |

**CSRF-őr.**
- **A probléma:** a CSRF-oldal űrlapjának beküldése (`csrf/?…&Change=…`) megváltoztatja az admin jelszavát. A ZAP a kontextusmintákat a lekérdezés (`?…`) levágása után illeszti, ezért ez a kérés kizárással nem tiltható.
- **A megoldás:** egy Replacer-szabály (`DVWA csrf-guard`) az automatikus eszközök (spider, AJAX spider, aktív szkenner) kéréseiben átnevezi a `Change=` paramétert.
- **Az eredmény:** a CSRF-oldal a hatókörben marad (a passzív CSRF-észleléshez kell), de a jelszó nem változik. A látható böngészős forgalomra a szabály nem vonatkozik.

## Eltérések a tervtől (3.8)

- **Gyengébb gép, DOM XSS-kereső.**
  - Az első mérés gyengébb gépen (4 vCPU, 4,6 GB) futott. A gép kétszer lefagyott, az első alkalommal a Low szint aktív szkennelése közben, amikor a DOM XSS-kereső (40026) szálanként egy Firefoxot indított.
  - Ezért a keresőt kikapcsoltuk, és a három kört az erősebb gépen (8 vCPU, 8 GB) egységes beállítással megismételtük.
  - A csomag eredményei mind az erősebb gépről valók.
- **Böngészős bejelentkezés.**
  - A ZAP beépített böngészős hitelesítése nem működött: a selenium kiegészítő olyan WebDriver-parancsot küld, amelyet a Firefox ESR 128 nem ismer.
  - Ezért a belépést saját WebDriver-kliens (`scripts/wd.py`) végzi, a ZAP pedig ezt a munkamenetet használja.
  - A bővítmények automatikus frissítése ki van kapcsolva (`run_rounds.sh`).
- **DoS.** A tervben szereplő DoS-mérés kimaradt, mert a dolgozatot a három webes sérülékenységtípusra szűkítettük.
- **A `security` süti és a megismételt Medium futás.**
  - Néhány kérés `security` süti nélkül ment ki. Ilyenkor a DVWA (`dvwa/includes/dvwaPage.inc.php`) a `low` szintet állítja be, és a ZAP egy ideig ezzel a sütivel küldte a további kéréseket.
  - Ezt minden Medium és High futásnál ellenőriztük (`scripts/check_security_cookie.sh`, a számolás szabálya a `SZAMITASOK.md`-ben).
  - Kimenet: `reports/runs/security-suti-ellenorzes.txt`.

  | Futás | számolt `Cookie:`-sor | ebből `security=low` | ebből a vizsgált modulokon |
  |---|---|---|---|
  | run1 Medium | 7737 | 75 | 0 |
  | run2 Medium (ismételt futás) | 8183 | 29 | 0 |
  | run3 Medium | 11237 | 17 | 0 |
  | run1–3 High | 8258 / 8842 / 9769 | 0 / 10 / 0 | 0 / 0 / 0 |
  | run2 Medium, első futás | 11205 | 1992 | **676** |

  - **Az érvényesség feltétele:** a vizsgált modulokra (sqli, sqli_blind, xss_r, xss_s, csrf) 0 kérés ment `security=low` sütivel. A nem vizsgált modulokra menő ilyen kérések az érvényességet nem érintik.
  - **A 2. kör Medium első futása ezt nem teljesítette**, ezért változatlan beállítással megismételtük (`scripts/run_ujrafuttatas_szennyezett.sh`, 2026-11-27 10:39–10:52 UTC, friss ZAP-indítással). A csomagban és a dolgozatban az ismételt futás eredménye szerepel.
  - **A munkamenet-fájlok** (futásonként 90–145 MB) a méretük miatt nincsenek a csomagban.
- **A `summary.json` `zap_cpu_limit` mezője** szöveges leírás. A tényleges magszámot a `vm.vcpu` mező adja (8).

## A 10202-es szabály két küszöbön (4.5.3)

A `scripts/run_10202.sh` → `scripts/check_10202.py` szintenként, három körben lekéri a CSRF-oldalt a ZAP-on át, alapértelmezett (MEDIUM), majd LOW küszöbön.

**Eredmény** (`reports/runs/check-10202.json`):
- **Alapértelmezett küszöbön** a 10202 egyik szinten sem jelezte a jelszócserélő űrlapot (0/3).
- **LOW küszöbön** Low és Medium szinten igen (3/3), High szinten nem (0/3), mert ott az űrlapon van `user_token`.

## Manuális vizsgálat és idők (3.5, VI. táblázat, 10. ábra)

**Saját Burp-teszt.**
- **A napló:** `reports/bizonyitek/burp-history-20261122.xml`, 2026-11-22 00:13–04:37 (CET), 225 kérés, Low és Medium szinten.
- **A 225 kérés összetétele:**
  - 142 a DVWA-ra (`127.0.0.1`) ment;
  - 69 a Burp beépített Chromium-böngészőjének automatikus kérése ugyanerre a helyi címre (`/.well-known/appspecific/com.chrome.devtools.json`);
  - 12 a böngészőben megnyitott PHP-dokumentációé (php.net);
  - 2 egy elgépelt címé (`http://dvwa/`).

  A vizsgálat kérései mind a helyi DVWA-ra mentek.
- **Képernyőképek:** a `reports/bizonyitek/screenshots/dvwa-burp/` mappában. A fájlok listája és ellenőrzőösszege az `index.csv`-ben és a `SHA256SUMS`-ban.
  - A 3., a 4. és az 5. ábra forrása: `xss-stored-low/Képernyőkép 2026-05-28 223516.png`, `sqli-low/Képernyőkép 2026-05-27 120847.png` és `sqli-med/Képernyőkép 2026-05-27 134841.png`.
  - A képek a sikeres kihasználást dokumentálják. A fájlidő nem időmérés, az időt a Burp-napló adja.

**A saját teszt ideje**, a **szakértő ideje** (CryptoCat-bemutató, `reports/bizonyitek/yt-referencia/`) és a **becsült idő** (Keystroke-Level Model): a szabályokat a `SZAMITASOK.md` írja le.
- A saját teszt egy körben, felfedező jelleggel készült.
- A Stored XSS és a CSRF Medium láncban készült: a CSRF Medium sikeres kérését a vendégkönyvbe Low szinten beültetett `<img>` indította (4.3).

## Teljes DVWA: viszonyítási alap és pontosság (3.6, V. táblázat)

- **Esetek:** 17 modul × 3 hibatípus × 3 szint = 153 eset. A captcha és a brute modul ki van zárva, mert a ZAP nem vizsgálta őket.
- **Szabályok:**
  - SQLi = CWE-89.
  - XSS = CWE-79. A tárolt XSS akkor is számít, ha az adat más modulban kerül be. Ami csak más hiba, például parancsinjekció kihasználásával áll elő, az annál a hibánál számít.
  - CSRF = CWE-352: módosító kérés kiszámíthatatlan token, illetve megbízható Origin- vagy Referer-ellenőrzés nélkül. A csak olvasó kérés nem sérülékeny.
  - A döntés mindig a DVWA forráskódján alapul.
- **Fájlok:**
  - `reports/precision/GT_ellenorzes_VEGLEGES.xlsx`: cellánként a forráskód alapján előkészített javaslat, az indoklás fájl:sor hivatkozással és a döntés (151 elfogadva, 2 módosítva). A döntési szabályok a `Dontesi_alap` lapon vannak.
  - `reports/precision/gt_modul_tipus.csv`: a döntések, a `scripts/gt_atvetel.py` viszi át őket. 48 sérülékeny, 105 nem sérülékeny eset.
  - `reports/precision/fn_okok.csv`: a 30 kihagyás csoportja cellánként (4.5.3).
- **Számítás:** `scripts/precision_matrix.py` → `reports/tables-runs/precision-B-matrix.csv`.
  - Többségi szabály (legalább 2 kör), típusszintű egyezés.
  - Az összesítéseket a `scripts/statisztika.py` számolja: TP 18, FP 19, FN 30, TN 86 → pontosság 0,49, recall 0,38, FPR 0,18.
  - Mind a 19 téves riasztás a 10202-es szabályból jön, csak olvasó űrlapokon.

## Újramérés: mi változik és miért

Az újraszámolás (`scripts/ellenoriz.py`) a tárolt adatokból mindig ugyanazokat a számokat adja. A mérés megismétlésekor viszont néhány érték körről körre kissé változik. A három rögzített kör tartománya:

| Mennyiség | A három kör | Ok |
|---|---|---|
| A felismerések a 15 esetben | egy kivétellel minden körben azonos | a ZAP keresői ugyanarra a válaszra ugyanúgy döntenek |
| Tárolt XSS, High | 1 körben tárolt, 2-ben reflektált XSS-ként jelezte | a tárolt XSS keresője egy második oldal-lekérésen múlik; a többségi szabály ezt kezeli |
| Aktív szkennelés, kérés | Low 11 539–11 558, Medium 11 422–11 436, High 11 238–11 265 | a bejárás eredményétől és a szálak ütemezésétől függ |
| AJAX spider, talált elem | 141–149 | időkorlátos (4 perc), böngészővel jár be |
| Riasztás szintenként | 848–881 | főleg a bejárt oldalakon talált passzív jelzések |
| Aktív szkennelés ideje | Low 252, Medium 401–402, High 61–72 s | Low és Medium szinten az időalapú 40019 dominál; a futásidő a géptől is függ |
| A 10202 példányai | 22 / 24 / 16 minden körben | passzív, a válaszokból számol |
| Szkriptes ismétlés | minden körben 12/12 és 3/3 | rögzített lépések és payloadok |

**Egy új kör összevetése a rögzítettekkel:** `python3 scripts/ellenoriz.py --uj-meres reports/runs/runN`.

**Nem ismételhető meg:** az egyszeri Burp-munkamenet ideje (egy tesztelő, egy kör).

## Reprodukálás

### Újraszámolás a tárolt adatokból

```bash
pip install -r requirements.txt
```

```bash
python3 scripts/ellenoriz.py
```

Az ellenőrző szkript ideiglenes másolatban futtatja a `precision_matrix.py`, `emberi_ido.py`, `statisztika.py`, `gt_atvetel.py` és `diagramok.py` szkriptet. A kimeneteket és a dolgozat számait (`reports/dolgozat_szamai.csv`) összeveti a tárolt értékekkel.

### A mérés megismétlése

Csak a helyi gépen futó DVWA ellen (3.9). A mérés felülírja a `reports/` tartalmát, ezért külön klónban érdemes futtatni.

**A lépések:**
1. Kali Linux (vagy Debian) Apache-csal, MariaDB-vel és PHP-val. Az `environment/` verziói az irányadók.
2. DVWA a `502ac150` commitból a `/var/www/html/DVWA` alá, a `backups/original-config.inc.php` beállítással. Ez a `dvwa` adatbázis-felhasználót használja, `p@ssw0rd` jelszóval.
3. Az adatbázis betöltése: `scripts/db.sh restore` (a `backups/original-dvwa.sql`-t az ellenőrzőösszeg után tölti be).
4. ZAP 2.17.0 a `/usr/local/bin/zap.sh` útvonalon. A `zap-profile/config.xml`-ben a `ZAP_PROFIL_MAPPA` helyére a klónozott `zap-profile` mappa teljes útvonala kerül:

   ```bash
   sed -i "s#ZAP_PROFIL_MAPPA#$PWD/zap-profile#g" zap-profile/config.xml
   ```

5. Firefox ESR 128 és a hozzá illő geckodriver. A `scripts/wd.py` a `zap-profile/webdriver/linux/64/geckodriver`-t vagy a `GECKODRIVER` környezeti változóban megadott útvonalat használja.
6. Saját ZAP API-kulcs a gyökérben, a `zap-api-key.txt` fájlban. Ez a fájl nincs a csomagban, és nem kerülhet bele.
7. Grafikus felület (`DISPLAY=:0`), `xdotool`, `curl`, `binutils` (`strings`), MariaDB-kliens, Python 3 a `requirements.txt` csomagjaival.

**A futtatás sorrendje:**

```bash
scripts/run_rounds.sh 1 2 3
```

```bash
scripts/run_blind.sh
```

```bash
scripts/run_10202.sh
```

```bash
python3 scripts/precision_matrix.py && python3 scripts/emberi_ido.py && python3 scripts/statisztika.py && python3 scripts/diagramok.py
```

## Szkriptek és kimenetek

| Szkript | Feladat | Kimenet (`reports/`) | Dolgozat |
|---|---|---|---|
| `run_rounds.sh` | három kör: ZAP Low/Medium/High és szkriptes ismétlés | `runs/runN/` | 3.3, 4.1 |
| `zap_level.py` | egy szint ZAP-vizsgálata | `runs/runN/level-*/` | III., VII. táblázat, 4.1, 4.2, M1 |
| `wd.py` | WebDriver-kliens a látható belépéshez | – | 3.8 |
| `manual_tests.py` | a kézi technikák szkriptes ismétlése | `runs/runN/manual/` | 3.5, 4.3, M2 |
| `run_blind.sh`, `manual_blind.py` | a Blind SQLi szkriptes ismétlése | `runs/runN/manual-blind/` | 3.5, 4.3 |
| `run_ujrafuttatas_szennyezett.sh` | a run2 Medium megismétlése | `runs/run2/level-medium/` | 3.8 |
| `check_security_cookie.sh` | a `security` süti ellenőrzése | `runs/security-suti-ellenorzes.txt` | 3.3, 3.8 |
| `run_10202.sh`, `check_10202.py` | a 10202-es szabály két küszöbön | `runs/check-10202.json`, `.log` | 4.5.3 |
| `db.sh`, `phase.sh` | adatbázis-visszaállítás, a fázisok időbélyege | `phases.csv` (méréskor) | 3.3 |
| `precision_matrix.py` | a teljes DVWA cellái | `tables-runs/precision-B-matrix.csv` | V. táblázat |
| `gt_atvetel.py` | a viszonyítási alap átvétele a munkafüzetből | `precision/gt_modul_tipus.csv` | 3.6 |
| `emberi_ido.py` | a saját teszt ideje és a becsült idő | `runs/emberi-ido/` | VI. táblázat |
| `statisztika.py` | a dolgozat számai a nyers adatokból | `tables-runs/statisztika.csv`, `.md` | III–VI. táblázat, 4–7. fejezet |
| `diagramok.py` | a 9. és a 10. ábra | `abrak/` | 4.4 |
| `ellenoriz.py` | újraszámolás és összevetés | képernyő | – |
