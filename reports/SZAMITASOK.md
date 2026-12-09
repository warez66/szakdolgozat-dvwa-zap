# Hogyan számoltuk a dolgozat számait

Ez a leírás a dolgozat minden számához megadja, melyik fájlból, milyen szabállyal és melyik szkripttel készült.

**Hol vannak a számok:**
- **A dolgozat számai gépi listában:** `reports/dolgozat_szamai.csv` (kulcs, fejezet, érték a dolgozatban, forrás, szkript).
- **Az újraszámolt értékek:** `reports/tables-runs/statisztika.csv`. Ugyanez táblázatokba rendezve a `statisztika.md`.
- **Egy paranccsal újraszámol és összevet mindent:**

```bash
python3 scripts/ellenoriz.py
```

Az útvonalak a `reports/` mappához képest értendők, ha nem `scripts/`-tel kezdődnek.

## Közös szabályok

- **Többségi szabály.** A ZAP egy jelzése akkor találat, ha a három körből legalább kettőben megjelent.
- **Melyik ZAP-szabály számít találatnak (3.6).** Csak ezek, mindig a modul útvonalán (például `/vulnerabilities/sqli/`):
  - SQLi: 40018–40022, 40027;
  - reflektált XSS: 40012;
  - tárolt XSS: 40014, 40016, 40017;
  - CSRF: 10202.

  A mérés riasztásai közül ezekből ténylegesen a 40018, a 40012, a 40014 és a 10202 fordul elő.
- **A fő vizsgálat 15 esete (III. táblázat).** Ha a tárolt XSS-modult a ZAP csak reflektált XSS-ként (40012) jelezte, az **részleges** találat.
  - **Szigorú recall:** a részleges találat kihagyás.
  - **Engedékeny recall:** a részleges találat is találat.
- **A teljes DVWA 153 esete (V. táblázat).** Az egyezés típusszintű: egy modul XSS-cellája akkor jelzett, ha bármelyik XSS-szabály jelzett a modul útvonalán. Az altípust itt nem nézzük, így a tárolt XSS-modulon a 40012 is XSS-találat.
- **Kerekítés:** a dolgozat írásmódja szerint fél felfelé, tizedesvesszővel. A 10. ábra kivétel, lásd ott.

## Számok fejezetenként

| Fejezet | A dolgozat értéke | Bemenet | Szabály, képlet | Szkript |
|---|---|---|---|---|
| 3.2 | Burp Suite 2026.4.2 | `bizonyitek/burp-history-20261122.xml` | a napló `burpVersion` mezője | `statisztika.py` |
| 3.2 | ZAP 2.17.0, ascanrules 84, pscanrules 79 | `environment/zap.txt` | a ZAP indítónaplójának két sora | – |
| 3.2, M1 | Firefox ESR 128.10.1, geckodriver 0.37.1 | `environment/firefox-geckodriver.txt` | a ZAP naplójában rögzített WebDriver-képességek | – |
| 3.2 | Kali 2025.2, Apache 2.4.69, MariaDB 11.8.9, PHP 8.4.27, DVWA 502ac150 | `environment/*.txt` | a parancsok kimenete a mérés előtt | – |
| 3.5 | 225 kérés | `bizonyitek/burp-history-20261122.xml` | a napló elemeinek száma | `statisztika.py` |
| 3.3, 3.8 | minden futás ellenőrizve; 676 kérés | `runs/security-suti-ellenorzes.txt` | lásd lent: „A security-süti ellenőrzése” | `check_security_cookie.sh` |
| 4.1 | 11 248–11 549 kérés | `runs/run1-3/level-*/summary.json` | `ascan_requests` szintenként a három kör átlaga; a legkisebb és a legnagyobb szintátlag | `statisztika.py` |
| 4.1 | 252 / 401 / 65 s | `summary.json` | `durations_s.ascan`, a három kör átlaga szintenként | `statisztika.py` |
| 4.1 | 848–881 riasztás | `runs/run1-3/level-*/alerts-raw.json` | a riasztások száma szintenként és körönként, a legkisebb és a legnagyobb | `statisztika.py` |
| 4.2 | 10202: 22, 24 és 16 | `alerts-raw.json` | a 10202-es riasztások száma szintenként (mindhárom körben azonos) | `statisztika.py` |
| 4.2, 4.5.3 | 19 téves riasztás, mind a 10202-ből | `tables-runs/precision-B-matrix.csv`, `precision/GT_ellenorzes_VEGLEGES.xlsx` | az FP-cellák mind CSRF-típusúak; a CSRF-cellát csak a 10202 jelezte | `precision_matrix.py`, `statisztika.py` |
| III. táblázat | 15 eset, TP / részleges / FN, körszámmal | `alerts-raw.json` | közös szabályok; a zárójelben a körök száma, amelyben jelzett | `statisztika.py` |
| III. táblázat, 4.3 | manuális 15/15, a szkriptes ismétlés 3/3 | `runs/run1-3/manual/results.json`, `runs/run1-3/manual-blind/results.json` | `success: true` a körök többségében; a Low és Medium Burp-tesztet a Burp-napló és a képek igazolják | `statisztika.py` |
| IV. táblázat | pontosság 1,00 | III. táblázat | TP / (TP + FP); a 15 eset mind valódi hiba, ezért FP nincs | `statisztika.py` |
| IV. táblázat | recall szigorúan 0,60 / 0,60 / 0,20 / 0,47 | III. táblázat | TP / 5 szintenként, TP / 15 összesen | `statisztika.py` |
| IV. táblázat | 95% CI 0,23–0,88 / 0,04–0,62 / 0,25–0,70 | III. táblázat | Wilson-intervallum, z = 1,96 | `statisztika.py` |
| IV. táblázat | recall engedékenyen 0,80 / 0,80 / 0,40 / 0,67 | III. táblázat | (TP + részleges) / esetszám | `statisztika.py` |
| IV. táblázat | F1 0,75 / 0,75 / 0,33 / 0,64 | IV. táblázat | 2 · P · R / (P + R), a szigorú recall-lal | `statisztika.py` |
| IV. táblázat | manuális 1,00, együttes 1,00 | III. táblázat | igazolt / esetszám; együttes: amit bármelyik módszer megtalált | `statisztika.py` |
| 4.4, 5.1 | Fisher: p = 0,20 és 0,02 (H1), 0,52 (H2), 0,07 (H4) | III. táblázat | Fisher-féle pontos próba, kétoldali:<br>H1: XSS+SQLi 7/12 vs CSRF 0/3, engedékenyen 10/12 vs 0/3;<br>H2: Medium 3/5 vs High 1/5;<br>H4: a két SQLi-modul Low+Medium 4/4 vs High 0/2 | `statisztika.py` |
| 4.4, 5.1, 7.1 | McNemar: p = 0,008; szintenként 0,50 / 0,50 / 0,13 | III. táblázat | McNemar-próba pontos (binomiális) változata: 8 eset csak manuálisan (Low 2, Medium 2, High 4), fordítva 0 | `statisztika.py` |
| V. táblázat | TP, FP, FN, TN, pontosság, recall, F1, FPR | `tables-runs/precision-B-matrix.csv` | a 9 alapcella (szint × típus) összegei soronként; FPR = FP / (FP + TN) | `precision_matrix.py`, `statisztika.py` |
| 4.4, VIII. táblázat | véletlenhez mért előny: SQLi 0,36, XSS 0,32, CSRF 0,01 | V. táblázat | Youden-index: J = recall − FPR | `statisztika.py` |
| 4.5.2 | 40019: 302 s és 1,8 s | `runs/run1-3/level-*/ascan-progress.json` | a 40019-es szabály saját futásideje (ms), a három kör átlaga | `statisztika.py` |
| 4.5.3 | 10202: alapküszöbön 0/3; LOW küszöbön Low 3/3, Medium 3/3, High 0/3 | `runs/check-10202.json` | lásd lent: „A 10202-es szabály két küszöbön” | `check_10202.py` |
| 4.5.3 | 30 kihagyás: 5 + 13 + 3 + 9 | `precision/fn_okok.csv` | a 30 FN-cella csoportja és indoklása cellánként | `statisztika.py` |
| 5.3 | 22 határeset; pontosság 0,49–0,62, recall 0,37–0,45 | `precision/GT_ellenorzes_VEGLEGES.xlsx` | lásd lent: „Határesetek” | `statisztika.py` |
| VI. táblázat | a szakértő ideje | `bizonyitek/yt-referencia/yt-ellenorzes.json` | a CryptoCat-videók Low / Med / High fejezetének hossza (mp) | `statisztika.py` |
| VI. táblázat | a saját teszt ideje | `runs/emberi-ido/burp-meres.json` | lásd lent: „A saját teszt ideje” | `emberi_ido.py` |
| VI. táblázat | a becsült idő | `runs/emberi-ido/klm-modell.json` | lásd lent: „Becsült idő” | `emberi_ido.py` |
| 4.4, 10. ábra | a ZAP gépideje: 5,3–10,9 perc; 7.1: 5–11 perc | `summary.json` | spider + AJAX spider + aktív szkennelés (`durations_s`), a három kör átlaga szintenként | `statisztika.py` |
| 4.4 | egy kör kezelése kb. 3,5 perc | `klm-modell.json` | KLM: az egyszeri lépések + 3 × a szintenkénti lépések (210,9 mp); egy kör három szint | `statisztika.py` |
| 4.5.4 | a szakértő 21–27 perc szintenként | VI. táblázat | a szakértő idejének szintenkénti összege (1275 / 1599 / 1368 mp) | `statisztika.py` |
| 4.5.4 | a saját teszt 49–78 perc; 1,4–2,2-szeres | VI. táblázat | a hét mért eset összege 5, illetve 10 perces szünethatárral; osztva a szakértő idejével ugyanebben a hét esetben (2085 mp) | `statisztika.py` |
| 4.5.4 | SQLi Medium 20–34, CSRF Medium 18–27 perc; 12 és 19 próbálkozás | `burp-meres.json` | lásd lent: „A saját teszt ideje” | `emberi_ido.py` |
| 4.5.4 | a szkriptes ismétlés körönként kb. 2 perc | `runs/run1-3/manual/run.log` | az első és az utolsó naplósor közti idő (117, 118, 118 mp) | `statisztika.py` |
| 5.2 | ZAP: kb. 25 perc, 7 hiba, óránként kb. 17 | `summary.json` | 7 / (a három szint gépideje órában) | `statisztika.py` |
| 5.2, 6. | szakértő: 71 perc, 15 eset, óránként kb. 13 | VI. táblázat | 15 / (4242 mp órában) | `statisztika.py` |
| 6. | a kihagyott 8 eset kb. 38 perc | VI. táblázat, III. táblázat | a ZAP által nem TP-ként jelzett 8 eset szakértői idejének összege (2306 mp) | `statisztika.py` |
| M1 | 53 kereső, a 40026 kikapcsolva, 8 szál/host | `runs/run1-3/level-*/scan-policy-scanners.json`, `summary.json` | a futás közben lekért szabálylista; mind a 9 futásban azonos | `statisztika.py` |
| 9. ábra | recall szintenként | IV. táblázat | a IV. táblázat értékei százalékban | `diagramok.py` → `abrak/9-abra-recall-szintenkent.png` |
| 10. ábra | szakértő, ZAP és becsült idő szintenként | VI. táblázat, `summary.json` | lásd lent: „A 10. ábra” | `diagramok.py` → `abrak/10-abra-ido-szintenkent.png` |

## Szabályok részletesen

### A security-süti ellenőrzése (3.3, 3.8)

**A szkript:** a `scripts/check_security_cookie.sh` a futás ZAP-munkamenet-fájljának szövegét olvassa.
- Minden `Cookie:` kezdetű sort az előtte álló legutolsó `GET`/`POST http…` kérés-sorhoz rendel.
- Megszámolja, hány ilyen sorban szerepel a `security=low`.
- Megszámolja, ebből hány tartozik a vizsgált modulok (sqli, sqli_blind, xss_r, xss_s, csrf) kéréseihez.

**A kimenet oszlopai** (`runs/security-suti-ellenorzes.txt`):
- a számolt `Cookie:`-sorok száma;
- ebből `security=low`;
- ebből a vizsgált modulokon.

**Érvényesség:** egy Medium vagy High futás akkor érvényes, ha a harmadik szám 0. A hat érvényes futásban 0. A 2. kör Medium első futásában 676, ezért azt a futást megismételtük (3.8).

**Az ellenőrizhetőség korlátja:**
- A szkript bemenete a futás ZAP-munkamenet-fájlja (futásonként 90–145 MB), amely a mérete miatt nincs a csomagban; kérésre átadható.
- A csomag a szkriptet és a kimenetét tartalmazza. A munkamenetekkel a szkript ugyanezeket a sorokat adja.

### A 10202-es szabály két küszöbön (4.5.3)

A `scripts/run_10202.sh` → `scripts/check_10202.py` szintenként, három körben ezt teszi:
1. Új ZAP-munkamenet és belépés.
2. A ZAP-on át lekéri a CSRF-oldalt.
3. Megnézi, jelez-e a 10202-es szabály az alapértelmezett, majd a LOW küszöbön.

A kimenet a `runs/check-10202.json` (és `.log`). A szkript a jelszócserélő űrlapot vizsgálta.

**A „csak olvasó űrlapok” LOW küszöbön:** ezeket a 10202 már az alapküszöbön is jelezte. Ez a teljes DVWA 19 téves riasztása (V. táblázat). A küszöb csökkentése a jelzések körét csak bővíti (ZAP, é. n.-g).

### A saját teszt ideje (VI. táblázat, 4.5.4)

A `scripts/emberi_ido.py` a Burp-napló (`bizonyitek/burp-history-20261122.xml`) időbélyegeiből dolgozik. Minden eset egy modul és egy szint párosa; a szintet a kérés `security` sütije adja.

**A szabályok:**
- **Kezdet:** az első kérés az adott modulra az adott szinten.
- **Siker:** az első kérés, amelynek válasza igazolja a támadást:
  - SQLi: `union` vagy `or` az `id` mezőben, és több sor a válaszban;
  - XSS: `<script`, `onerror` vagy `onload` payload, és a payload változatlanul a válaszban;
  - CSRF: „Password Changed”, és a kérés nem a CSRF-oldal saját űrlapjáról jött (Referer).
- **Idő:** a kizárólagos aktív idő.
  - A napló egymást követő kérései közti köz ahhoz az esethez számít, amelyikre a következő kérés megy. Modulon kívüli kérésnél az utoljára használt esethez.
  - Egy köz csak egy esethez számít.
  - A szünetnél hosszabb köz kimarad. A szünethatár 5 perc (alsó érték) és 10 perc (felső érték), ezért az eredmény sáv.
  - Az eset ideje a kezdet és a siker közé eső közök összege.
- **Próbálkozás:** a kezdet és a siker között az adott modul oldalára küldött, paramétert tartalmazó kérések száma. A CSRF-esetnél ide számít:
  - a vendégkönyvbe küldött, a CSRF-oldalra mutató payload;
  - a CSRF-oldal kérései;
  - a CSRF-modul `test_credentials.php` kérései.
- **Ahol nincs mért idő (–):** minden High eset, a Blind SQLi és az SQLi Low. Ezekre a napló nem tartalmaz kérést.

### Becsült idő (VI. táblázat, 4.4, 10. ábra)

**A modell:** Keystroke-Level Model (Card et al., 1980), a `scripts/emberi_ido.py` `model()` része.
- **Operátorok:**
  - K = 0,28 s (billentyű);
  - P = 1,1 s (mutatás);
  - BB = 0,2 s (kattintás);
  - H = 0,4 s (kézváltás);
  - M = 1,35 s (gondolkodás).
- **Képletek:** esetenként a szkriptes ismétlés technikájából és payloadjából (`klm_s`, `keplet` a `runs/emberi-ido/klm-modell.json`-ban).
- **A ZAP egy körének kezelése:** az egyszer elvégzett lépések és háromszor a szintenkénti lépések összege, 210,9 mp, vagyis kb. 3,5 perc. Egy kör három szint.

### A 10. ábra

- **A szakértő ideje:** a VI. táblázat szintenkénti összege.
- **A becsült idő:** a VI. táblázat értékeinek szintenkénti összege: 134,6 / 159,3 / 179,9 mp.
- **A ZAP gépideje:**
  1. Körönként a spider, az AJAX spider és az aktív szkennelés idejének összege percben.
  2. Ezt a Python `round()` függvénye 0,1 percre kerekíti (például 5,25 → 5,2).
  3. A három kör átlaga visszaváltva másodpercre: 504 / 654 / 316 mp.
- **A szövegben** (5,3–10,9 perc, kb. 25 perc) a kerekítés nélküli átlag szerepel: 506,0 / 655,3 / 318,7 mp. Mindkettő a `statisztika.csv`-ben van.

### Viszonyítási alap és határesetek (3.6, 5.3)

**A munkafüzet** (`precision/GT_ellenorzes_VEGLEGES.xlsx`, Ellenorzes lap): a 153 eset mindegyikéhez tartalmaz:
- a forráskód alapján, a `Dontesi_alap` lap szabályai szerint előkészített javaslatot (leírás, fájl:sor hivatkozás);
- a döntést (`DÖNTÉSED`: 151 elfogadva, 2 módosítva).

**A CSV:** a döntéseket a `scripts/gt_atvetel.py` viszi át a `precision/gt_modul_tipus.csv`-be. Eredmény: 48 sérülékeny, 105 nem sérülékeny eset.

**Határeset:** az az eset, amelynek „Javasolt döntés indoka” oszlopa „Határeset”-tel kezdődik. Ez 22 eset: 5 FP, 9 TN, 8 FN.

**A két forgatókönyv:**

| Ha a 22 határeset… | TP / FP / FN / TN | Pontosság | Recall |
|---|---|---|---|
| mind sérülékeny | 23 / 14 / 39 / 77 | 0,62 | 0,37 |
| egyik sem sérülékeny | 18 / 19 / 22 / 94 | 0,49 | 0,45 |

### A 30 kihagyás csoportjai (4.5.3)

Cellánként a `precision/fn_okok.csv` tartalmazza a csoportot és az indoklást.

| Csoport | Db | Esetek |
|---|---|---|
| beállítás | 5 | xss_d XSS (3 szint): kikapcsolt DOM XSS-kereső; bac SQLi (Low, Medium): X-Forwarded-For fejléc, amelyet a ZAP alapbeállításban nem támad |
| máshol jelent meg | 13 | csrf CSRF (3); sqli és sqli_blind SQLi High; sqli XSS (3); authbypass XSS (3); bac XSS (Low, Medium) |
| mérlegelést igényelt | 3 | authbypass CSRF (3): token nélküli JSON-kérés, határeset |
| szokatlan bemenet | 9 | upload XSS (3): fájlnév; api XSS (Low, Medium): URL-útvonal; authbypass SQLi (3): JSON-mezők; csp XSS High: jsonp-callback |
