# Automatizált és manuális webalkalmazás-sérülékenységdetektálási módszerek összehasonlítása kontrollált DVWA környezetben

Szakdolgozat – Schaff Péter, Mérnökinformatikus BSc, Nyíregyházi Egyetem, 2027

Ez a tároló a dolgozat M3. mellékletében leírt elektronikus mérési csomag. Csak azok a mérések és fájlok vannak benne, amelyekre a dolgozat épít. Az alábbi táblázatok megmutatják, melyik mérés hol van, mi mit csinál, és a dolgozat melyik részéhez tartozik.

## A mérések és adataik

| Mérés | Fájlok | A dolgozatban |
|---|---|---|
| ZAP-vizsgálat, három kör, Low / Medium / High szint | `reports/runs/run1-3/level-{low,medium,high}/`: `summary.json` (kérésszám, időtartamok), `alerts-raw.json` (riasztások), `ascan-progress.json` (szabályonkénti futásidő), `scan-policy-scanners.json` (a használt szabálylista), `run.log` (napló), a ZAP HTML-, JSON- és MD-riportja | 4.1, 4.2, III., V., VII. táblázat, 4.5.2, M1 |
| A kézi technikák szkriptes ismétlése, három kör | `reports/runs/run1-3/manual/` és `manual-blind/`: `results.json`, napló, képernyőképek; a CSRF támadó oldalai: `reports/manual/attacker-site/` | 4.3, III. táblázat, M2 |
| Saját, kézi Burp-teszt (Low, Medium) | `reports/bizonyitek/burp-history-20261122.xml` (225 kérés), `reports/bizonyitek/screenshots/`, a fájlok listája és ellenőrzőösszege (`index.csv`, `SHA256SUMS`) | 3.5, 4.3 |
| Viszonyítási alap (ground truth), teljes DVWA, 153 eset | `reports/precision/GT_ellenorzes_VEGLEGES.xlsx` (cellánként a döntés és az indoklás), `gt_modul_tipus.csv` (a kiértékelés bemenete), `fn_okok.csv` (a 30 kihagyás csoportja) | 3.6, V. táblázat, 4.5.3, 5.3 |
| A 10202-es CSRF-szabály két küszöbön | `reports/runs/check-10202.json`, `.log` | 4.5.3 |
| A `security` süti ellenőrzése futásonként | `reports/runs/security-suti-ellenorzes.txt` (köztük a megismételt Medium futás 676-os sora) | 3.3, 3.8 |
| Időadatok | `reports/runs/emberi-ido/burp-meres.json` (saját teszt), `klm-modell.json` (becsült idő), `reports/bizonyitek/yt-referencia/` (a szakértő ideje) | VI. táblázat, 4.4, 4.5.4, 10. ábra |
| A dolgozat táblázatai, számai és ábrái | `reports/tables-runs/statisztika.md` és `.csv`, `precision-B-matrix.csv` (a V. táblázat cellái), `reports/abrak/` (9. és 10. ábra) | III–VI. táblázat, 4.4, 5.1 |

## A környezet és a leírások

| Hol | Mi ez | A dolgozatban |
|---|---|---|
| `environment/` | a mérési környezet verziói: Kali, Apache, MariaDB, PHP, DVWA commit, ZAP, Firefox | 3.2 |
| `zap-profile/` | a ZAP beállításai (`config.xml`), a `DVWA-thesis` vizsgálati profil és az alapprofil (eltérés: a 40026-os DOM XSS-kereső ki van kapcsolva), a bővítmények verziói (`add-ons-state.xml`) | 3.2, 3.4, M1 |
| `backups/` | a DVWA kiinduló adatbázisa (`original-dvwa.sql`), beállítása és ellenőrzőösszege | 3.3 |
| `reports/MODSZERTAN.md` | a mérés menete, a beállítások, a tervtől való eltérések | 3. fejezet |
| `reports/SZAMITASOK.md`, `reports/dolgozat_szamai.csv` | a dolgozat minden száma: melyik fájlból, milyen szabállyal, melyik szkripttel készült | 3–7. fejezet |
| `olvassel.txt`, `readme.txt` | telepítési és futtatási leírás magyarul és angolul | M3 |
| `dolgozat/Szakdolgozat_Schaff_Peter.pdf` | a beadott szakdolgozat | – |
| `requirements.txt`, `SHA256SUMS` | a Python-csomagok listája; a csomag minden fájljának ellenőrzőösszege | – |

## Szkriptek

| Szkript | Mit csinál | Kimenet (`reports/`) | A dolgozatban |
|---|---|---|---|
| `run_rounds.sh` | három mérési kör: körönként friss ZAP, szintenként a ZAP-vizsgálat, majd a szkriptes ismétlés | `runs/runN/` | 3.3, 4.1 |
| `zap_level.py` | egy szint ZAP-vizsgálata: adatbázis-visszaállítás, belépés, spider, AJAX spider, aktív szkennelés, riportok | `runs/runN/level-*/` | 3.4, 4.1, 4.2, M1 |
| `wd.py` | a látható belépést végző WebDriver-kliens | – | 3.8 |
| `manual_tests.py` | a kézi technikák szkriptes ismétlése látható Firefoxban | `runs/runN/manual/` | 3.5, 4.3, M2 |
| `run_blind.sh`, `manual_blind.py` | a Blind SQLi szkriptes ismétlése három körben | `runs/runN/manual-blind/` | 3.5, 4.3 |
| `run_ujrafuttatas_szennyezett.sh` | a 2. kör Medium futásának megismétlése | `runs/run2/level-medium/` | 3.8 |
| `check_security_cookie.sh` | a `security` süti ellenőrzése a ZAP-munkamenetekben | `runs/security-suti-ellenorzes.txt` | 3.3, 3.8 |
| `run_10202.sh`, `check_10202.py` | a 10202-es szabály két küszöbön | `runs/check-10202.json` | 4.5.3 |
| `db.sh`, `phase.sh` | az adatbázis visszaállítása; a mérés szakaszainak időbélyege | – | 3.3 |
| `precision_matrix.py` | a teljes DVWA 153 esetének kiértékelése | `tables-runs/precision-B-matrix.csv` | V. táblázat |
| `gt_atvetel.py` | a viszonyítási alap döntéseinek átvétele a munkafüzetből | `precision/gt_modul_tipus.csv` | 3.6 |
| `emberi_ido.py` | a saját teszt ideje a Burp-naplóból; a becsült idő | `runs/emberi-ido/` | VI. táblázat |
| `statisztika.py` | a dolgozat számai, táblázatai és próbái a nyers adatokból | `tables-runs/statisztika.*` | III–VI. táblázat, 4–7. fejezet |
| `diagramok.py` | a 9. és a 10. ábra | `abrak/` | 4.4 |
| `ellenoriz.py` | újraszámol mindent, és összeveti a dolgozat számaival | képernyő | – |

## Ellenőrzés egy paranccsal

A dolgozat számai a tárolt mérési adatokból újraszámolhatók:

```bash
pip install -r requirements.txt
```

```bash
python3 scripts/ellenoriz.py
```

A szkript ideiglenes másolatban újrafuttatja a számító szkripteket, és kiírja, hogy a dolgozat 161 száma és a tárolt kimenetek egyeznek-e. A mérés megismétlésének lépései az `olvassel.txt`-ben vannak.

## Fontos

- A mérés kizárólag a helyi gépen (127.0.0.1) futó DVWA ellen készült. A szkripteket más rendszer ellen futtatni tilos (dolgozat 3.9).
- A ZAP API-kulcsa titkos, ezért nincs a csomagban. A szkriptek a gyökérben lévő `zap-api-key.txt` fájlból olvassák, a méréshez saját kulcs kell. A `zap-profile/config.xml`-ben a helyén `REDACTED-ZAP-API-KEY` áll.
- A ZAP-munkamenetek a méretük miatt (futásonként 90–145 MB) nincsenek a csomagban.
- A manuális teszt Burp Suite-tal, kézzel készült (Low és Medium szint, 225 kérés). A High szint és a Blind SQLi manuális eredménye a kézi lépéseket megismétlő szkriptből származik.
- A munka megosztása (dolgozat 3.3): a mérés tervezése, a beállítási döntések, a kézi Burp-teszt, a viszonyítási alap döntései és az eredmények értelmezése a szerző munkája. A szkriptek MI-alapú programozási asszisztens (Anthropic Claude) segítségével készültek.
