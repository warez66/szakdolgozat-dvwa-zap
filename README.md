# Automatizált és manuális webalkalmazás-sérülékenységdetektálási módszerek összehasonlítása kontrollált DVWA környezetben

Szakdolgozat – Schaff Péter, Mérnökinformatikus BSc, Nyíregyházi Egyetem, 2027

Ez a tároló a dolgozat M3. mellékletében leírt elektronikus mérési csomag: a szkriptek, a ZAP beállításai, a DVWA kiinduló adatbázisa, a környezet verziói, a mérési eredmények és naplók, valamint a reprodukálhatósághoz szükséges leírás.

## Gyors ellenőrzés

A dolgozat számait a tárolt mérési adatokból egy paranccsal újra lehet számolni és össze lehet vetni:

```bash
pip install -r requirements.txt
```

```bash
python3 scripts/ellenoriz.py
```

**Az ellenőrző szkript:**
- ideiglenes másolatban újrafuttatja a számító szkripteket;
- az eredményt bájtra összeveti a tárolt kimenetekkel;
- minden dolgozatbeli számot (`reports/dolgozat_szamai.csv`) összevet az újraszámolt értékkel.

Az egyes számok kiszámítását a `reports/SZAMITASOK.md` írja le.

## Hol mi található (a dolgozat fejezetei szerint)

| A dolgozatban | Fájl(ok) |
|---|---|
| 3.2 környezet | `environment/`, `zap-profile/add-ons-state.xml` |
| 3.3 a mérés menete, 3.8 eltérések | `reports/MODSZERTAN.md`, `scripts/run_rounds.sh`, `scripts/zap_level.py`, `reports/runs/security-suti-ellenorzes.txt` |
| 3.4, M1 ZAP-beállítások | `zap-profile/config.xml`, `zap-profile/policies/DVWA-thesis.policy`, `reports/runs/run1-3/level-*/scan-policy-scanners.json` |
| 3.5, 4.3 manuális vizsgálat | `reports/bizonyitek/` (Burp-napló, képernyőképek), `scripts/manual_tests.py`, `scripts/manual_blind.py`, `reports/runs/run1-3/manual*/` |
| 3.6 viszonyítási alap | `reports/precision/GT_ellenorzes_VEGLEGES.xlsx`, `reports/precision/gt_modul_tipus.csv`, `scripts/gt_atvetel.py` |
| 4.1, 4.2 a ZAP-futások | `reports/runs/run1-3/level-{low,medium,high}/` |
| III., IV. táblázat, 4.4 próbák | `reports/tables-runs/statisztika.md`, `scripts/statisztika.py` |
| V. táblázat | `reports/tables-runs/precision-B-matrix.csv`, `scripts/precision_matrix.py` |
| 4.5.3 | `reports/runs/check-10202.json`, `reports/precision/fn_okok.csv` |
| VI. táblázat, 10. ábra | `reports/runs/emberi-ido/`, `reports/bizonyitek/yt-referencia/`, `scripts/emberi_ido.py` |
| 9. és 10. ábra | `reports/abrak/`, `scripts/diagramok.py` |
| a dolgozat | `dolgozat/Szakdolgozat_Schaff_Peter.pdf` |

## Mappák

| Mappa | Tartalom |
|---|---|
| `scripts/` | a mérést vezérlő és a számokat előállító szkriptek |
| `zap-profile/` | a ZAP beállításai, a vizsgálati profilok és a bővítmények verziója |
| `backups/` | a DVWA kiinduló adatbázisa, beállítása és ellenőrzőösszege |
| `environment/` | a mérési környezet verziói |
| `reports/` | eredmények, naplók, ZAP-riportok, módszertani napló, számítások |
| `dolgozat/` | a beadott szakdolgozat (PDF) |

A futtatás és az újramérés leírása: `olvassel.txt` (magyarul), `readme.txt` (angolul) és `reports/MODSZERTAN.md`.

## Fontos

- **Csak helyben:** a mérés kizárólag a helyi gépen (127.0.0.1) futó DVWA ellen készült. A szkripteket más rendszer ellen futtatni tilos (dolgozat 3.9).
- **API-kulcs:**
  - a szkriptek a ZAP API-kulcsát a gyökérben lévő `zap-api-key.txt` fájlból olvassák;
  - a kulcs titkos, ezért nincs a csomagban, a méréshez saját kulcs kell;
  - a `zap-profile/config.xml`-ben a helyén `REDACTED-ZAP-API-KEY` áll.
- **ZAP-munkamenetek:** a méretük miatt nincsenek a csomagban.
- **Ellenőrzőösszeg:** a gyökérben lévő `SHA256SUMS` a csomag minden fájlját lefedi; ellenőrzés: `sha256sum -c SHA256SUMS`.
- **A manuális teszt** Burp Suite-tal, kézzel készült (Low és Medium szint, 225 kérés). A High szint és a Blind SQLi manuális eredménye a kézi lépéseket megismétlő szkriptből származik.
- **A szkriptek** MI-alapú programozási asszisztenssel (Anthropic Claude) készültek, erről a dolgozat 3.3 alfejezete ír.
