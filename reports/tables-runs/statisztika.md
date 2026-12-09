# A dolgozat számai a nyers mérési adatokból

Készítette: `scripts/statisztika.py`. A számolási szabályokat a `reports/SZAMITASOK.md` írja le.

## 4.1, 4.2, 4.5.2 és M1 – a ZAP-futások

| Szint | Kérés (átlag) | Aktív szkennelés (mp) | Gépidő (mp, pontos) | 10. ábra (mp) | 10202 példány | 40019 (mp) |
|---|---|---|---|---|---|---|
| Low | 11 549 | 252 | 506,0 | 504 | 22 | – |
| Medium | 11 431 | 401 | 655,3 | 654 | 24 | 302 |
| High | 11 248 | 65 | 318,7 | 316 | 16 | 1,8 |

Riasztások szintenként és körönként: 848–881. Vizsgálati profil: 53 kereső, kikapcsolva: 40026.

## III. táblázat – a ZAP eredménye a 15 esetben (3 kör, többségi szabály)

| Modul | Low | Medium | High | Szkriptes ismétlés (L/M/H) |
|---|---|---|---|---|
| SQL Injection | TP (3/3) | TP (3/3) | FN (0/3) | 3/3, 3/3, 3/3 |
| Blind SQL Injection | TP (3/3) | TP (3/3) | FN (0/3) | 3/3, 3/3, 3/3 |
| XSS (Reflected) | TP (3/3) | TP (3/3) | TP (3/3) | 3/3, 3/3, 3/3 |
| XSS (Stored) | részleges (3/3) | részleges (3/3) | részleges (2/3), TP (1/3) | 3/3, 3/3, 3/3 |
| CSRF | FN (0/3) | FN (0/3) | FN (0/3) | 3/3, 3/3, 3/3 |

## IV. táblázat – a fő vizsgálat mérőszámai

| Szint | ZAP pontosság | Recall szigorú (95% CI) | Recall engedékeny | F1 (szigorú) | Manuális | Együttes |
|---|---|---|---|---|---|---|
| Low | 1,00 | 0,60 (0,23–0,88) | 0,80 | 0,75 | 1,00 | 1,00 |
| Medium | 1,00 | 0,60 (0,23–0,88) | 0,80 | 0,75 | 1,00 | 1,00 |
| High | 1,00 | 0,20 (0,04–0,62) | 0,40 | 0,33 | 1,00 | 1,00 |
| Összesen | 1,00 | 0,47 (0,25–0,70) | 0,67 | 0,64 | 1,00 | 1,00 |

## 4.4 – próbák

- H1, Fisher (kétoldali): XSS+SQLi 7/12 vs CSRF 0/3 → p = 0,20; engedékenyen 10/12 → p = 0,02
- H2, Fisher: Medium 3/5 vs High 1/5 → p = 0,52
- H4, Fisher: SQLi-modulok Low+Medium 4/4 vs High 0/2 → p = 0,07
- H3, McNemar (pontos): a 15 esetben 8 eset csak manuálisan → p = 0,008
  - Low: 2 eset → p = 0,50
  - Medium: 2 eset → p = 0,50
  - High: 4 eset → p = 0,13

## V. táblázat – a ZAP a teljes DVWA-n (153 eset, többségi szabály, típusszintű egyeztetés)

| Sor | TP | FP | FN | TN | Pontosság | Recall | F1 | FPR | J |
|---|---|---|---|---|---|---|---|---|---|
| SQLi | 4 | 0 | 7 | 40 | 1,00 | 0,36 | 0,53 | 0,00 | 0,36 |
| XSS | 8 | 0 | 17 | 26 | 1,00 | 0,32 | 0,48 | 0,00 | 0,32 |
| CSRF | 6 | 19 | 6 | 20 | 0,24 | 0,50 | 0,32 | 0,49 | 0,01 |
| Low | 7 | 5 | 10 | 29 | 0,58 | 0,41 | 0,48 | 0,15 | 0,26 |
| Medium | 7 | 8 | 10 | 26 | 0,47 | 0,41 | 0,44 | 0,24 | 0,18 |
| High | 4 | 6 | 10 | 31 | 0,40 | 0,29 | 0,33 | 0,16 | 0,12 |
| Összesen | 18 | 19 | 30 | 86 | 0,49 | 0,38 | 0,42 | 0,18 | 0,19 |

## 4.5.3 és 5.3 – viszonyítási alap

- 153 eset: Y 48, N 105; a munkafüzetben 151 elfogadott, 2 módosított javaslat
- 19 téves riasztás, ebből 19 CSRF-típusú (10202)
- 30 kihagyás: beállítás 5, máshol jelent meg 13, mérlegelést igényelt 3, szokatlan bemenet 9
- 22 határeset (FP 5, TN 9, FN 8): ha mind sérülékeny, TP/FP/FN/TN = 23/14/39/77 (pontosság 0,62, recall 0,37); ha egyik sem, 18/19/22/94 (pontosság 0,49, recall 0,45)

## 4.5.3 – a 10202-es szabály két küszöbön (check-10202.json)

| Szint | DEFAULT | LOW | user_token az űrlapban |
|---|---|---|---|
| Low | 0/3 | 3/3 | nem |
| Medium | 0/3 | 3/3 | nem |
| High | 0/3 | 0/3 | igen |

## VI. táblázat – a manuális kihasználás ideje (mp)

| Modul | Szint | Szakértő | Saját teszt | Becsült idő (KLM) |
|---|---|---|---|---|
| SQL Injection | Low | 406 | – | 20,5 |
| SQL Injection | Medium | 369 | 1194–2022 | 25,4 |
| SQL Injection | High | 113 | – | 23,1 |
| Blind SQL Injection | Low | 217 | – | 21,0 |
| Blind SQL Injection | Medium | 166 | – | 32,0 |
| Blind SQL Injection | High | 222 | – | 26,2 |
| XSS (Reflected) | Low | 237 | 54 | 16,3 |
| XSS (Reflected) | Medium | 370 | 12 | 16,3 |
| XSS (Reflected) | High | 171 | – | 17,2 |
| XSS (Stored) | Low | 238 | 86 | 21,4 |
| XSS (Stored) | Medium | 344 | 371–686 | 29,9 |
| XSS (Stored) | High | 342 | – | 30,2 |
| CSRF | Low | 177 | 152 | 55,4 |
| CSRF | Medium | 350 | 1094–1638 | 55,7 |
| CSRF | High | 520 | – | 83,2 |
| Összesen (L / M / H) | | 1275 / 1599 / 1368 | | |
