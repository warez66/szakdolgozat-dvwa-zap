README – Electronic attachment of the BSc thesis
================================================

Topic: Comparing automated (OWASP ZAP) and manual (Burp Suite) web application
vulnerability detection in a controlled DVWA environment.

IMPORTANT: every measurement was run only against the intentionally vulnerable DVWA
on the local machine (127.0.0.1, localhost). Do not run these scripts against any
other system.


1. Folder contents
------------------
scripts/            scripts that drive the measurement and produce the numbers
                    run_rounds.sh       measurement rounds: ZAP Low/Medium/High and scripted replay
                    zap_level.py        ZAP scan of one level (login, crawl, active scan, reports)
                    wd.py               WebDriver client for the visible login
                    manual_tests.py     scripted replay of the manual techniques in a visible Firefox
                    manual_blind.py     scripted replay of the Blind SQL Injection technique
                    run_blind.sh        Blind SQL Injection replay in three rounds
                    run_ujrafuttatas_szennyezett.sh  repetition of the run2 Medium scan
                    check_security_cookie.sh         check of the security cookie per run
                    run_10202.sh, check_10202.py     the 10202 CSRF rule at two thresholds
                    db.sh, phase.sh     database restore, timestamped logging
                    precision_matrix.py cells of the full DVWA (153 cases)
                    gt_atvetel.py       transfer of the ground-truth decisions into the CSV
                    emberi_ido.py       time of the author's own Burp test and the estimated time
                    statisztika.py      the numbers of the thesis from the raw data (tables III–VI, tests)
                    diagramok.py        figures 9 and 10 of the thesis
                    ellenoriz.py        recomputation and comparison with the numbers of the thesis
zap-profile/        ZAP settings (config.xml), scan policies, add-on versions
backups/            initial DVWA database and configuration, with checksums
environment/        recorded versions of the environment
reports/            results, logs, ZAP reports;
                    MODSZERTAN.md (methodology log), SZAMITASOK.md (how each number was computed),
                    dolgozat_szamai.csv (the numbers of the thesis as a list) – in Hungarian
dolgozat/           the submitted thesis (PDF)


2. Environment (at the time of measurement)
-------------------------------------------
- Oracle VirtualBox, 8 virtual CPU cores, 8 GB RAM
- Kali GNU/Linux Rolling 2025.2 (kernel 6.12.25)
- DVWA, Git commit 502ac150ce37c20ca6e04cab7c5ca959f315f2d0
- Apache 2.4.69, MariaDB 11.8.9, PHP 8.4.27
- OWASP ZAP 2.17.0 (ascanrules 84, pscanrules 79), /usr/local/bin/zap.sh
- Burp Suite Community Edition 2026.4.2 (for the author's manual test)
- Firefox ESR 128.10.1, geckodriver 0.37.1
- Python 3.13 (packages: requirements.txt)


3. Quick check: recomputing the numbers of the thesis
-----------------------------------------------------
    pip install -r requirements.txt
    python3 scripts/ellenoriz.py

The check recomputes everything from the stored data in a temporary copy and reports
whether the numbers of the thesis (reports/dolgozat_szamai.csv) and the stored outputs
match. The rules of each computation: reports/SZAMITASOK.md.


4. Repeating the measurement
----------------------------
The measurement overwrites reports/, so run it in a separate clone.
1. Install DVWA from commit 502ac150 under /var/www/html/DVWA with
   backups/original-config.inc.php (database user: dvwa).
2. Load the database: scripts/db.sh restore (checked against the checksum).
3. In zap-profile/config.xml replace ZAP_PROFIL_MAPPA with the full path of the
   cloned zap-profile folder:
       sed -i "s#ZAP_PROFIL_MAPPA#$PWD/zap-profile#g" zap-profile/config.xml
4. Write the ZAP API key into zap-api-key.txt in the project root.
   The key is secret and is not part of the attachment; in zap-profile/config.xml
   it is replaced with REDACTED-ZAP-API-KEY.
5. Also needed: a graphical session (DISPLAY=:0), Firefox ESR 128 and geckodriver
   (scripts/wd.py also reads the GECKODRIVER environment variable), xdotool, curl,
   binutils, MariaDB client.

The scripts find the package root from their own location; no path has to be edited.


5. Running
----------
Run only one task at a time.
    scripts/run_rounds.sh 1 2 3            three full measurement rounds (Low, Medium, High)
    scripts/run_blind.sh                   Blind SQL Injection replay
    scripts/run_10202.sh                   the 10202 rule at two thresholds
    python3 scripts/precision_matrix.py    cells of the full DVWA
    python3 scripts/emberi_ido.py          own Burp test time and estimated time
    python3 scripts/statisztika.py         the numbers of the thesis
    python3 scripts/diagramok.py           figures 9 and 10
    python3 scripts/ellenoriz.py --uj-meres reports/runs/runN
                                           compare a new round with the recorded ones

The procedure, the deviations from the plan and which values change on a repeated
measurement (and why) are described in reports/MODSZERTAN.md.


6. Note
-------
The design of the measurement, the configuration decisions, the manual Burp test, the
ground-truth decisions and the interpretation of the results are the author's work. The
measurement scripts were written with the help of an AI programming assistant
(Anthropic Claude). See section 3.3 of the thesis and the declaration.
