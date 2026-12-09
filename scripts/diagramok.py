"""A dolgozat 9. és 10. ábrája. Az értékek a reports/tables-runs/statisztika.md számaival egyeznek
(9. ábra: IV. táblázat; 10. ábra: VI. táblázat összegei, a ZAP gépideje körönként 0,1 percre kerekítve).
Kimenet: reports/abrak/"""
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager as fm
import numpy as np
K = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "reports", "abrak") + os.sep
os.makedirs(K, exist_ok=True)
plt.rcParams.update({"font.family": "Liberation Serif", "font.size": 11, "axes.spines.top": False,
                     "axes.spines.right": False, "axes.edgecolor": "#888888", "axes.linewidth": 0.8})
GRID = "#e3e3e3"
# --- 1. Recall szintenként ---------------------------------------------------
szint = ["Low", "Medium", "High"]
sorok = [("ZAP (szigorú)",      [60, 60, 20],   "#1f5fae", ""),
         ("ZAP (engedékeny)",   [80, 80, 40],   "#8cb8e8", "//"),
         ("Manuális igazolás (szürke dobozos)", [100, 100, 100], "#d9712b", ""),
         ("ZAP + manuális együtt", [100, 100, 100], "#7a7a7a", "..")]
fig, ax = plt.subplots(figsize=(6.3, 3.3), dpi=300)
x = np.arange(len(szint)); w = 0.19
for i, (nev, ert, szin, minta) in enumerate(sorok):
    b = ax.bar(x + (i - 1.5) * w, ert, w * 0.92, label=nev, color=szin, hatch=minta, edgecolor="white", linewidth=0.6)
    for r, v in zip(b, ert):
        ax.text(r.get_x() + r.get_width() / 2, v + 1.5, f"{v}%", ha="center", va="bottom", fontsize=8.5, color="#333333")
ax.set_xticks(x, szint); ax.set_ylim(0, 112); ax.set_yticks(range(0, 101, 20), [f"{t}%" for t in range(0, 101, 20)])
ax.set_ylabel("Recall (5 vizsgált modul szintenként)")
ax.yaxis.grid(True, color=GRID, linewidth=0.7); ax.set_axisbelow(True)
ax.legend(ncol=2, fontsize=8.5, frameon=False, loc="upper center", bbox_to_anchor=(0.5, 1.22))
fig.tight_layout(); fig.savefig(K + "9-abra-recall-szintenkent.png", dpi=300); plt.close(fig)
# --- 2. Idő szintenként (perc, log) --------------------------------------------
szakerto = [1275, 1599, 1368]            # s, VI. táblázat összesen
zap = [504, 654, 316]                    # s: a körönkénti spider + AJAX spider + aktív szkennelés ideje 0,1 percre kerekítve, átlagolva (8,4 / 10,9 / 5,27 perc)
klm = [134.6, 159.3, 179.9]              # s, a VI. táblázat becsült idejének szintenkénti összege
sorok = [("A szakértő ideje", szakerto, "#d9712b", ""),
         ("A ZAP gépideje", zap, "#1f5fae", ""),
         ("Becsült idő (KLM)", klm, "#9a9a9a", "..")]
def mmss(s): s = int(round(s)); return f"{s // 60}:{s % 60:02d}"
fig, ax = plt.subplots(figsize=(6.3, 3.3), dpi=300)
w = 0.25
for i, (nev, ert, szin, minta) in enumerate(sorok):
    perc = [v / 60 for v in ert]
    b = ax.bar(x + (i - 1) * w, perc, w * 0.92, label=nev, color=szin, hatch=minta, edgecolor="white", linewidth=0.6)
    for r, v in zip(b, ert):
        ax.text(r.get_x() + r.get_width() / 2, (v / 60) * 1.08, mmss(v), ha="center", va="bottom", fontsize=8.5, color="#333333")
ax.set_yscale("log"); ax.set_ylim(1, 60)
ax.set_yticks([1, 2, 5, 10, 20, 30, 60], ["1", "2", "5", "10", "20", "30", "60"])
ax.set_ylabel("Idő szintenként (perc, log. skála)")
ax.set_xticks(x, szint)
ax.yaxis.grid(True, color=GRID, linewidth=0.7, which="major"); ax.set_axisbelow(True)
ax.legend(ncol=3, fontsize=8.5, frameon=False, loc="upper center", bbox_to_anchor=(0.5, 1.13))
fig.tight_layout(); fig.savefig(K + "10-abra-ido-szintenkent.png", dpi=300); plt.close(fig)
print("kész")
