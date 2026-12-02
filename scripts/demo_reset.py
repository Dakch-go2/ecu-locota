"""Дерекқорды тазалап, демо-деректерді қайта жүктеу: python scripts/demo_reset.py"""
import os
import shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in ("instance", os.path.join("agent", "state")):
    shutil.rmtree(os.path.join(ROOT, p), ignore_errors=True)
print("Тазаланды. Енді run.py іске қосыңыз — демо-деректер автоматты түрде жүктеледі.")
