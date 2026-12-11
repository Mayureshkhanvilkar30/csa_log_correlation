"""Run the whole project end to end:  python run_all.py   (about 1 minute)"""
import runpy
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parent / "src"
sys.path.insert(0, str(SRC))
for step in ["s1_generate_data", "s2_clean", "s3_features", "s4_detect", "s5_visualize"]:
    print(f"\n===== {step} =====")
    runpy.run_path(str(SRC / f"{step}.py"), run_name="__main__")
print("\nDone. Open outputs/dashboard.html in a browser (or: python -m streamlit run dashboard_app.py).")
