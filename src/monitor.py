import os
import pandas as pd
from evidently.report import Report
from evidently.metric_preset import DataDriftPreset

REF_PATH = "data/processed/dataset_final_ml.csv"
PROD_PATH = "data/processed/production_logs.csv"
REPORT_PATH = "monitoring/rapport_data_drift.html"

if not os.path.exists(PROD_PATH):
    print("**** aucune donnees en prod")
    exit(1)

#chargement dataset d'entrainnement et des donnees en temps reel
red_df = pd.read_csv(REF_PATH).drop(colums=["window_id", "label"], errors="ignore")
prod_df = pd.read_csv(PROD_PATH).drop(colums=["prediction"], errors="ignore")

#calcul du data drift sur les 26 metriques snmp et scapy
report = Report(metrics=[DataDriftPreset()])
report.run(reference_data=red_df, current_data=prod_df)

#exportation du rapport html
os.makedirs("monitoring", exist_ok=True)
report.save_html(REPORT_PATH)
print(f"** Rapport data drift generer: {REPORT_PATH}")
