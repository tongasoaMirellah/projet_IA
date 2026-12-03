import pandas as pd

#chargement des donnnees brutes
df_snmp = pd.read_csv("data/raw/snmp_infra.csv").drop_duplicates(subset=["window_id"])
df_scapy = pd.read_csv("data/raw/scapy_span.csv").drop_duplicates(subset=["window_id"])

#fusion des deux csv
df_final = pd.merge(df_snmp, df_scapy, on="window_id", how="inner").fillna(0)

#sauvegarde du dataset propre
df_final.to_csv("data/processed/dataset_final_ml.csv", index=False)
print(f"[*] Total ligne fusionnees : {len(df_final)}")
print("\n[*] Repartition par label (0=Normal, 1=congestion, 2=Anomalie) :")
print(df_final["label"].value_counts().sort_index())