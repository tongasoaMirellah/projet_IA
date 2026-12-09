from collections import Counter as PyCounter, deque
import os
import time

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from prometheus_client import Counter, Gauge, make_asgi_app
import joblib
import pandas as pd

# initialisation du fastapi et chargement du modele
app = FastAPI(title="API pour la detection anomalie et congestion")

#chargement du modele Random forest 
model = joblib.load("models/model.pkl")

#config prometheus, exposer route /metrics il le lit a chaque 5s
metrics_app = make_asgi_app()
app.mount("/metrics", metrics_app)

#compteur et jauges visible dans grafana
PREDICTIONS_TOTAL = Counter(
    "network_ml_predictions",
    "Nombre total de fenetres analysees par etat",
    ["status"]
)

CURRENT_STATE = Gauge(
    "network_ml_current_state",
    "Etat actul du reseau (0=Normal, 1=Congestion, 2=Attaque/Trafic anormale)"

)

MODEL_CONFIDENCE = Gauge(
    "network_ml_confidence",
    "Confiance de la derniere prediction (entre 0 et 1)"
)

SPAN_BYTES = Gauge(
    "network_span_bytes",
    "Volume de trafic capture sur le port SPAN"
)

SWITCH_DISCARDS = Gauge(
    "network_switch_discards",
    "Nombre de paquets rejetes par le SWL3"
)

#memoire en temp reel pour interface
etat_direct = {
    "status": "EN ATTENTE...",
    "label": 0,
    "confidence": 0.0,
    "pkts": 0,
    "bytes": 0,
    "sw_in": 0,
    "action": "Surveillance passive active",
    "heure": "--:--:--"
}
historique_predictions = deque(maxlen=3)

#Validation des donnees entrantes
class NetworkWindow(BaseModel):
    sw_gi01_in_oct: float
    sw_gi01_out_oct: float
    sw_gi01_discards: float
    sw_gi02_in_oct: float
    sw_gi02_out_oct: float
    sw_gi02_discards: float
    pf_em0_in_oct: float
    pf_em0_out_oct: float
    pf_em1_in_oct: float
    pf_em1_out_oct: float
    pf_em2_in_oct: float
    pf_em2_out_oct: float
    pf_em3_in_oct: float
    pf_em3_out_oct: float
    pf_total_discards: float
    pkt_count: int
    pkt_rate: float
    total_bytes: int
    mean_iat: float
    std_iat: float
    syn_ratio: float
    rst_ratio: float
    tcp_retx_ratio: float
    mean_tcp_win: float
    dst_port_entropy: float
    unique_src_ips: int


LABELS = {
    0: "NORMAL",
    1: "CONGESTION",
    2: "ANOMALIE"
}
ACTIONS = {
    0: "Aucune action a faire ",
    1: "QoS  Rate-Limit (5 Mbps) appliqué sur SWL3 Gi0/2",
    2: "ACL de blocage injectée sur SWL3 contre l'IP source"
}

#interface web
@app.get("/", response_class=HTMLResponse)
def dashboard():
    couleurs = {0: "#16a34a", 1: "#ea580c", 2: "#dc2626"}
    bg = couleurs.get(etat_direct["label"], "#334155")
    return f"""
    <!DOCTYPE html>
    <html lang="fr">
    <head>
        <meta charset="UTF-8">
        <title>Supervision Réseau ML (GNS3)</title>
        <meta http-equiv="refresh" content="3">
        <style>
            body {{ font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #f8fafc; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; }}
            .card {{ background: #1e293b; border-radius: 16px; padding: 35px; width: 620px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); text-align: center; }}
            h1 {{ font-size: 22px; margin-bottom: 5px; color: #38bdf8; }}
            .sub {{ font-size: 13px; color: #94a3b8; margin-bottom: 20px; }}
            .badge {{ background: {bg}; padding: 16px 30px; border-radius: 10px; font-size: 30px; font-weight: bold; letter-spacing: 1px; margin: 15px 0; display: inline-block; }}
            .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-top: 20px; text-align: left; }}
            .box {{ background: #0f172a; padding: 14px; border-radius: 8px; border: 1px solid #334155; }}
            .label {{ font-size: 12px; color: #94a3b8; }}
            .val {{ font-size: 20px; font-weight: bold; margin-top: 4px; }}
            .action-box {{ background: #0f172a; padding: 15px; border-radius: 8px; border-left: 4px solid {bg}; margin-top: 18px; text-align: left; }}
            a {{ color: #38bdf8; text-decoration: none; font-size: 12px; }}
        </style>
    </head>
    <body>
        <div class="card">
            <h1>Automatisation & Gestion Intelligente du Trafic</h1>
            <div class="sub">Supervision Temps Réel GNS3 (SNMPv3 + Port SPAN + Random Forest)</div>
            <div class="badge">{etat_direct["status"]}</div>
            <div class="grid">
                <div class="box"><div class="label">Confiance du modèle</div><div class="val">{etat_direct["confidence"]*100:.1f} %</div></div>
                <div class="box"><div class="label">Paquets analysés (5s)</div><div class="val">{etat_direct["pkts"]} pkts</div></div>
                <div class="box"><div class="label">Trafic SPAN (5s)</div><div class="val">{etat_direct["bytes"]} octets</div></div>
                <div class="box"><div class="label">Entrée Switch Gi0/1</div><div class="val">{etat_direct["sw_in"]} octets</div></div>
            </div>
            <div class="action-box">
                <div class="label">Dernière décision automatique ({etat_direct["heure"]}) :</div>
                <div style="font-weight: bold; margin-top: 5px;">{etat_direct["action"]}</div>
            </div>
            <div style="margin-top: 20px;"><a href="/docs">Interface Swagger API</a> | <a href="/metrics">Métriques Prometheus</a></div>
        </div>
    </body>
    </html>
    """




@app.post("/predict")
def predict(data: NetworkWindow):
    # conversion json en dataframe pandas
    df = pd.DataFrame([data.model_dump()])

    # prediction de la classe (0, 1, 2) et calcul de la proba AVANT les garde-fous
    pred = int(model.predict(df)[0])
    proba = float(max(model.predict_proba(df)[0]))

    # Garde-fous hybrides (ML + Seuils critiques réseau) pour éviter les hésitations limites
    if pred == 0:
        if data.dst_port_entropy > 4.5 or (data.syn_ratio > 0.40 and data.pkt_count > 300):
            pred = 2
            proba = max(proba, 0.92)
        elif (data.sw_gi01_discards + data.sw_gi02_discards + data.pf_total_discards) > 0:
            pred = 1
            proba = max(proba, 0.88)

    historique_predictions.append(pred)
    if not (pred == 2 and proba >= 0.90):
        pred = PyCounter(historique_predictions).most_common(1)[0][0]

    status_str = LABELS[pred]


    #maj metric prometheus en temps reel pour grafana
    PREDICTIONS_TOTAL.labels(status=status_str).inc()
    CURRENT_STATE.set(pred)
    MODEL_CONFIDENCE.set(proba)
    SPAN_BYTES.set(data.total_bytes)
    SWITCH_DISCARDS.set(data.sw_gi01_discards + data.sw_gi02_discards)


    etat_direct.update({
        "status": status_str,
        "label": pred,
        "confidence": round(proba, 4),
        "pkts": data.pkt_count,
        "bytes": data.total_bytes,
        "sw_in": int(data.sw_gi01_in_oct),
        "action": ACTIONS[pred],
        "heure": time.strftime("%H:%M:%S")
    })

    #sauvegarde des donnees recus pour evidentialy
    os.makedirs("data/processed", exist_ok=True)
    df_log = df.copy()
    df_log["prediction"] = pred
    df_log.to_csv(
        "data/processed/production_log.csv",
        mode="a",
        header=not os.path.exists("data/processed/production_log.csv"),
        index=False
    )

    
    #reponse renvoyer au moteur temps reel
    return {
        "status": status_str,
        "label": pred,
        "confidence": round(proba, 4)
    }    
