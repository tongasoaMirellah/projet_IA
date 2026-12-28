from collections import Counter as PyCounter, deque
import json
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
HISTORY_FILE = "data/processed/dashboard_history.csv"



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

# API : données historiques du dashboard
# API : données du dashboard et filtrage des événements
@app.get("/api/dashboard")
def dashboard_data(status: str = None):

    counts = {
        "NORMAL": 0,
        "CONGESTION": 0,
        "ANOMALIE": 0
    }

    df = pd.DataFrame()

    if os.path.exists(HISTORY_FILE):
        try:
            df = pd.read_csv(HISTORY_FILE)

            if not df.empty:
                for label in counts:
                    counts[label] = int(
                        (df["status"] == label).sum()
                    )

        except Exception as e:
            print("Erreur lecture historique :", e)

    # Filtrage pour les pages Normal, Congestion et Anomalies
    filtered_df = df.copy()

    if status in counts and not filtered_df.empty:
        filtered_df = filtered_df[
            filtered_df["status"] == status
        ]

    # Derniers événements pour le graphique
    events = []

    if not df.empty:
        events = json.loads(
            df.tail(30).to_json(orient="records")
        )

    # Événements affichés dans la rubrique sélectionnée
    recent = []

    if not filtered_df.empty:
        recent = json.loads(
            filtered_df.tail(100).iloc[::-1].to_json(
                orient="records"
            )
        )

    return {
        "current": etat_direct,
        "counts": counts,
        "total": sum(counts.values()),
        "events": events,
        "recent": recent,
        "filtered_total": len(filtered_df)
    }
#interface web
# Interface web avec navigation SOC/NOC
@app.get("/", response_class=HTMLResponse)
def dashboard():

    html = """
    <!DOCTYPE html>
    <html lang="fr">

    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">

        <title>Network Intelligence | SOC/NOC</title>

        <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>

        <style>
            * {
                box-sizing: border-box;
                margin: 0;
                padding: 0;
            }

            body {
                font-family: 'Segoe UI', Arial, sans-serif;
                background: #f3f6fb;
                color: #26364b;
            }

            /* SIDEBAR */

            .sidebar {
                position: fixed;
                left: 0;
                top: 0;
                width: 245px;
                height: 100vh;
                background: #172b4d;
                color: white;
                padding: 25px 15px;
                display: flex;
                flex-direction: column;
                z-index: 10;
            }

            .brand {
                font-size: 19px;
                font-weight: bold;
                padding: 5px 12px;
                margin-bottom: 8px;
            }

            .brand span {
                color: #54b7ef;
            }

            .brand-sub {
                color: #a9b9d0;
                font-size: 11px;
                padding: 0 12px;
                margin-bottom: 35px;
            }

            .menu-title {
                color: #8fa4c1;
                font-size: 10px;
                font-weight: bold;
                letter-spacing: 1.5px;
                padding: 0 12px;
                margin-bottom: 12px;
            }

            .nav-item {
                display: flex;
                align-items: center;
                gap: 13px;
                padding: 13px 14px;
                margin-bottom: 5px;
                border-radius: 8px;
                color: #c6d2e2;
                cursor: pointer;
                font-size: 14px;
                transition: 0.2s;
            }

            .nav-item:hover {
                background: #263f63;
                color: white;
            }

            .nav-item.active {
                background: #2878bd;
                color: white;
                font-weight: 600;
            }

            .nav-icon {
                width: 20px;
                text-align: center;
                font-size: 17px;
            }

            .sidebar-bottom {
                margin-top: auto;
                border-top: 1px solid #344966;
                padding: 18px 10px 0;
                font-size: 12px;
                color: #a9b9d0;
                line-height: 2;
            }

            /* MAIN */

            .main {
                margin-left: 245px;
                min-height: 100vh;
            }

            .topbar {
                height: 75px;
                background: white;
                border-bottom: 1px solid #e5eaf1;
                display: flex;
                justify-content: space-between;
                align-items: center;
                padding: 0 35px;
            }

            .topbar h2 {
                font-size: 19px;
                color: #172b4d;
            }

            .top-right {
                display: flex;
                align-items: center;
                gap: 18px;
                font-size: 12px;
                color: #64748b;
            }

            .online {
                color: #16a36a;
                font-weight: 600;
            }

            .content {
                padding: 30px 35px;
                max-width: 1500px;
                margin: auto;
            }

            .page {
                display: none;
            }

            .page.active {
                display: block;
            }

            .page-heading {
                margin-bottom: 25px;
            }

            .page-heading h1 {
                color: #172b4d;
                font-size: 24px;
                margin-bottom: 7px;
            }

            .page-heading p {
                color: #8190a5;
                font-size: 13px;
            }

            /* CARDS */

            .stats {
                display: grid;
                grid-template-columns: repeat(4, 1fr);
                gap: 17px;
                margin-bottom: 25px;
            }

            .stat-card {
                background: white;
                padding: 21px;
                border-radius: 10px;
                border: 1px solid #e8edf4;
                box-shadow: 0 2px 8px rgba(30,50,80,0.035);
            }

            .stat-top {
                display: flex;
                justify-content: space-between;
                align-items: center;
            }

            .stat-label {
                color: #8491a5;
                font-size: 12px;
            }

            .stat-icon {
                width: 36px;
                height: 36px;
                border-radius: 9px;
                display: flex;
                align-items: center;
                justify-content: center;
                font-size: 17px;
            }

            .stat-number {
                font-size: 27px;
                font-weight: 700;
                color: #243b5a;
                margin-top: 13px;
            }

            .icon-blue { background: #e7f2fc; color: #2878bd; }
            .icon-green { background: #e5f7ef; color: #16a36a; }
            .icon-orange { background: #fff1df; color: #e58a22; }
            .icon-red { background: #fdeaea; color: #dc4545; }

            /* NETWORK STATUS */

            .section-title {
                font-size: 15px;
                color: #263d5a;
                margin-bottom: 15px;
            }

            .current-card {
                background: white;
                border: 1px solid #e8edf4;
                border-radius: 10px;
                padding: 23px;
                margin-bottom: 25px;
            }

            .current-grid {
                display: grid;
                grid-template-columns: repeat(4, 1fr);
                gap: 20px;
            }

            .current-item .label {
                font-size: 12px;
                color: #8491a5;
                margin-bottom: 9px;
            }

            .current-item .value {
                font-size: 19px;
                font-weight: 650;
                color: #243b5a;
            }

            .status-badge {
                display: inline-block;
                padding: 7px 13px;
                border-radius: 6px;
                font-size: 12px;
                font-weight: bold;
                background: #e7f2fc;
                color: #2878bd;
            }

            .status-NORMAL {
                background: #e5f7ef;
                color: #16a36a;
            }

            .status-CONGESTION {
                background: #fff1df;
                color: #d77a13;
            }

            .status-ANOMALIE {
                background: #fdeaea;
                color: #dc4545;
            }

            .action-info {
                margin-top: 20px;
                padding: 14px 17px;
                background: #f3f7fc;
                border-left: 3px solid #2878bd;
                border-radius: 5px;
                font-size: 13px;
                color: #52647d;
            }

            /* CHARTS */

            .charts {
                display: grid;
                grid-template-columns: 1.7fr 1fr;
                gap: 18px;
                margin-bottom: 25px;
            }

            .panel {
                background: white;
                border: 1px solid #e8edf4;
                border-radius: 10px;
                padding: 22px;
                min-width: 0;
            }

            .panel h3 {
                font-size: 14px;
                color: #263d5a;
                margin-bottom: 20px;
            }

            .chart-area {
                height: 260px;
                position: relative;
            }

            /* TABLE */

            .table-panel {
                background: white;
                border: 1px solid #e8edf4;
                border-radius: 10px;
                overflow: hidden;
            }

            .table-header {
                padding: 20px;
                display: flex;
                justify-content: space-between;
                align-items: center;
                gap: 12px;
            }

            .table-header h3 {
                font-size: 15px;
                color: #263d5a;
            }

            .table-count {
                color: #8491a5;
                font-size: 12px;
            }

            .table-scroll {
                overflow-x: auto;
            }

            table {
                width: 100%;
                border-collapse: collapse;
                min-width: 700px;
            }

            th {
                text-align: left;
                padding: 14px 18px;
                background: #f7f9fc;
                color: #8491a5;
                font-size: 11px;
                text-transform: uppercase;
                letter-spacing: 0.5px;
            }

            td {
                padding: 15px 18px;
                border-bottom: 1px solid #edf1f6;
                font-size: 12px;
                color: #52647d;
            }

            tr:last-child td {
                border-bottom: none;
            }

            tr:hover td {
                background: #fafcff;
            }

            .empty {
                text-align: center;
                padding: 30px;
                color: #8491a5;
            }

            .filter-info {
                font-size: 12px;
                color: #8491a5;
                margin-bottom: 17px;
            }

            .footer {
                padding: 25px;
                text-align: center;
                color: #9aa7b8;
                font-size: 11px;
            }

            .footer a {
                color: #2878bd;
                text-decoration: none;
            }

            @media(max-width: 1050px) {
                .stats {
                    grid-template-columns: repeat(2, 1fr);
                }

                .charts {
                    grid-template-columns: 1fr;
                }
            }

            @media(max-width: 700px) {
                .sidebar {
                    width: 65px;
                    padding: 20px 7px;
                }

                .brand {
                    font-size: 0;
                    padding: 8px;
                }

                .brand span {
                    font-size: 18px;
                }

                .brand-sub,
                .menu-title,
                .nav-text,
                .sidebar-bottom {
                    display: none;
                }

                .nav-item {
                    justify-content: center;
                    padding: 13px 5px;
                }

                .main {
                    margin-left: 65px;
                }

                .topbar {
                    padding: 0 15px;
                }

                .content {
                    padding: 20px 13px;
                }

                .current-grid {
                    grid-template-columns: repeat(2, 1fr);
                }
            }
        </style>
    </head>

    <body>

    <!-- BARRE LATERALE -->

    <aside class="sidebar">

        <div class="brand">NET<span>INTEL</span></div>

        <div class="brand-sub">NETWORK INTELLIGENCE CENTER</div>

        <div class="menu-title">MENU PRINCIPAL</div>

        <div class="nav-item active" data-page="dashboard">
            <span class="nav-icon">▦</span>
            <span class="nav-text">Dashboard</span>
        </div>

        <div class="nav-item" data-page="normal">
            <span class="nav-icon">●</span>
            <span class="nav-text">Trafic normal</span>
        </div>

        <div class="nav-item" data-page="congestion">
            <span class="nav-icon">◉</span>
            <span class="nav-text">Congestion</span>
        </div>

        <div class="nav-item" data-page="anomalies">
            <span class="nav-icon">⚠</span>
            <span class="nav-text">Anomalies</span>
        </div>

        <div class="menu-title" style="margin-top:28px">
            SURVEILLANCE
        </div>

        <div class="nav-item" data-page="historique">
            <span class="nav-icon">▤</span>
            <span class="nav-text">Historique</span>
        </div>

        <div class="nav-item" data-page="actions">
            <span class="nav-icon">⚙</span>
            <span class="nav-text">Actions automatiques</span>
        </div>

        <div class="sidebar-bottom">
            Network Intelligence<br>
            GNS3 Monitoring<br>
            <span style="color:#54b7ef">●</span> API disponible
        </div>

    </aside>

    <!-- CONTENU PRINCIPAL -->

    <main class="main">

        <header class="topbar">
            <h2 id="topTitle">Dashboard</h2>

            <div class="top-right">
                <span class="online">● Système connecté</span>
                <span id="lastUpdate">Actualisation...</span>
            </div>
        </header>

        <div class="content">

            <!-- PAGE DASHBOARD -->

            <section class="page active" id="page-dashboard">

                <div class="page-heading">
                    <h1>Vue générale</h1>
                    <p>Surveillance intelligente et analyse du trafic réseau.</p>
                </div>

                <div class="stats">

                    <div class="stat-card">
                        <div class="stat-top">
                            <span class="stat-label">Total des détections</span>
                            <span class="stat-icon icon-blue">▦</span>
                        </div>
                        <div class="stat-number" id="total">0</div>
                    </div>

                    <div class="stat-card">
                        <div class="stat-top">
                            <span class="stat-label">Trafic normal</span>
                            <span class="stat-icon icon-green">●</span>
                        </div>
                        <div class="stat-number" id="normal">0</div>
                    </div>

                    <div class="stat-card">
                        <div class="stat-top">
                            <span class="stat-label">Congestions</span>
                            <span class="stat-icon icon-orange">◉</span>
                        </div>
                        <div class="stat-number" id="congestion">0</div>
                    </div>

                    <div class="stat-card">
                        <div class="stat-top">
                            <span class="stat-label">Anomalies</span>
                            <span class="stat-icon icon-red">⚠</span>
                        </div>
                        <div class="stat-number" id="anomaly">0</div>
                    </div>

                </div>

                <h3 class="section-title">État actuel du réseau</h3>

                <div class="current-card">

                    <div class="current-grid">

                        <div class="current-item">
                            <div class="label">Dernière détection</div>
                            <span class="status-badge" id="currentStatus">
                                EN ATTENTE
                            </span>
                        </div>

                        <div class="current-item">
                            <div class="label">Confiance du modèle ML</div>
                            <div class="value" id="confidence">0 %</div>
                        </div>

                        <div class="current-item">
                            <div class="label">Paquets analysés</div>
                            <div class="value" id="packets">0</div>
                        </div>

                        <div class="current-item">
                            <div class="label">Trafic SPAN</div>
                            <div class="value" id="bytes">0 octets</div>
                        </div>

                    </div>

                    <div class="action-info">
                        <strong>Dernière décision :</strong>
                        <span id="currentAction">Surveillance passive active</span>
                        <span style="float:right" id="currentTime">--:--:--</span>
                    </div>

                </div>

                <div class="charts">

                    <div class="panel">
                        <h3>Évolution des détections</h3>
                        <div class="chart-area">
                            <canvas id="historyChart"></canvas>
                        </div>
                    </div>

                    <div class="panel">
                        <h3>Répartition des événements</h3>
                        <div class="chart-area">
                            <canvas id="distributionChart"></canvas>
                        </div>
                    </div>

                </div>

                <div class="table-panel">
                    <div class="table-header">
                        <h3>Dernières détections</h3>
                        <span class="table-count">10 derniers événements</span>
                    </div>

                    <div class="table-scroll">
                        <table>
                            <thead>
                                <tr>
                                    <th>Date</th>
                                    <th>Heure</th>
                                    <th>État</th>
                                    <th>Confiance</th>
                                    <th>Paquets</th>
                                </tr>
                            </thead>
                            <tbody id="dashboardTable"></tbody>
                        </table>
                    </div>
                </div>

            </section>

            <!-- PAGE NORMAL -->

            <section class="page" id="page-normal">
                <div class="page-heading">
                    <h1>Trafic normal</h1>
                    <p>Historique des fenêtres réseau classées comme normales par le système.</p>
                </div>

                <div class="stats">
                    <div class="stat-card">
                        <div class="stat-label">Total des détections normales</div>
                        <div class="stat-number" id="normalPageCount">0</div>
                    </div>
                </div>

                <div class="table-panel">
                    <div class="table-header">
                        <h3>Événements normaux</h3>
                        <span class="table-count" id="normalCount">0 événement(s)</span>
                    </div>
                    <div class="table-scroll">
                        <table>
                            <thead>
                                <tr>
                                    <th>Date</th>
                                    <th>Heure</th>
                                    <th>Confiance</th>
                                    <th>Paquets</th>
                                    <th>Trafic</th>
                                    <th>Action</th>
                                </tr>
                            </thead>
                            <tbody id="normalTable"></tbody>
                        </table>
                    </div>
                </div>
            </section>

            <!-- PAGE CONGESTION -->

            <section class="page" id="page-congestion">
                <div class="page-heading">
                    <h1>Congestion réseau</h1>
                    <p>Surveillance des congestions et des décisions associées.</p>
                </div>

                <div class="stats">
                    <div class="stat-card">
                        <div class="stat-label">Congestions détectées</div>
                        <div class="stat-number" id="congestionPageCount">0</div>
                    </div>
                </div>

                <div class="table-panel">
                    <div class="table-header">
                        <h3>Événements de congestion</h3>
                        <span class="table-count" id="congestionCount">0 événement(s)</span>
                    </div>
                    <div class="table-scroll">
                        <table>
                            <thead>
                                <tr>
                                    <th>Date</th>
                                    <th>Heure</th>
                                    <th>Confiance</th>
                                    <th>Paquets</th>
                                    <th>Trafic</th>
                                    <th>Discards Switch</th>
                                    <th>Action</th>
                                </tr>
                            </thead>
                            <tbody id="congestionTable"></tbody>
                        </table>
                    </div>
                </div>
            </section>

            <!-- PAGE ANOMALIES -->

            <section class="page" id="page-anomalies">
                <div class="page-heading">
                    <h1>Détection des anomalies</h1>
                    <p>Surveillance des activités réseau anormales et des décisions de sécurité.</p>
                </div>

                <div class="stats">
                    <div class="stat-card">
                        <div class="stat-label">Anomalies détectées</div>
                        <div class="stat-number" id="anomalyPageCount">0</div>
                    </div>
                </div>

                <div class="table-panel">
                    <div class="table-header">
                        <h3>Événements anormaux</h3>
                        <span class="table-count" id="anomalyCount">0 événement(s)</span>
                    </div>
                    <div class="table-scroll">
                        <table>
                            <thead>
                                <tr>
                                    <th>Date</th>
                                    <th>Heure</th>
                                    <th>Confiance</th>
                                    <th>Paquets</th>
                                    <th>Trafic</th>
                                    <th>Action de sécurité</th>
                                </tr>
                            </thead>
                            <tbody id="anomalyTable"></tbody>
                        </table>
                    </div>
                </div>
            </section>

            <!-- PAGE HISTORIQUE -->

            <section class="page" id="page-historique">
                <div class="page-heading">
                    <h1>Historique des événements</h1>
                    <p>Consultation des prédictions enregistrées par le système.</p>
                </div>

                <div class="table-panel">
                    <div class="table-header">
                        <h3>Toutes les détections</h3>
                        <span class="table-count" id="historyCount">0 événement(s)</span>
                    </div>

                    <div class="table-scroll">
                        <table>
                            <thead>
                                <tr>
                                    <th>Date</th>
                                    <th>Heure</th>
                                    <th>État</th>
                                    <th>Confiance</th>
                                    <th>Paquets</th>
                                    <th>Trafic</th>
                                    <th>Action</th>
                                </tr>
                            </thead>
                            <tbody id="historyTable"></tbody>
                        </table>
                    </div>
                </div>
            </section>

            <!-- PAGE ACTIONS -->

            <section class="page" id="page-actions">
                <div class="page-heading">
                    <h1>Actions automatiques</h1>
                    <p>Décisions associées aux événements détectés par le système.</p>
                </div>

                <div class="table-panel">
                    <div class="table-header">
                        <h3>Journal des décisions</h3>
                        <span class="table-count" id="actionsCount">0 événement(s)</span>
                    </div>

                    <div class="table-scroll">
                        <table>
                            <thead>
                                <tr>
                                    <th>Date</th>
                                    <th>Heure</th>
                                    <th>État</th>
                                    <th>Action enregistrée</th>
                                </tr>
                            </thead>
                            <tbody id="actionsTable"></tbody>
                        </table>
                    </div>
                </div>
            </section>

        </div>

        <footer class="footer">
            Network Intelligence & Automation |
            <a href="/docs">API Swagger</a> |
            <a href="/metrics">Prometheus</a>
        </footer>

    </main>

    <script>

        let historyChart;
        let distributionChart;

        let dashboardData = null;

        const pageTitles = {
            dashboard: "Dashboard",
            normal: "Trafic normal",
            congestion: "Congestion réseau",
            anomalies: "Détection des anomalies",
            historique: "Historique",
            actions: "Actions automatiques"
        };

        const statusColors = {
            NORMAL: "#16a36a",
            CONGESTION: "#e58a22",
            ANOMALIE: "#dc4545"
        };

        // Navigation entre les rubriques
        document.querySelectorAll(".nav-item").forEach(item => {

            item.addEventListener("click", function() {

                const page = this.dataset.page;

                document.querySelectorAll(".nav-item").forEach(nav => {
                    nav.classList.remove("active");
                });

                this.classList.add("active");

                document.querySelectorAll(".page").forEach(section => {
                    section.classList.remove("active");
                });

                document.getElementById("page-" + page).classList.add("active");

                document.getElementById("topTitle").textContent =
                    pageTitles[page];

            });

        });

        // Sécurisation de l'affichage des données
        function escapeHTML(value) {
            return String(value ?? "").replace(/[&<>"']/g, char => ({
                "&": "&amp;",
                "<": "&lt;",
                ">": "&gt;",
                '"': "&quot;",
                "'": "&#039;"
            })[char]);
        }

        function formatNumber(value) {
            return Number(value || 0).toLocaleString("fr-FR");
        }

        function statusBadge(status) {
            return `<span class="status-badge status-${status}">
                ${escapeHTML(status)}
            </span>`;
        }

        function confidence(value) {
            return (Number(value || 0) * 100).toFixed(1) + " %";
        }

        function emptyRow(columns, message) {
            return `<tr><td colspan="${columns}" class="empty">
                ${message}
            </td></tr>`;
        }

        // Création des graphiques
        function initCharts() {

            Chart.defaults.font.family = "Segoe UI";
            Chart.defaults.color = "#8491a5";

            historyChart = new Chart(
                document.getElementById("historyChart"),
                {
                    type: "line",
                    data: {
                        labels: [],
                        datasets: [{
                            label: "État détecté",
                            data: [],
                            borderColor: "#2878bd",
                            backgroundColor: "rgba(40,120,189,0.10)",
                            fill: true,
                            tension: 0.3,
                            pointRadius: 4
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        scales: {
                            y: {
                                min: 0,
                                max: 2,
                                ticks: {
                                    stepSize: 1,
                                    callback: value =>
                                        ["NORMAL", "CONGESTION", "ANOMALIE"][value]
                                },
                                grid: { color: "#edf1f6" }
                            },
                            x: {
                                grid: { display: false }
                            }
                        },
                        plugins: {
                            legend: { display: false }
                        }
                    }
                }
            );

            distributionChart = new Chart(
                document.getElementById("distributionChart"),
                {
                    type: "doughnut",
                    data: {
                        labels: ["NORMAL", "CONGESTION", "ANOMALIE"],
                        datasets: [{
                            data: [0, 0, 0],
                            backgroundColor: [
                                "#16a36a",
                                "#e58a22",
                                "#dc4545"
                            ],
                            borderWidth: 2,
                            borderColor: "#ffffff"
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        cutout: "68%",
                        plugins: {
                            legend: {
                                position: "bottom"
                            }
                        }
                    }
                }
            );
        }

        // Afficher les événements dans un tableau
        function renderTable(id, rows, columns, type) {

            const tbody = document.getElementById(id);

            if (!rows || rows.length === 0) {
                tbody.innerHTML = emptyRow(columns, "Aucun événement enregistré.");
                return;
            }

            tbody.innerHTML = rows.map(event => {

                if (type === "simple") {
                    return `
                        <tr>
                            <td>${escapeHTML(event.date)}</td>
                            <td>${escapeHTML(event.heure)}</td>
                            <td>${statusBadge(event.status)}</td>
                            <td>${confidence(event.confidence)}</td>
                            <td>${formatNumber(event.packets)}</td>
                        </tr>
                    `;
                }

                if (type === "normal") {
                    return `
                        <tr>
                            <td>${escapeHTML(event.date)}</td>
                            <td>${escapeHTML(event.heure)}</td>
                            <td>${confidence(event.confidence)}</td>
                            <td>${formatNumber(event.packets)}</td>
                            <td>${formatNumber(event.traffic_bytes)} octets</td>
                            <td>${escapeHTML(event.action)}</td>
                        </tr>
                    `;
                }

                if (type === "congestion") {
                    return `
                        <tr>
                            <td>${escapeHTML(event.date)}</td>
                            <td>${escapeHTML(event.heure)}</td>
                            <td>${confidence(event.confidence)}</td>
                            <td>${formatNumber(event.packets)}</td>
                            <td>${formatNumber(event.traffic_bytes)} octets</td>
                            <td>${formatNumber(event.switch_discards)}</td>
                            <td>${escapeHTML(event.action)}</td>
                        </tr>
                    `;
                }

                if (type === "anomaly") {
                    return `
                        <tr>
                            <td>${escapeHTML(event.date)}</td>
                            <td>${escapeHTML(event.heure)}</td>
                            <td>${confidence(event.confidence)}</td>
                            <td>${formatNumber(event.packets)}</td>
                            <td>${formatNumber(event.traffic_bytes)} octets</td>
                            <td>${escapeHTML(event.action)}</td>
                        </tr>
                    `;
                }

                if (type === "history") {
                    return `
                        <tr>
                            <td>${escapeHTML(event.date)}</td>
                            <td>${escapeHTML(event.heure)}</td>
                            <td>${statusBadge(event.status)}</td>
                            <td>${confidence(event.confidence)}</td>
                            <td>${formatNumber(event.packets)}</td>
                            <td>${formatNumber(event.traffic_bytes)} octets</td>
                            <td>${escapeHTML(event.action)}</td>
                        </tr>
                    `;
                }

                if (type === "actions") {
                    return `
                        <tr>
                            <td>${escapeHTML(event.date)}</td>
                            <td>${escapeHTML(event.heure)}</td>
                            <td>${statusBadge(event.status)}</td>
                            <td>${escapeHTML(event.action)}</td>
                        </tr>
                    `;
                }

            }).join("");
        }

        // Mise à jour des tableaux
        function updateTables() {

            const recent = dashboardData.recent || [];

            const normal = recent.filter(e => e.status === "NORMAL");
            const congestion = recent.filter(e => e.status === "CONGESTION");
            const anomalies = recent.filter(e => e.status === "ANOMALIE");

            renderTable("dashboardTable", recent.slice(0, 10), 5, "simple");

            renderTable("normalTable", normal, 6, "normal");
            renderTable("congestionTable", congestion, 7, "congestion");
            renderTable("anomalyTable", anomalies, 6, "anomaly");

            renderTable("historyTable", recent, 7, "history");
            renderTable("actionsTable", recent, 4, "actions");

            document.getElementById("normalCount").textContent =
                normal.length + " événement(s) affiché(s)";

            document.getElementById("congestionCount").textContent =
                congestion.length + " événement(s) affiché(s)";

            document.getElementById("anomalyCount").textContent =
                anomalies.length + " événement(s) affiché(s)";

            document.getElementById("historyCount").textContent =
                recent.length + " événement(s) affiché(s)";

            document.getElementById("actionsCount").textContent =
                recent.length + " événement(s) affiché(s)";
        }

        // Actualisation du dashboard
        async function updateDashboard() {

            try {

                const response = await fetch("/api/dashboard");

                if (!response.ok) {
                    throw new Error("Erreur API");
                }

                dashboardData = await response.json();

                const data = dashboardData;
                const current = data.current;
                const counts = data.counts;

                // Statistiques
                document.getElementById("total").textContent =
                    formatNumber(data.total);

                document.getElementById("normal").textContent =
                    formatNumber(counts.NORMAL);

                document.getElementById("congestion").textContent =
                    formatNumber(counts.CONGESTION);

                document.getElementById("anomaly").textContent =
                    formatNumber(counts.ANOMALIE);

                // État actuel
                const badge = document.getElementById("currentStatus");

                badge.textContent = current.status;
                badge.className = "status-badge status-" + current.status;

                document.getElementById("confidence").textContent =
                    confidence(current.confidence);

                document.getElementById("packets").textContent =
                    formatNumber(current.pkts);

                document.getElementById("bytes").textContent =
                    formatNumber(current.bytes) + " octets";

                document.getElementById("currentAction").textContent =
                    current.action;

                document.getElementById("currentTime").textContent =
                    current.heure;

                // Graphique temporel
                const events = data.events || [];

                historyChart.data.labels = events.map(e => e.heure);

                historyChart.data.datasets[0].data =
                    events.map(e => Number(e.prediction));

                historyChart.update("none");

                // Graphique de répartition
                distributionChart.data.datasets[0].data = [
                    counts.NORMAL,
                    counts.CONGESTION,
                    counts.ANOMALIE
                ];

                distributionChart.update("none");

                // Tableaux
                updateTables();

                // Compteurs des pages
                document.getElementById("normalPageCount").textContent =
                    counts.NORMAL;

                document.getElementById("congestionPageCount").textContent =
                    counts.CONGESTION;

                document.getElementById("anomalyPageCount").textContent =
                    counts.ANOMALIE;

                document.getElementById("lastUpdate").textContent =
                    "Mis à jour à " + new Date().toLocaleTimeString("fr-FR");

            } catch (error) {

                console.error("Erreur dashboard :", error);

                document.getElementById("lastUpdate").textContent =
                    "Erreur de connexion API";

            }
        }

        initCharts();
        updateDashboard();

        // Actualisation automatique
        setInterval(updateDashboard, 3000);

    </script>

    </body>
    </html>
    """

    return html

@app.post("/predict")
def predict(data: NetworkWindow):
    # conversion json en dataframe pandas
    df = pd.DataFrame([data.model_dump()])

    # prediction de la classe (0, 1, 2) et calcul de la proba
    pred = int(model.predict(df)[0])
    proba = float(max(model.predict_proba(df)[0]))

    # ML + Seuils critiques réseau pour éviter les hésitations limites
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


    event = {
    "date": time.strftime("%Y-%m-%d"),
    "heure": etat_direct["heure"],
    "prediction": pred,
    "status": status_str,
    "confidence": round(proba, 4),
    "packets": data.pkt_count,
    "traffic_bytes": data.total_bytes,
    "switch_input": int(data.sw_gi01_in_oct),
    "switch_discards": int(
        data.sw_gi01_discards + data.sw_gi02_discards
    ),
    "action": ACTIONS[pred]
    }

    # Conservation de l'historique du dashboard
    os.makedirs("data/processed", exist_ok=True)

    try:
      pd.DataFrame([event]).to_csv(
        HISTORY_FILE,
        mode="a",
        header=not os.path.exists(HISTORY_FILE),
        index=False
    )
      print("HISTORIQUE ENREGISTRE :", os.path.abspath(HISTORY_FILE))

    except Exception as e:
      print("ERREUR SAUVEGARDE HISTORIQUE :", e)

    
    #reponse renvoyer au moteur temps reel
    return {
        "status": status_str,
        "label": pred,
        "confidence": round(proba, 4)
    }    
