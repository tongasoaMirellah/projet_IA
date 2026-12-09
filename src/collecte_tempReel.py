import subprocess
import threading
import time
import math
import json
import pandas as pd
import requests 
import os
from dotenv import load_dotenv
from collections import Counter
from scapy.all import sniff, IP, TCP, UDP

load_dotenv()
API_URL = os.getenv("API_URL", "http://127.0.0.1:8085/predict")
SSH_VM = os.getenv("SSH_VM", "user@172.16.10.3")
SSH_KEY = os.getenv("SSH_KEY", "~/.ssh/id_ed25519")
WINDOW = float(os.getenv("WINDOW", "5.0"))
CISCO_PASS = os.getenv("CISCO_PASS", "changeme")
REMOTE_SNMP_SCRIPT = os.getenv("REMOTE_SNMP_SCRIPT", "~/get_snmp.py")


#detection automatique conteneurs actif
SPAN_IFACE = [i for i in os.listdir('/sys/class/net') if i.startswith(('veth', 'gns3tap', 'virbr'))]


#ecoute scapy en temp reel
packets_buffer = []
lock = threading.Lock()

def packet_cb(pkt):
    if IP not in pkt:
        return
    now = time.time()
    flags = str(pkt[TCP].flags) if TCP in pkt else ""
    dport = pkt[TCP].dport if TCP in pkt else (pkt[UDP].dport if UDP in pkt else 0)
    seq = pkt[TCP].seq if TCP in pkt else None
    win = pkt[TCP].window if TCP in pkt else None
    with lock:
        packets_buffer.append((now, len(pkt), pkt[IP].src, dport, flags, seq, win))

def start_span_sniff():
    cid = subprocess.check_output(["docker", "ps", "-qf", "name=copie"]).decode().strip()
    pid = subprocess.check_output(["docker", "inspect", "-f", "{{.State.Pid}}", cid]).decode().strip()
    subprocess.run(["nsenter", "-t", pid, "-n", "ip", "link", "set", "eth0", "promisc", "on"], check=True)
    proc = subprocess.Popen(
        ["nsenter", "-t", pid, "-n", "tcpdump", "-i", "eth0", "-U", "-w", "-"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    )
    sniff(offline=proc.stdout, prn=packet_cb, store=0)

threading.Thread(target=start_span_sniff, daemon=True).start()

# 4. COLLECTE SNMPv3 EN UN SEUL APPEL SSH (0.2s AU LIEU DE 30s)
INFRA_IPS = {"10.0.0.1", "10.0.0.2", "172.16.10.1", "172.16.10.2", "172.16.10.3"}

SW_OIDS = [
    "1.3.6.1.2.1.2.2.1.10.2", "1.3.6.1.2.1.2.2.1.16.2",
    "1.3.6.1.2.1.2.2.1.13.2", "1.3.6.1.2.1.2.2.1.19.2",
    "1.3.6.1.2.1.2.2.1.10.3", "1.3.6.1.2.1.2.2.1.16.3",
    "1.3.6.1.2.1.2.2.1.13.3", "1.3.6.1.2.1.2.2.1.19.3"
]
PF_OIDS = [
    "1.3.6.1.2.1.2.2.1.10.1", "1.3.6.1.2.1.2.2.1.16.1",
    "1.3.6.1.2.1.2.2.1.10.2", "1.3.6.1.2.1.2.2.1.16.2",
    "1.3.6.1.2.1.2.2.1.10.3", "1.3.6.1.2.1.2.2.1.16.3",
    "1.3.6.1.2.1.2.2.1.10.4", "1.3.6.1.2.1.2.2.1.16.4",
    "1.3.6.1.2.1.2.2.1.19.1", "1.3.6.1.2.1.2.2.1.19.2",
    "1.3.6.1.2.1.2.2.1.19.3", "1.3.6.1.2.1.2.2.1.19.4"
]

def get_all_snmp():
    cmd = ["ssh", "-i", SSH_KEY, "-o", "BatchMode=yes", SSH_VM, f"python3 {REMOTE_SNMP_SCRIPT}"]
    try:
        return json.loads(subprocess.check_output(cmd, timeout=4).decode())
    except Exception:
        return {}

#boucle temps reel
prev_snmp = get_all_snmp() or {}
print(f"[*] Surveillance demarree | SPAN=nsenter(copie) | SNMP natif actif")

blocked_ips = set()
qos_active = False

def executer_cisco_swl3(commandes):
    # Pilote le switch SWL3 (10.0.0.2) via Telnet depuis votre VM Ubuntu Server
    script_telnet = f"""
import socket, time
s = socket.socket()
s.settimeout(3)
s.connect(('10.0.0.2', 23))
time.sleep(0.5)
for c in {commandes}:
    s.send((c + '\\n').encode())
    time.sleep(0.3)
s.close()
"""
    subprocess.Popen(
        ["ssh", "-i", SSH_KEY, "-o", "BatchMode=yes", SSH_VM, "python3", "-c", script_telnet],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )


while True:
    t0 = time.time()
    time.sleep(WINDOW)
    t1 = time.time()

    with lock:
        pkts = list(packets_buffer)
        packets_buffer.clear()

    payload = {}
    curr_snmp = get_all_snmp()
    if not curr_snmp:
       continue
    payload = {}
    if curr_snmp and prev_snmp:
     for k, v in curr_snmp.items():
         payload[k] = max(0, v - prev_snmp.get(k, v))
     prev_snmp = curr_snmp
    else:
     for k in ["sw_gi01_in_oct", "sw_gi01_out_oct", "sw_gi01_discards",
               "sw_gi02_in_oct", "sw_gi02_out_oct", "sw_gi02_discards",
               "pf_em0_in_oct", "pf_em0_out_oct", "pf_em1_in_oct", "pf_em1_out_oct",
               "pf_em2_in_oct", "pf_em2_out_oct", "pf_em3_in_oct", "pf_em3_out_oct",
               "pf_total_discards"]:
         payload[k] = 0
     if curr_snmp:
         prev_snmp = curr_snmp



    n = len(pkts)
    payload["pkt_count"] = n
    payload["pkt_rate"] = round(n / (t1 - t0), 2)
    payload["total_bytes"] = sum(p[1] for p in pkts)
    iats = [pkts[i][0] - pkts[i-1][0] for i in range(1, n)]
    payload["mean_iat"] = round(sum(iats)/len(iats), 6) if iats else 0.0
    payload["std_iat"] = round(math.sqrt(sum((x - payload["mean_iat"])**2 for x in iats)/len(iats)), 6) if len(iats) > 1 else 0.0
    payload["syn_ratio"] = round(sum(1 for p in pkts if "S" in p[4] and "A" not in p[4])/n, 4) if n else 0.0
    payload["rst_ratio"] = round(sum(1 for p in pkts if "R" in p[4])/n, 4) if n else 0.0
    seqs = [p[5] for p in pkts if p[5] is not None]
    payload["tcp_retx_ratio"] = round((len(seqs) - len(set(seqs)))/n, 4) if n and seqs else 0.0
    wins = [p[6] for p in pkts if p[6] is not None]
    payload["mean_tcp_win"] = round(sum(wins)/len(wins), 2) if wins else 0.0
    dports = [p[3] for p in pkts if p[3] > 0]
    counts = Counter(dports)
    payload["dst_port_entropy"] = round(-sum((c/len(dports))*math.log2(c/len(dports)) for c in counts.values()), 4) if dports else 0.0
    payload["unique_src_ips"] = len(set(p[2] for p in pkts))

    client_ips = [p[2] for p in pkts if p[2] not in INFRA_IPS]
    top_ip = Counter(client_ips).most_common(1)[0][0] if client_ips else None



    try:
        os.makedirs("data/processed", exist_ok=True)
        pd.DataFrame([payload]).to_csv(
        "data/processed/production_log.csv",
        mode="a",
        header=not os.path.exists("data/processed/production_log.csv"),
        index=False
    )

        print(f"[...] Fenêtre capturée ({n} pkts) -> Envoi vers API...", flush=True)

        r = requests.post(API_URL, json=payload, timeout=10)
        if r.status_code != 200:
            print(f"[!] Erreur HTTP {r.status_code} : {r.text}")
            continue
        resp = r.json()

        print(f"[{int(t1)}] Etat={resp['status']} (Confiance={resp['confidence']*100:.1f}%) | Pkts={n} | SW_In={payload['sw_gi01_in_oct']}B")
        if resp["label"] == 1 and not qos_active:
            print("[ACTION AUTOMATIQUE] Congestion -> Application QoS (5 Mbps) sur SWL3 Gi0/2")
            executer_cisco_swl3([
                "cisco", "enable", "cisco", "conf t",
                "interface gi0/2",
                "rate-limit output 5000000 937500 1875000 conform-action transmit exceed-action drop",
                "end"
            ])
            qos_active = True

        elif resp["label"] == 2 and top_ip and top_ip not in blocked_ips:
            print(f"[ACTION AUTOMATIQUE] Attaque -> Injection ACL de blocage pour {top_ip} sur SWL3 !")
            executer_cisco_swl3([
                "cisco", "enable", "cisco", "conf t",
                "ip access-list extended AUTO_BLOCK",
                f"deny ip host {top_ip} any",
                "permit ip any any",
                "interface gi0/2",
                "ip access-group AUTO_BLOCK in",
                "end"
            ])
            blocked_ips.add(top_ip)

    except Exception as e:
        print(f"[!] Erreur connexion API : {e}")            