import pandas as pd
import joblib
import mlflow
import mlflow.sklearn
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import accuracy_score, f1_score, classification_report, confusion_matrix

#config mlflow
#nom experience dans interface mlflow pour frouper essai
mlflow.set_experiment("Detection_anomalie_congestion")

#chargement du dataset final
df = pd.read_csv("data/processed/dataset_final_ml.csv")

#separation variable explicatives (x = metric snmp et scapy) et Y=label
X = df.drop(columns=["window_id", "label"])
y = df["label"]

#decoupage en jeu d'entrainment 75% et jeu de test 25% en gardant la meme proportiton de classes stratify=y
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.25, random_state=42, stratify=y
)

#entrainnement et tracking avec mlflow
with mlflow.start_run():
    # parametre modele random forest (equilibrage automatique des classes)
    n_estimators = 200
    clf = RandomForestClassifier(n_estimators=n_estimators, class_weight="balanced", random_state=42)

    #apprentissage sur les donnees d'entrainnement
    clf.fit(X_train, y_train)

    #prediction sur les donnees de test jamais vu
    y_pred = clf.predict(X_test)

    #CALCUL des performances globales
    acc = accuracy_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred, average="weighted")

    #enregistremenet des parametre, metriques et du modele dans mlflow
    mlflow.log_param("n_estimators", n_estimators)
    mlflow.log_param("class_weight", "balanced")
    mlflow.log_metric("accuracy", acc)
    mlflow.log_metric("f1_score", f1)
    mlflow.sklearn.log_model(
        sk_model=clf,
        name="random_forest_model",
        skops_trusted_types=["sklearn.tree._tree.Tree"])

    #affichage detailler dans le terminal
    print("*** RAPPORT DE CLASSIFICATION ***")
    print(classification_report(y_test, y_pred))
    print("*** MATRICE DE CONFUSION ***")
    print(confusion_matrix(y_test, y_pred))

    #entrainnement du detecteur d'anomalie inconnues(isolation forest)
    #sur le trafic normal seulement
    iso = IsolationForest(contamination=0.05, random_state=42)
    iso.fit(X_train[y_train == 0])

    #exportation des modeles pour le api fastapi
    joblib.dump(clf, "models/model.pkl")
    joblib.dump(iso, "models/isolation_forest.pkl")
    print(f"\n[*] Modeles sauvegardes dans models/ (Accuracy={acc:.4f}, F1={f1:.4f})")

