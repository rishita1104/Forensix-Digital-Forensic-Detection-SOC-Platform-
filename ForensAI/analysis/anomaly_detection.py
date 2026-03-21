import sqlite3
import pandas as pd
import os
import datetime
from sklearn.ensemble import IsolationForest
import pickle
import numpy as np

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'forensic_data.db')
MODEL_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'models', 'anomaly_model.pkl')

def get_db_connection():
    return sqlite3.connect(DB_PATH)

def train_anomaly_model():
    """
    Trains an Isolation Forest model on process CPU and Memory usage.
    In a real scenario, this would use historical baseline data.
    """
    conn = get_db_connection()
    df = pd.read_sql_query("SELECT cpu_percent, memory_percent FROM processes WHERE cpu_percent IS NOT NULL", conn)
    conn.close()

    if df.empty or len(df) < 10:
        print("Not enough data to train anomaly model. Using dummy data for training.")
        # Generate dummy normal data
        np.random.seed(42)
        cpu = np.random.normal(loc=5.0, scale=2.0, size=100)
        mem = np.random.normal(loc=10.0, scale=3.0, size=100)
        df = pd.DataFrame({'cpu_percent': cpu, 'memory_percent': mem})
        # Add some anomalies
        df.loc[98] = [85.0, 90.0]
        df.loc[99] = [95.0, 15.0]

    model = IsolationForest(contamination=0.05, random_state=42)
    model.fit(df[['cpu_percent', 'memory_percent']])
    
    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    with open(MODEL_PATH, 'wb') as f:
        pickle.dump(model, f)
    
    print(f"Anomaly model trained and saved to {MODEL_PATH}")
    return model

def detect_anomalies(case_id="DF-2026-01"):
    """
    Uses the trained Isolation Forest model to detect anomalous processes.
    """
    if not os.path.exists(MODEL_PATH):
        train_anomaly_model()
        
    try:
        with open(MODEL_PATH, 'rb') as f:
            model = pickle.load(f)
    except Exception as e:
        print(f"Error loading model: {e}")
        return 0

    conn = get_db_connection()
    c = conn.cursor()
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    df = pd.read_sql_query("SELECT id, name, cpu_percent, memory_percent FROM processes WHERE case_id=?", conn, params=(case_id,))
    
    alerts_generated = 0
    if not df.empty:
        # Fill NaNs if any
        df.fillna(0, inplace=True)
        
        # Predict: -1 is anomaly, 1 is normal
        predictions = model.predict(df[['cpu_percent', 'memory_percent']])
        df['anomaly'] = predictions
        
        anomalies = df[df['anomaly'] == -1]
        
        for _, row in anomalies.iterrows():
            severity = "High"
            if row['cpu_percent'] > 80 or row['memory_percent'] > 80:
                severity = "Critical"
                
            msg = f"Anomalous Process detected: {row['name']} (CPU: {row['cpu_percent']:.1f}%, Mem: {row['memory_percent']:.1f}%)"
            
            # Check if this alert already exists to avoid spamming
            c.execute("SELECT id FROM alerts WHERE related_table='processes' AND related_id=? AND message=?", (row['id'], msg))
            if not c.fetchone():
                c.execute('''
                    INSERT INTO alerts (timestamp, severity, message, source, related_table, related_id, case_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (timestamp, severity, msg, "ML Anomaly Detection", "processes", row['id'], case_id))
                alerts_generated += 1

    conn.commit()
    conn.close()
    return alerts_generated

if __name__ == "__main__":
    alerts = detect_anomalies()
    print(f"ML Anomaly Detection generated {alerts} alerts.")
