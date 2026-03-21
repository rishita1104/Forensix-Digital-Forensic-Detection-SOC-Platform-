import sqlite3
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import os

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'forensic_logs.db')

def get_db_connection():
    return sqlite3.connect(DB_PATH)

def plot_network_traffic():
    conn = get_db_connection()
    df = pd.read_sql_query("SELECT timestamp, protocol, packet_size, dest_port FROM network_packets", conn)
    conn.close()
    
    if df.empty:
        return go.Figure()
        
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    
    fig = px.pie(df, names='protocol', title="Network Traffic by Protocol", hole=0.5,
                 color_discrete_sequence=['#ff00ff', '#00ffff', '#ffea00', '#00ff66', '#ff003c'])
    
    fig.update_layout(
        plot_bgcolor="rgba(0,0,0,0)",
        paper_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#a29bfe"),
        margin=dict(t=40, b=0, l=0, r=0)
    )
    return fig

def plot_login_status():
    conn = get_db_connection()
    df = pd.read_sql_query("SELECT timestamp, status FROM login_logs", conn)
    conn.close()
    
    if df.empty:
        return go.Figure()
        
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    df['date'] = df['timestamp'].dt.date
    daily_logins = df.groupby(['date', 'status']).size().reset_index(name='count')
    
    fig = px.bar(daily_logins, x='date', y='count', color='status', title="Login Activity",
                 color_discrete_map={'SUCCESS': '#00ffff', 'FAILED': '#ff00cc'})
    
    fig.update_layout(
        plot_bgcolor="rgba(0,0,0,0)",
        paper_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#a29bfe")
    )
    return fig

def plot_file_activity():
    conn = get_db_connection()
    df = pd.read_sql_query("SELECT action FROM file_activity", conn)
    conn.close()
    
    if df.empty:
        return go.Figure()
        
    fig = px.histogram(df, x='action', title="File System Activity by Type",
                       color='action', color_discrete_sequence=['#ff00ff', '#00ffff', '#ffea00', '#a29bfe', '#ff00cc'])
    
    fig.update_layout(
        plot_bgcolor="rgba(0,0,0,0)",
        paper_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#a29bfe"),
        showlegend=False
    )
    return fig
