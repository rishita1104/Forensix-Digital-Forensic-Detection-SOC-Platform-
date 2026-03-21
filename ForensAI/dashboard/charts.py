import plotly.graph_objects as go
import plotly.express as px
import pandas as pd

def create_dynamic_threat_gauge(high_alerts, med_alerts, has_critical):
    """
    Returns an HTML string for a dynamic, animated SVG speedometer.
    The score naturally fluctuates on a 'Heartbeat' timer, shifting up heavily if there's critical cases.
    """
    
    # Python-side base risk calculation
    base_score = 25 # Start with healthy
    if has_critical:
        base_score = 90
    else:
        calculated_risk = (high_alerts * 20) + (med_alerts * 5)
        if calculated_risk > base_score:
            base_score = min(calculated_risk, 100)
    
    html_code = f"""
    <!DOCTYPE html>
    <html>
    <head>
    <style>
      @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@700&display=swap');
      body {{
        display: flex;
        justify-content: center;
        align-items: center;
        background-color: transparent;
        color: white;
        font-family: 'JetBrains Mono', monospace;
        margin: 0;
        height: 250px;
        overflow: hidden;
      }}
      svg {{
        width: 250px;
        height: 150px;
      }}
      .meter {{
        fill: none;
        stroke: #1e293b;
        stroke-width: 20;
        stroke-linecap: round;
      }}
      .value {{
        fill: none;
        stroke: #39ff14;
        stroke-width: 20;
        stroke-linecap: round;
        stroke-dasharray: 314; /* PI * R */
        stroke-dashoffset: 314;
        transition: stroke-dashoffset 1s ease-in-out, stroke 1s ease-in-out;
      }}
      .pulse {{
        animation: pulse-ring 1s cubic-bezier(0.215, 0.61, 0.355, 1) infinite alternate;
      }}
      @keyframes pulse-ring {{
        0% {{ filter: drop-shadow(0 0 5px #ff3b3b); }}
        100% {{ filter: drop-shadow(0 0 25px #ff3b3b); }}
      }}
      .score-text {{
        font-size: 32px;
        fill: #fff;
        text-anchor: middle;
      }}
      .label-text {{
        font-size: 14px;
        fill: #94a3b8;
        text-anchor: middle;
      }}
    </style>
    </head>
    <body>
    
    <div style="position: relative; text-align: center;">
      <svg viewBox="0 0 200 120">
        <!-- SVG Arc for 180 deg meter -->
        <path class="meter" d="M 20 100 A 80 80 0 0 1 180 100" />
        <path id="valPath" class="value" d="M 20 100 A 80 80 0 0 1 180 100" />
        <text id="scoreText" x="100" y="85" class="score-text">0%</text>
        <text x="100" y="110" class="label-text">SYS RISK</text>
      </svg>
    </div>
    
    <script>
      let basePythonScore = {base_score};
      let hasCritical = {str(has_critical).lower()};
      
      const valPath = document.getElementById('valPath');
      const scoreText = document.getElementById('scoreText');
      const R = 80; 
      const CIRCUMFERENCE = Math.PI * R; // ~251.3
      
      function updateGauge(score) {{
        // Score is 0-100
        let percentage = Math.max(0, Math.min(100, score));
        let offset = CIRCUMFERENCE - (percentage / 100) * CIRCUMFERENCE;
        
        valPath.style.strokeDasharray = CIRCUMFERENCE;
        valPath.style.strokeDashoffset = offset;
        scoreText.textContent = Math.round(percentage) + '%';
        
        // Colors
        if(percentage <= 30) {{
           valPath.style.stroke = "#39ff14"; // Emerald Green
           valPath.classList.remove('pulse');
        }} else if(percentage <= 70) {{
           valPath.style.stroke = "#facc15"; // Amber
           valPath.classList.remove('pulse');
        }} else {{
           valPath.style.stroke = "#ff3b3b"; // Red
           valPath.classList.add('pulse');
        }}
      }}
      
      // Heartbeat Randomization
      function tick() {{
          let currentScore = basePythonScore;
          
          if(basePythonScore <= 45 && !hasCritical) {{
              // Fluctuates naturally between 15% and 45% when healthy
              currentScore = 15 + Math.random() * 30;
          }} else if(hasCritical) {{
              // Smoothly animate up to 85-100%
              currentScore = 85 + Math.random() * 15;
          }} else {{
              // Fluctuates around the calculated risk +- 5%
              currentScore = basePythonScore + (Math.random() * 10 - 5);
          }}
          
          updateGauge(currentScore);
      }}
      
      // Init
      updateGauge(basePythonScore);
      setInterval(tick, 3000);
      tick();
    </script>
    
    </body>
    </html>
    """
    return html_code

def create_network_graph(df_network):
    """Creates a simple bar chart or scatter plot for network traffic."""
    if df_network.empty:
        return None
        
    # Mocking a time series based on the timestamps
    df_network['timestamp'] = pd.to_datetime(df_network['timestamp'])
    counts = df_network.groupby(df_network['timestamp'].dt.floor('Min')).size().reset_index(name='Packets')
    
    fig = px.area(counts, x='timestamp', y='Packets', title="Network Traffic Volume over Time")
    fig.update_traces(line_color="#00ff9c", fillcolor="rgba(0, 255, 156, 0.2)")
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={'color': "#e5e7eb", 'family': "Roboto Mono, monospace"},
        xaxis=dict(showgrid=False),
        yaxis=dict(showgrid=True, gridcolor="rgba(255,255,255,0.1)")
    )
    return fig

def create_timeline_chart(events):
    """Creates a vertical scatter plot simulating a timeline."""
    if not events: return None
    df = pd.DataFrame(events)
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    
    color_map = {'Low': '#00ff9c', 'Medium': '#facc15', 'High': '#ff3b3b', 'Critical': '#ff3b3b'}
    df['color'] = df['severity'].map(color_map).fillna('white')
    
    fig = px.scatter(df, x="timestamp", y="event_type", color="severity", 
                     color_discrete_map=color_map,
                     hover_data=["description"],
                     title="Chronological Investigation Timeline")
    
    fig.update_traces(marker=dict(size=12, line=dict(width=2, color='DarkSlateGrey')))
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={'color': "#e5e7eb", 'family': "Roboto Mono, monospace"},
        xaxis=dict(showgrid=False, title="Time", rangeslider=dict(visible=True), type="date"),
        yaxis=dict(showgrid=True, gridcolor="rgba(255,255,255,0.1)", title="Activity Type"),
        height=450
    )
    return fig
