import json

def generate_soc_overview_html(cpu, ram, procs, alerts_count, has_critical, alerts_json="[]"):
    html = f"""
<!DOCTYPE html>
<html>
<head>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@700&family=Outfit:wght@400;600&display=swap');
  :root {{
    --bg-color: #0b0e14;
    --card-bg: #161b22;
    --border-color: rgba(0, 212, 255, 0.2);
    --text-primary: #e5e7eb;
    --text-muted: #94a3b8;
    --cyber-blue: #00d4ff;
    --sec-green: #39ff14;
    --alert-orange: #f97316;
    --alert-red: #ef4444;
  }}
  body {{
    background-color: transparent;
    color: var(--text-primary);
    font-family: 'Outfit', sans-serif;
    margin: 0; padding: 0;
  }}
  .row {{
    display: flex; gap: 20px; margin-bottom: 20px; flex-wrap: wrap;
  }}
  .stat-card {{
    flex: 1; min-width: 150px;
    background: var(--card-bg);
    border: 1px solid var(--border-color);
    border-radius: 8px;
    padding: 15px;
    text-align: center;
    box-shadow: 0 4px 6px rgba(0,0,0,0.3);
  }}
  .stat-title {{ color: var(--text-muted); font-size: 0.9em; text-transform: uppercase; letter-spacing: 1px; margin-bottom: 5px; }}
  .stat-value {{ font-family: 'JetBrains Mono', monospace; font-size: 2em; color: var(--cyber-blue); font-weight: bold; margin: 0; }}
  .stat-delta {{ font-size: 0.8em; margin-top: 5px; }}
  
  .panel {{
    background: var(--card-bg);
    border: 1px solid var(--border-color);
    border-radius: 8px;
    padding: 20px;
  }}
  .panel-title {{
    color: var(--text-primary); margin-top: 0; margin-bottom: 15px; border-bottom: 1px solid var(--border-color); padding-bottom: 10px;
  }}
  
  /* Gauge Styles */
  .gauge-container {{ display: flex; justify-content: center; height: 150px; position: relative; }}
  svg.gauge {{ width: 250px; height: 150px; }}
  .meter {{ fill: none; stroke: #1e293b; stroke-width: 20; stroke-linecap: round; }}
  .value {{ fill: none; stroke: var(--sec-green); stroke-width: 20; stroke-linecap: round; stroke-dasharray: 314; stroke-dashoffset: 314; transition: stroke-dashoffset 1s ease-in-out, stroke 1s ease-in-out; }}
  .pulse {{ animation: pulse-ring 1s cubic-bezier(0.215, 0.61, 0.355, 1) infinite alternate; }}
  @keyframes pulse-ring {{ 0% {{ filter: drop-shadow(0 0 5px var(--alert-red)); }} 100% {{ filter: drop-shadow(0 0 25px var(--alert-red)); }} }}
  .score-text {{ font-size: 32px; fill: #fff; text-anchor: middle; font-family: 'JetBrains Mono', monospace; }}
  
  /* Logged Alerts Label */
  .alert-label {{ font-size: 14px; color: var(--text-muted); text-align: center; margin-top: 10px; font-family: 'JetBrains Mono', monospace; }}
  
  /* AI Insight */
  #ai-insight-box {{ border-left: 5px solid var(--cyber-blue); transition: border-color 0.5s, box-shadow 0.5s; }}
  .insight-alert {{ border-left-color: var(--alert-orange) !important; box-shadow: 0 0 15px rgba(249, 115, 22, 0.4); }}
</style>
</head>
<body>

<div class="row">
  <div class="stat-card">
    <div class="stat-title">Live CPU Usage</div>
    <div class="stat-value" id="val-cpu">0%</div>
  </div>
  <div class="stat-card">
    <div class="stat-title">Live RAM Usage</div>
    <div class="stat-value" id="val-ram">0%</div>
  </div>
  <div class="stat-card">
    <div class="stat-title">Active Processes</div>
    <div class="stat-value" id="val-procs">0</div>
  </div>
  <div class="stat-card">
    <div class="stat-title">Logged Alerts</div>
    <div class="stat-value" id="val-alerts">0</div>
  </div>
</div>

<div class="row" style="flex-wrap: nowrap;">
  <div class="panel" style="flex: 1;">
    <h3 class="panel-title">🎯 Global Threat Level</h3>
    <div class="gauge-container">
      <svg class="gauge" viewBox="0 0 200 120">
        <path class="meter" d="M 20 100 A 80 80 0 0 1 180 100" />
        <path id="valPath" class="value" d="M 20 100 A 80 80 0 0 1 180 100" />
        <text id="scoreText" x="100" y="85" class="score-text">0%</text>
        <text x="100" y="110" style="font-size: 14px; fill: #94a3b8; text-anchor: middle;">SYS RISK</text>
      </svg>
    </div>
    <div id="gauge-label" class="alert-label">↑ 0 total</div>
  </div>
  
  <div class="panel" style="flex: 2;" id="ai-insight-box">
    <h3 class="panel-title">🧠 AI Investigation Insight</h3>
    <p id="insight-title" style="color: var(--cyber-blue); font-weight: bold; margin-bottom: 5px;">Standby Mode</p>
    <p id="insight-text" style="color: var(--text-muted); font-size: 0.9em; margin-top: 0;">Monitoring host metrics and network baseline...</p>
    <p id="insight-confidence" style="color: var(--text-muted); font-size: 0.8em; margin-top: 15px;">- AI Confidence: Standby</p>
  </div>
</div>

<div class="row">
  <div class="panel" style="flex: 1;">
    <h3 class="panel-title">⚠️ Recent Alerts Panel &nbsp;&nbsp;<span style="font-size: 0.8em; color: var(--text-muted);">Action Required</span></h3>
    <div id="alerts-container">
      <!-- Alerts populated by JS -->
    </div>
  </div>
  <div class="panel" style="flex: 1;">
    <h3 class="panel-title">✅ Resolved Alerts</h3>
    <div id="resolved-container">
      <!-- Resolved Alerts -->
      <p style="color: var(--text-muted); font-size: 0.9em;">No alerts resolved in this session.</p>
    </div>
  </div>
</div>

<script>
  // Critical Guard: clear any previous stacking intervals on re-render
  window.__masterTimer && clearInterval(window.__masterTimer);
  
  const rawAlerts = {alerts_json}; // Passed from Python
  
  // Variables requested by user

  let liveCPU = {cpu};
  let liveRAM = {ram};
  let activeProcesses = {procs};
  let loggedAlerts = {alerts_count};
  let networkAnomalyCount = {int(has_critical)}; // Mocked for SOC overview if critical exists
  let sysRisk = 0;
  
  // Elements
  const elCpu = document.getElementById('val-cpu');
  const elRam = document.getElementById('val-ram');
  const elProcs = document.getElementById('val-procs');
  const elAlerts = document.getElementById('val-alerts');
  const valPath = document.getElementById('valPath');
  const scoreText = document.getElementById('scoreText');
  const gaugeLabel = document.getElementById('gauge-label');
  
  const CIRCUMFERENCE = Math.PI * 80; // ~251.3
  
  function animateCount(el, target, suffix='', duration=800) {{
    let start = 0;
    const step = target / (duration / 16);
    const timer = setInterval(() => {{
      start = Math.min(start + step, target);
      el.textContent = start.toFixed(target % 1 ? 1 : 0) + suffix;
      if (start >= target) clearInterval(timer);
    }}, 16);
  }}
  
  function updateGauge(score) {{
    let percentage = Math.max(0, Math.min(100, score));
    let offset = CIRCUMFERENCE - (percentage / 100) * CIRCUMFERENCE;
    
    valPath.style.strokeDasharray = CIRCUMFERENCE;
    valPath.style.strokeDashoffset = offset;
    scoreText.textContent = Math.round(percentage) + '%';
    
    // Per requirements
    if (percentage <= 30) {{
       valPath.style.stroke = "#22c55e"; // Green
       valPath.classList.remove('pulse');
    }} else if (percentage <= 60) {{
       valPath.style.stroke = "#eab308"; // Yellow
       valPath.classList.remove('pulse');
    }} else if (percentage <= 85) {{
       valPath.style.stroke = "#f97316"; // Orange
       valPath.classList.remove('pulse');
    }} else {{
       valPath.style.stroke = "#ef4444"; // Red
       valPath.classList.add('pulse');
    }}
  }}
  
  function updateStatCards() {{
     elCpu.textContent = liveCPU + '%';
     elRam.textContent = liveRAM + '%';
     elProcs.textContent = activeProcesses;
     elAlerts.textContent = loggedAlerts;
     gaugeLabel.textContent = `↑ ${{loggedAlerts}} total`;
  }}
  
  function computeSysRisk(cpu, alerts, netAnomalies) {{
     // Section 2 Requirement
     return Math.round(
       (cpu / 100) * 30 +
       Math.min(alerts / 50, 1) * 40 +
       Math.min(netAnomalies / 20, 1) * 30
     );
  }}
  
  function checkAITriggers() {{
     const box = document.getElementById('ai-insight-box');
     const tTitle = document.getElementById('insight-title');
     const tText = document.getElementById('insight-text');
     const tConf = document.getElementById('insight-confidence');
     
     if (liveCPU > 85) {{
       box.classList.add('insight-alert');
       tTitle.textContent = "🚨 CRITICAL ANOMALY";
       tTitle.style.color = "var(--alert-orange)";
       tText.textContent = "High CPU anomaly detected on host. Possible crypto-miner or DoS.";
       tConf.textContent = "- AI Confidence: High";
     }} else if (networkAnomalyCount >= 5) {{
       box.classList.add('insight-alert');
       tTitle.textContent = "🚨 NETWORK THREAT";
       tTitle.style.color = "var(--alert-orange)";
       tText.textContent = "Multiple CRITICAL packets detected. Possible port scan or DDoS.";
       tConf.textContent = "- AI Confidence: High";
     }} else {{
       box.classList.remove('insight-alert');
       tTitle.textContent = "Standby Mode";
       tTitle.style.color = "var(--cyber-blue)";
       tText.textContent = "Monitoring host metrics and network baseline...";
       tConf.textContent = "- AI Confidence: Standby";
     }}
  }}
  
  const alertsContainer = document.getElementById('alerts-container');
  const resolvedContainer = document.getElementById('resolved-container');
  
  function renderAlerts() {{
     alertsContainer.innerHTML = '';
     if(rawAlerts.length === 0) {{
         alertsContainer.innerHTML = '<p style="color: var(--sec-green);">No active threats detected. System is safe.</p>';
         return;
     }}
     rawAlerts.slice(0, 5).forEach((alert, idx) => {{
         const sev = String(alert.severity).toLowerCase();
         let borderColor = 'var(--sec-green)';
         if(sev === 'critical') borderColor = 'var(--alert-red)';
         else if(sev === 'high') borderColor = 'var(--alert-orange)';
         else if(sev === 'medium') borderColor = '#facc15';
         
         const el = document.createElement('div');
         el.style.cssText = `padding: 10px; border-radius: 5px; margin-bottom: 10px; font-family: 'JetBrains Mono'; border-left: 5px solid ${{borderColor}}; color: var(--text-primary); background-color: rgba(0,0,0,0.2); display: flex; justify-content: space-between; align-items: center;`;
         
         el.innerHTML = `
           <div>
             <strong>${{alert.severity.toUpperCase()}}</strong>: ${{alert.message}}
             <br><span style="font-size: 0.8em; color: var(--text-muted);">${{alert.timestamp}} | Source: ${{alert.source}}</span>
           </div>
           <button onclick="acknowledgeAlert(${{idx}})" style="background:transparent; border:1px solid var(--border-color); color:var(--text-primary); padding:5px 10px; border-radius:4px; cursor:pointer;" onmouseover="this.style.background='var(--sec-green)'; this.style.color='#000';" onmouseout="this.style.background='transparent'; this.style.color='var(--text-primary)';">✓ Ack</button>
         `;
         alertsContainer.appendChild(el);
     }});
  }}
  
  function acknowledgeAlert(idx) {{
     const resolvedData = rawAlerts.splice(idx, 1)[0];
     renderAlerts();
     
     if (resolvedContainer.innerHTML.includes('No alerts resolved')) {{
         resolvedContainer.innerHTML = '';
     }}
     const el = document.createElement('div');
     el.style.cssText = `padding: 8px; border-radius: 4px; margin-bottom: 5px; font-family: 'JetBrains Mono'; font-size: 0.85em; background-color: rgba(34,197,94,0.1); border-left: 3px solid var(--sec-green); display: flex; align-items: center;`;
     el.innerHTML = `✅ Resolved: ${{resolvedData.message}} &nbsp;&nbsp;<span style="color:var(--text-muted);">${{new Date().toLocaleTimeString()}}</span>`;
     resolvedContainer.appendChild(el);
  }}

  // Initialization
  animateCount(elCpu, liveCPU, '%');
  animateCount(elRam, liveRAM, '%');
  animateCount(elProcs, activeProcesses);
  animateCount(elAlerts, loggedAlerts);
  renderAlerts();
  
  sysRisk = computeSysRisk(liveCPU, loggedAlerts, networkAnomalyCount);
  updateGauge(sysRisk);
  gaugeLabel.textContent = `↑ ${{loggedAlerts}} total`;
  
  // Master Refresh Loop (5s)
  window.__masterTimer = setInterval(() => {{
     // In a real app these would fetch from an API
     // We will naturally fluctuate the CPU for demo realism
     liveCPU = Math.max(5, Math.min(100, liveCPU + (Math.random() * 10 - 5))).toFixed(1);
     
     sysRisk = computeSysRisk(liveCPU, loggedAlerts, networkAnomalyCount);
     updateGauge(sysRisk);
     updateStatCards();
     checkAITriggers();
  }}, 5000);
</script>

</body>
</html>
"""
    return html
