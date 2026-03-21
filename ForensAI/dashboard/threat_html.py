def generate_threat_analysis_html():
    html = f"""
<!DOCTYPE html>
<html>
<head>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@700&family=Outfit:wght@400;600&display=swap');
  body {{
    background-color: transparent;
    color: #e5e7eb;
    font-family: 'Outfit', sans-serif;
    margin: 0; padding: 0;
  }}
  .tooltip {{ position: relative; display: inline-block; cursor: help; }}
  .tooltip .tooltiptext {{ visibility: hidden; width: 220px; background-color: #1e293b; color: #00d4ff; text-align: center; border-radius: 6px; padding: 5px; position: absolute; z-index: 1; bottom: 125%; left: 50%; margin-left: -110px; opacity: 0; transition: opacity 0.3s; border: 1px solid #00d4ff; font-family: 'Outfit'; font-size: 0.85em; }}
  .tooltip:hover .tooltiptext {{ visibility: visible; opacity: 1; }}
  .ai-badge {{ background: rgba(57, 255, 20, 0.15); color: #39ff14; padding: 2px 6px; border-radius: 4px; font-size: 0.8em; border: 1px solid #39ff14; margin-right: 10px; white-space: nowrap; }}
  table {{ width:100%; text-align:left; border-collapse: collapse; margin-top: 10px; font-family: 'JetBrains Mono'; background: rgba(22, 27, 34, 0.4); }}
  th {{ padding: 10px; border-bottom: 1px solid rgba(0,212,255,0.3); color: #00d4ff; }}
  td {{ padding: 10px; border-bottom: 1px solid rgba(255,255,255,0.1); }}
</style>
</head>
<body>

<table id="process-table">
  <tr>
    <th>Process Name</th>
    <th>PID</th>
    <th>Risk Level</th>
    <th>AI Insight</th>
  </tr>
  <tbody id="process-body"></tbody>
</table>

<script>
  const processList = [
     {{ name: "chrome.exe",    pid: 19556, cpuPct: 12, elevated: false }},
     {{ name: "svchost.exe",   pid: 4412,  cpuPct: 3,  elevated: true  }},
     {{ name: "python.exe",    pid: 9272,  cpuPct: 8,  elevated: false }},
     {{ name: "powershell.exe",pid: 7788,  cpuPct: 5,  elevated: true  }},
     {{ name: "lsass.exe",     pid: 880,   cpuPct: 1,  elevated: true  }},
     {{ name: "rundll32.exe",  pid: 3344,  cpuPct: 22, elevated: false }},
  ];

  const suspiciousNames = ['mimikatz','netcat','nmap','meterpreter','psexec','rundll32','powershell','wscript','cscript'];

  function riskScore(proc) {{
     let score = 0;
     if (suspiciousNames.some(s => proc.name.toLowerCase().includes(s))) score += 60;
     if (proc.cpuPct > 70) score += 20;
     if (proc.elevated) score += 20;
     
     if (score >= 70) return {{ level: 'CRITICAL', color: '#ef4444' }};
     if (score >= 40) return {{ level: 'HIGH',     color: '#f97316' }};
     if (score >= 20) return {{ level: 'MEDIUM',   color: '#eab308' }};
     return             {{ level: 'LOW',      color: '#22c55e' }};
  }}

  function getAIInsight(proc) {{
     if (proc.name.includes('rundll32') && proc.cpuPct > 15)
       return "⚠ High CPU DLL loader — possible injection";
     if (proc.name.includes('powershell') && proc.elevated)
       return "⚠ Elevated shell — review command history";
     if (proc.name.includes('lsass'))
       return "ℹ Credential store — monitor for dumps";
     if (proc.name.includes('python'))
       return "ℹ Scripting engine — check parent process";
     return "✓ No anomalies detected";
  }}

  const tbody = document.getElementById('process-body');
  
  processList.forEach(proc => {{
      const risk = riskScore(proc);
      const insight = getAIInsight(proc);
      
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>${{proc.name}}</td>
        <td>${{proc.pid}}</td>
        <td style="color: ${{risk.color}}; font-weight: bold;">${{risk.level}}</td>
        <td>
          <div class="tooltip">
             <span class="ai-badge">🤖 Inspect</span>
             <span class="tooltiptext">${{insight}}</span>
          </div>
          <span style="font-family: 'Outfit'; font-size: 0.9em;">${{insight}}</span>
        </td>
      `;
      tbody.appendChild(tr);
  }});
</script>

</body>
</html>
"""
    return html
