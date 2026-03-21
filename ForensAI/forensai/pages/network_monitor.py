import streamlit as st
import streamlit.components.v1 as components
from shared_state import init_state
import json
from utils.geo_data import GEO_IP, IP_POOL, PROTO_POOL
from utils.theme_config import get_theme

def render():
    init_state()
    T = get_theme(st.session_state.get("theme","dark"))
    
    geo_json  = json.dumps(GEO_IP)
    ip_json   = json.dumps(IP_POOL)
    proto_json= json.dumps(PROTO_POOL)
    
    # A complete re-usable html template matching user instructions
    components.html(f"""
    <!DOCTYPE html>
    <html>
    <head>
    <link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css"/>
    <script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
    <style>
      body {{ background-color: transparent; color: {T["text"]}; font-family: sans-serif; }}
      .btn {{ padding: 10px 15px; background: {T["card"]}; border: 1px solid {T["accent"]}; color: {T["text"]}; border-radius: 4px; cursor: pointer; width: 100%; }}
      .btn:hover {{ background: {T["accent"]}33; }}
      #map {{ height: 350px; width: 100%; border-radius: 8px; border: 1px solid {T["accent"]}; margin-bottom: 20px; }}
      table {{ width: 100%; border-collapse: collapse; background: {T["card"]}; border-radius: 8px; font-size: 0.9em; }}
      th {{ padding: 10px; border-bottom: 1px solid {T["accent"]}; color: {T["accent"]}; text-align: left; }}
      td {{ padding: 8px 10px; border-bottom: 1px solid {T["border"]}; }}
      .row {{ display: flex; gap: 20px; }}
      .col {{ flex: 1; }}
      .card {{ background: {T["card"]}; padding: 15px; border-radius: 8px; border: 1px solid {T["border"]}; }}
    </style>
    </head>
    <body>
    
    <div style="text-align:center; padding-bottom: 20px; border-bottom: 2px solid {T["accent"]}; margin-bottom: 20px;">
      <h2 style="margin:0; color:{T['text']};">📡 Real-Time Network Threat Monitor</h2>
    </div>

    <div class="row" style="margin-bottom: 20px;">
      <div class="col"><button class="btn" onclick="startMon()">▶ Start Monitoring</button></div>
      <div class="col"><button class="btn" onclick="stopMon()" style="border-color: {T["critical"]}; color: {T["critical"]};">■ Stop Monitoring</button></div>
    </div>

    <h3 style="margin-top:0; color:{T['text']};">🌍 Live Attack Map</h3>
    <div id="map"></div>

    <div class="row">
      <div class="col" style="flex: 2;">
        <h3 style="color:{T['text']};">📦 Live Packet Feed</h3>
        <div style="max-height: 400px; overflow-y: auto;">
          <table id="packet-table">
            <thead>
              <tr><th>Time</th><th>Source IP</th><th>Dest IP</th><th>Proto</th><th>Threat</th></tr>
            </thead>
            <tbody id="pbody"></tbody>
          </table>
        </div>
      </div>
      <div class="col card" style="flex: 1;">
        <h3 style="color:{T['text']};">🚨 Live Threat Alerts</h3>
        <div id="alertsBox" style="font-size: 0.8em; color:{T["text_mut"]};">No alerts...</div>
      </div>
    </div>

    <script>
      let isMonitoring = false;
      let timer = null;
      let pFeed = [];
      const tbody = document.getElementById('pbody');
      const alerts = document.getElementById('alertsBox');
      
      const ipPool = {ip_json};
      const protoPool = {proto_json};
      const geoMap = {geo_json};
      
      const map = L.map('map').setView([20, 0], 2);
      L.tileLayer('https://{{s}}.basemaps.cartocdn.com/dark_all/{{z}}/{{x}}/{{y}}{{r}}.png', {{ maxZoom: 20 }}).addTo(map);

      function classifyPacket(src_ip, protocol) {{
          const KNOWN_BAD = ['185.220.101.47', '45.33.32.156'];
          if (KNOWN_BAD.includes(src_ip)) return "CRITICAL";
          if (protocol === "ICMP") return "HIGH";
          if (protocol === "DNS")  return "INFO";
          const r = Math.random();
          if (r < 0.08) return "CRITICAL";
          if (r < 0.20) return "HIGH";
          if (r < 0.35) return "MEDIUM";
          if (r < 0.65) return "LOW";
          return "INFO";
      }}

      function generatePacket() {{
          const src = ipPool[Math.floor(Math.random() * ipPool.length)];
          const dst = ipPool[Math.floor(Math.random() * ipPool.length)];
          const proto = protoPool[Math.floor(Math.random() * protoPool.length)];
          return {{ time: new Date().toLocaleTimeString(), src, dst, proto, threat: classifyPacket(src, proto) }};
      }}

      function startMon() {{
         if(timer) return;
         isMonitoring = true;
         alerts.innerHTML = "";
         timer = setInterval(() => {{
             const p = generatePacket();
             pFeed.unshift(p);
             if(pFeed.length > 100) pFeed.pop();
             
             // Draw Map Point
             if(geoMap[p.src]) {{
                 const g = geoMap[p.src];
                 let c = '{T["low"]}'; let r = 4;
                 if(p.threat === 'CRITICAL') {{ c='{T["critical"]}'; r=8; }}
                 else if(p.threat === 'HIGH') {{ c='{T["high"]}'; r=6; }}
                 
                 const m = L.circleMarker([g.lat, g.lon], {{color:c, fillColor:c, radius:r}}).addTo(map);
                 setTimeout(() => map.removeLayer(m), 4000);
             }}
             
             // Draw Table
             tbody.innerHTML = pFeed.map(x => `<tr><td>${{x.time}}</td><td>${{x.src}}</td><td>${{x.dst}}</td><td>${{x.proto}}</td><td style="color:${{x.threat==='CRITICAL'?'{T["critical"]}':x.threat==='HIGH'?'{T["high"]}':'{T["low"]}'}}; font-weight:bold;">${{x.threat}}</td></tr>`).join('');
             
             if(p.threat === 'CRITICAL' || p.threat === 'HIGH') {{
                const d = document.createElement('div');
                d.style.cssText = `padding: 5px; border-left: 3px solid ${{p.threat==='CRITICAL'?'{T["critical"]}':'{T["high"]}'}}; margin-bottom: 5px; color:{T["text"]};`;
                d.textContent = `[${{p.time}}] ${{p.threat}}: ${{p.src}} -> ${{p.dst}}`;
                alerts.prepend(d);
                if(alerts.children.length > 10) alerts.removeChild(alerts.lastChild);
             }}
             
         }}, 1200);
      }}

      function stopMon() {{
         clearInterval(timer); timer = null; isMonitoring = false;
      }}
    </script>
    </body>
    </html>
    """, height=900, scrolling=True)
