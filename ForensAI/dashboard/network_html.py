def generate_network_html(is_monitoring):
    html = f"""
<!DOCTYPE html>
<html>
<head>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css"/>
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@700&family=Outfit:wght@400;600&display=swap');
  body {{
    background-color: transparent;
    color: #e5e7eb;
    font-family: 'Outfit', sans-serif;
    margin: 0; padding: 0;
    display: flex; flex-direction: column; height: 100vh;
  }}
  #map {{ height: 350px; width: 100%; border-radius: 8px; border: 1px solid rgba(0,212,255,0.3); margin-bottom: 20px; }}
  
  .table-container {{ flex: 1; overflow-y: auto; border: 1px solid rgba(255,255,255,0.1); border-radius: 8px; background: rgba(22, 27, 34, 0.4); }}
  table {{ width: 100%; text-align: left; border-collapse: collapse; font-family: 'JetBrains Mono'; font-size: 0.85em; }}
  th {{ padding: 10px; border-bottom: 1px solid rgba(0,212,255,0.3); color: #00d4ff; position: sticky; top: 0; background: #0b0e14; z-index: 10; }}
  td {{ padding: 8px 10px; border-bottom: 1px solid rgba(255,255,255,0.05); }}
  
  .sev-critical {{ background: rgba(239,68,68,0.15); color: #ef4444; font-weight: bold; }}
  .sev-high {{ background: rgba(249,115,22,0.12); color: #f97316; }}
  .sev-medium {{ background: rgba(234,179,8,0.10); color: #eab308; }}
  .sev-low {{ background: transparent; color: #22c55e; }}
  .sev-info {{ background: transparent; color: #6b7280; }}
</style>
</head>
<body>

<h3 style="margin-top:0;">🌍 Live Attack Map</h3>
<div id="map"></div>

<h3>📦 Live Packet Feed (Max 100)</h3>
<div class="table-container">
  <table id="packet-table">
    <thead>
      <tr>
        <th>Time</th>
        <th>Source IP</th>
        <th>Destination IP</th>
        <th>Protocol</th>
        <th>Threat Level</th>
      </tr>
    </thead>
    <tbody id="packet-body">
       <tr><td colspan="5" style="text-align:center; padding: 20px;">{("Monitoring is STOPPED. Click 'Start Monitoring' to begin." if not is_monitoring else "Awaiting first packet...")}</td></tr>
    </tbody>
  </table>
</div>

<script>
  window.__masterTimer && clearInterval(window.__masterTimer);

  const isMonitoring = {str(is_monitoring).lower()};
  const packetFeed = [];
  const tbody = document.getElementById('packet-body');
  
  // Leaflet Map Init (Dark theme)
  const map = L.map('map').setView([20, 0], 2);
  L.tileLayer('https://{{s}}.basemaps.cartocdn.com/dark_all/{{z}}/{{x}}/{{y}}{{r}}.png', {{
      attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OSM</a> contributors',
      subdomains: 'abcd',
      maxZoom: 20
  }}).addTo(map);

  const ipPool = [
     '52.182.143.214','172.24.155.50','103.45.67.89',
     '185.220.101.47','10.0.0.15','192.168.1.104',
     '45.33.32.156','198.51.100.23'
  ];
  const protoPool = ['TCP','UDP','ICMP','DNS','HTTP'];

  function classifyPacket(ip, proto) {{
     const knownBad = ['185.220.101.47','45.33.32.156'];
     if (knownBad.includes(ip))         return 'CRITICAL';
     if (proto === 'ICMP')              return 'HIGH';
     if (proto === 'DNS')               return 'INFO';
     if (Math.random() < 0.1)           return 'HIGH';
     if (Math.random() < 0.2)           return 'MEDIUM';
     return 'LOW';
  }}
  
  // Pseudo-random coordinate generator for stable IP mapping
  function getCoord(ip) {{
     let hash = 0;
     for (let i = 0; i < ip.length; i++) {{ hash = ip.charCodeAt(i) + ((hash << 5) - hash); }}
     // Lat ranges roughly -60 to 60, Lon -180 to 180
     const lat = (Math.sin(hash) * 60).toFixed(2);
     const lon = (Math.cos(hash) * 180).toFixed(2);
     return [parseFloat(lat), parseFloat(lon)];
  }}

  function generatePacket() {{
     const src = ipPool[Math.floor(Math.random() * ipPool.length)];
     const dst = ipPool[Math.floor(Math.random() * ipPool.length)];
     const proto = protoPool[Math.floor(Math.random() * protoPool.length)];
     return {{ 
         time: new Date().toLocaleTimeString(),
         sourceIP: src, destIP: dst,
         protocol: proto, threat: classifyPacket(src, proto) 
     }};
  }}
  
  function getSevClass(threat) {{
     if (threat === 'CRITICAL') return 'sev-critical';
     if (threat === 'HIGH') return 'sev-high';
     if (threat === 'MEDIUM') return 'sev-medium';
     if (threat === 'LOW') return 'sev-low';
     return 'sev-info';
  }}
  
  function updateMapMarkers(pkt) {{
      const coords = getCoord(pkt.sourceIP);
      let color = '#22c55e';
      let radius = 4;
      if (pkt.threat === 'CRITICAL') {{ color = '#ef4444'; radius = 8; }}
      else if (pkt.threat === 'HIGH') {{ color = '#f97316'; radius = 6; }}
      else if (pkt.threat === 'MEDIUM') {{ color = '#eab308'; radius = 5; }}
      
      const marker = L.circleMarker(coords, {{
          radius: radius,
          fillColor: color,
          color: color,
          weight: 1,
          opacity: 1,
          fillOpacity: 0.8
      }}).addTo(map);
      
      marker.bindPopup(`<b>${{pkt.threat}} Threat</b><br>Src: ${{pkt.sourceIP}}<br>Proto: ${{pkt.protocol}}`);
      
      // Remove marker after 5 seconds to simulate transient attack fade
      setTimeout(() => {{
          map.removeLayer(marker);
      }}, 5000);
  }}

  function renderPacketFeed() {{
      tbody.innerHTML = '';
      // Render backwards to show newest at top
      for(let i = packetFeed.length - 1; i >= 0; i--) {{
          const pkt = packetFeed[i];
          const tr = document.createElement('tr');
          tr.className = getSevClass(pkt.threat);
          tr.innerHTML = `
            <td>${{pkt.time}}</td>
            <td>${{pkt.sourceIP}}</td>
            <td>${{pkt.destIP}}</td>
            <td>${{pkt.protocol}}</td>
            <td>${{pkt.threat}}</td>
          `;
          tbody.appendChild(tr);
      }}
  }}

  if (isMonitoring) {{
      window.__masterTimer = setInterval(() => {{
         const newPkt = generatePacket();
         packetFeed.push(newPkt);
         if (packetFeed.length > 100) packetFeed.shift();
         
         updateMapMarkers(newPkt);
         renderPacketFeed();
         
      }}, 1200);
  }}
</script>

</body>
</html>
"""
    return html
