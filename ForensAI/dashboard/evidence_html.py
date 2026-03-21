import json

def generate_evidence_html(selected_items):
    items_json = json.dumps(selected_items)
    html = f"""
<!DOCTYPE html>
<html>
<head>
<script src="https://cdnjs.cloudflare.com/ajax/libs/spark-md5/3.0.2/spark-md5.min.js"></script>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@700&family=Outfit:wght@400;600&display=swap');
  body {{
    background-color: transparent;
    color: #e5e7eb;
    font-family: 'Outfit', sans-serif;
    margin: 0; padding: 10px;
  }}
  .log-box {{
    background: #111827;
    border: 1px solid rgba(0,212,255,0.3);
    border-radius: 8px;
    padding: 15px;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.9em;
    min-height: 200px;
  }}
  .item-log {{ margin-bottom: 5px; color: #94a3b8; }}
  .item-done {{ color: #39ff14; }}
  .hash-text {{ color: #00d4ff; word-wrap: break-word; }}
</style>
</head>
<body>

<div class="log-box" id="process-log">
  <div style="color: #facc15; margin-bottom: 10px;">[INIT] Initiating Secure Evidence Acquisition...</div>
</div>

<script>
  const selectedItems = {items_json};
  const logBox = document.getElementById('process-log');
  
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  
  function appendLog(htmlContent) {{
      const div = document.createElement('div');
      div.innerHTML = htmlContent;
      logBox.appendChild(div);
  }}
  
  function bufToHex(buffer) {{
      return Array.from(new Uint8Array(buffer))
        .map(b => b.toString(16).padStart(2, '0')).join('');
  }}

  async function processEvidence() {{
      if (!crypto.subtle) {{
          appendLog('<span style="color:#ef4444;">[ERROR] Secure context required (HTTPS/localhost) for Web Crypto API. Hashing aborted.</span>');
          return;
      }}
      
      for (const item of selectedItems) {{
          const elId = 'log-' + item.replace(/\\s+/g, '-');
          appendLog(`<div id="${{elId}}" class="item-log">[WAIT] Collecting: ${{item}}...</div>`);
          await sleep(400); // 400ms stagger per artifact
          document.getElementById(elId).innerHTML = `[OK] Collected: ${{item}} <span class="item-done">✓</span>`;
      }}
      
      appendLog('<div style="color: #facc15; margin-top: 15px;">[HASH] Computing SHA-256 and MD5 chain of custody...</div>');
      await sleep(600);
      
      // Calculate Payload
      const payload = selectedItems.join(',') + Date.now();
      
      // SHA-256 via Web Crypto
      const encoder = new TextEncoder();
      const data = encoder.encode(payload);
      const sha256Buffer = await crypto.subtle.digest('SHA-256', data);
      const hashSHA256 = bufToHex(sha256Buffer);
      
      // MD5 via SparkMD5
      const hashMD5 = SparkMD5.hash(payload);
      
      appendLog(`<div style="margin-top: 10px; color: #39ff14;">✅ Evidence safely locked and hashed! Added to Case Vault.</div>`);
      
      const codes = `
        <div style="background: rgba(0,0,0,0.5); padding: 10px; border-radius: 4px; margin-top: 10px;">
           <span style="color:#94a3b8;">SHA-256:</span> <span class="hash-text">${{hashSHA256}}</span><br>
           <span style="color:#94a3b8;">MD5:</span> &nbsp;&nbsp;&nbsp;&nbsp;<span class="hash-text">${{hashMD5}}</span>
        </div>
      `;
      appendLog(codes);
  }}
  
  processEvidence();
</script>

</body>
</html>
"""
    return html
