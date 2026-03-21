SUSPICIOUS_PROCS = [
    'mimikatz','netcat','nmap','meterpreter','psexec',
    'rundll32','powershell','wscript','cscript',
    'regsvr32','mshta','wmic'
]

def score_process(proc):
    """proc = dict with keys: name, cpu, elevated"""
    s = 0
    name = proc["name"].lower()
    if any(x in name for x in SUSPICIOUS_PROCS): s += 60
    if proc["cpu"] > 70:   s += 20
    if proc["elevated"]:   s += 20
    if s >= 70: return "CRITICAL", "#ef4444"
    if s >= 40: return "HIGH",     "#f97316"
    if s >= 20: return "MEDIUM",   "#eab308"
    return       "LOW",      "#22c55e"

def get_ai_insight(proc):
    n = proc["name"].lower()
    if "rundll32" in n and proc["cpu"] > 15:
        return "warn", "High CPU DLL loader — possible code injection"
    if "powershell" in n and proc["elevated"]:
        return "warn", "Elevated shell — review command history"
    if "lsass" in n:
        return "info", "Credential store — monitor for dump attempts"
    if "python" in n:
        return "info", "Scripting engine — verify parent process"
    if "svchost" in n and proc["elevated"]:
        return "info", "System host — verify service binding"
    return "", "No anomalies detected"

def classify_packet(src_ip, protocol):
    KNOWN_BAD = ['185.220.101.47', '45.33.32.156']
    if src_ip in KNOWN_BAD:  return "CRITICAL"
    if protocol == "ICMP":   return "HIGH"
    if protocol == "DNS":    return "INFO"
    
    import random
    r = random.random()
    if r < 0.08: return "CRITICAL"
    if r < 0.20: return "HIGH"
    if r < 0.35: return "MEDIUM"
    if r < 0.65: return "LOW"
    return "INFO"
