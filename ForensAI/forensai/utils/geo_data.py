GEO_IP = {
    '52.182.143.214': {"lat":40.7128,  "lon":-74.006,  "city":"New York, US"},
    '172.24.155.50':  {"lat":28.6139,  "lon": 77.209,  "city":"Delhi, IN"},
    '103.45.67.89':   {"lat":35.6762,  "lon":139.6503, "city":"Tokyo, JP"},
    '185.220.101.47': {"lat":51.5074,  "lon": -0.1278, "city":"London, UK"},
    '10.0.0.15':      {"lat":37.7749,  "lon":-122.419, "city":"San Francisco, US"},
    '192.168.1.104':  {"lat":48.8566,  "lon":  2.3522, "city":"Paris, FR"},
    '45.33.32.156':   {"lat":55.7558,  "lon": 37.6173, "city":"Moscow, RU"},
    '198.51.100.23':  {"lat":31.2304,  "lon":121.4737, "city":"Shanghai, CN"},
}

IP_POOL   = list(GEO_IP.keys())
PROTO_POOL = ["TCP", "UDP", "ICMP", "DNS", "HTTP"]
