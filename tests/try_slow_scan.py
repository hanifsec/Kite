import random
from kite.detectors.slow_scan import SlowScanDetector

def run(name, events):
    d = SlowScanDetector(window=3600, threshold=8, cooldown=600)
    alerts =[]
    for now, port in events:
        a = d.inspect(now, '10.0.0.5', '10.0.0.9', port)
        if a:
            alerts.append(a)
    print(name + ': ' + str(len(alerts)) + ' alert(s)')
    for a in alerts:
        print('   ' + a.kind + ' at ' + str(round(a.time)) + 's - ' + a.detail)

ports = list(range(1, 200))
random.shuffle(ports)

# Nmap -T1 style: one shuffled port every 15 seconds. 1 alert
run('slow scan T1', [(i * 15 , p) for i, p in enumerate(ports[:40])])

# Nmap -T0 style: one shuffled port every 300 seconds. 7 alerts, one per 600s cooldown
run('slow scan T0', [(i * 300 , p) for i, p in enumerate(ports[:20])])

# normal client: port 443 over and overplus a few other services. 0 alerts
normal = [(i * 6, 443) for i in range(500)]
for i, p in enumerate([22, 80, 445, 139, 3389, 53, 8080]):
    normal += [(i * 400 + k * 30, p) for k in range(5)]

run('normal, traffic', sorted(normal))

# fast scan: 1000 ports at per second, 0 alerts
run('fast scan', [(i * 0.1, i + 1) for i in range(1000)])