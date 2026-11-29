from kite.detectors.distributed_scan import DistributedScanDetector
from kite.alerts import console

def run(probes):
    d = DistributedScanDetector()
    alert = None
    for i, (src, port) in enumerate(probes):
        result = d.inspect(100 + i * 0.001, src, 'target', port)
        if result:
            alert = result
    return alert

def show(name, alert):
    print(name, '->', end=' ')
    if alert is None:
        print(name, '-> no alert')
    else:
        console(alert)

# 3 senders, 5 different ports each
show('3 senders x 5 ports', run([('a', p) for p in range(1, 6)] + [('b', p) for p in range(6, 11)] + [('c', p) for p in range(11, 16)]))

# 3 senders, 14 different ports in total: no alert
show('3 senders, 14 ports', run([('a', p) for p in range(1, 6)] + [('b', p) for p in range(6, 11)] + [('c', p) for p in range(11, 15)]))

# 1 sender, 15 ports: no alert
show('1 sender x 15 ports', run([('a', p) for p in range(1, 16)]))

# 3 senders probing at the same 5 ports: no alert
show('same 5 ports', run([(s, p) for s in ['a', 'b', 'c'] for p in range(1, 6)]))

# 1 sender with 15 ports, another sendd 1 SYN: no alert
show('15 + 1 SYN', run([('a', p) for p in range(1, 16)] + [('b', 80)]))

# 1 sender with 14 ports, another with 1 SYN on a new port
show('14 + 1 new port', run([('a', p) for p in range(1, 15)] + [('b', 80)]))
