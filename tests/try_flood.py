from kite.detectors.syn_flood import SynFloodDetector
from kite.alerts import console

SYN, ACK = 0x02, 0x10

# same values as the high preset
def make():
    return SynFloodDetector(threshold=50, total_threshold=150, timeout=30, cooldown=15)

d = make()
for i in range(120):
    sender = ['a', 'b', 'c'][i % 3]
    alert = d.process(100 + i * 0.001, sender, 1000 + i, 'victim', 80, SYN)
    if alert:
        console(alert)

d = make()
for i in range(120):
    d.process(100 + i * 0.001, 'a', 1000 + i, 'victim', 80, SYN)
    alert = d.process(100 + i * 0.001, 'a', 1000 + i, 'victim', 80, ACK)
    if alert:
        print('false alarm', i)
        console(alert)

print('done')