import random
import time
from kite.alerts import console
from kite.detectors.slow_scan import SlowScanDetector

ports = list(range(1, 200))
d = SlowScanDetector(window=3600, threshold=8, idle=600)
random.shuffle(ports)
start = time.time() - 1500
last = start
for i, p in enumerate(ports[:40]):
    last = start + i * 15
    a = d.inspect(last, '10.0.0.5', '10.0.0.9', p)
    if a:
        console(a)

# moves the clock past the idle time so the scan counts as over
for a in d.tick(last + 601):
        console(a)