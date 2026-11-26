from collections import defaultdict, deque, Counter
from  kite.models import Alert

class PortScanDetector:
    def __init__(self, window=5, threshold=15, idle=5, clean_every=60):
        self.window = window         # seconds of history 
        self.threshold = threshold   # distinct number of ports that trigger an alert
        self.idle = idle             # quiet seconds before the scan counts as over 
        self.clean_every = clean_every  # seconds between memory cleanups
        self.last_clean = 0

        # Both are keyed by (sender, target) so normal traffic can't pile onto one scan
        self.recent = defaultdict(deque)
        self.port_count = defaultdict(Counter)

        self.active = {}

    def inspect(self, now, src, dst, dport):
        key = (src, dst)
        dq, counts = self.recent[key], self.port_count[key]
        dq.append((now, dport))
        counts[dport] += 1

        # Drop hits older than the window. Delete a port when its count hits 0 so lean(counts) is the number of distinct ports
        while dq and now - dq[0][0] > self.window:
            old = dq.popleft()[1]
            counts[old] -= 1
            if counts[old] == 0:
                del counts[old]
        if key in self.active:
            self.active[key]['last'] = now
            self.active[key]['ports'].add(dport)

        # >= so a scan of exactly the threshold alerts. Adding the pair so 'active' means one alert per scan not per packet
        elif len(counts) >= self.threshold:
            self.active[key] = {'start': now, 'last': now, 'ports': set(counts)}
            return Alert('PORT_SCAN', now, src, dst, str(len(counts)) + ' ports so far')
        return None

    def tick(self, now):
        alerts = []
        # list() copy becausee entries are deleted while looping
        for key in list(self.active):
            ep = self.active[key]
            if now - ep['last'] > self.idle:
                detail = str(len(ep['ports'])) + ' ports in ' + str(round(ep['last'] - ep['start'], 1)) + 's'
                alerts.append(Alert('SCAN_ENDED', ep['last'], key[0], key[1], detail))
                del self.active[key]
        if now - self.last_clean >= self.clean_every:
            self.last_clean = now
            for key in list(self.recent):
                dq = self.recent[key]
                if not dq or now - dq[-1][0] > self.window:
                    del self.recent[key]
                    self.port_count.pop(key, None)
        return alerts