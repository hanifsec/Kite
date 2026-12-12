from collections import OrderedDict, Counter, deque
from kite.models import Alert

class SlowScanDetector:
    def __init__(self, window=3600, threshold=8, idle=600, max_rate=0.2, min_ratio=0.5, max_pairs=5000, max_events=2000, clean_every=60):
        self.window = window            # seconds of history kept
        self.threshold = threshold      # distinct ports that trigger an alert
        self.idle = idle                # quiet seconds before the scan counts as over
        self.max_rate = max_rate        # above this many SYNs per second it is a fast scan, ignore
        self.min_ratio = min_ratio      # distinct ports divided by total SYNs must reach this
        self.max_pairs = max_pairs      # most (src, dst) pairs tracked at once
        self.max_events = max_events    # most SYNs remembered per pair
        self.clean_every = clean_every  # seconds between memory cleanups
        self.last_clean = 0

        # (src, dst) -> (deque of (time, port), Counter of port hits), oldest pair first
        self.pairs = OrderedDict()
        # (src, dst) -> start, last and ports of a scan that has already alerted
        self.active = {}

    def _drop_oldest(self, dq, counts):
        _, old = dq.popleft()
        counts[old] -= 1
        if counts[old] == 0:
            del counts[old]

    def inspect(self, now, src, dst, dport):
        key = (src, dst)
        entry = self.pairs.get(key)
        if entry is None:
            if len(self.pairs) >= self.max_pairs:
                self.pairs.popitem(last=False)
            entry = (deque(), Counter())
            self.pairs[key] = entry
        else:
            self.pairs.move_to_end(key)
        dq, counts = entry
        dq.append((now, dport))
        counts[dport] += 1

        # Drop hits older than the window, and the oldest hits if the pair is over its cap
        while dq and (now - dq[0][0] > self.window or len(dq) > self.max_events):
            self._drop_oldest(dq, counts)

        # A scan that already alerted only has its end time and ports updated
        if key in self.active:
            self.active[key]['last'] = now
            self.active[key]['ports'].add(dport)
            return None

        if len(counts) < self.threshold:
            return None

        # Too fast means a fast scan, which PORT_SCAN already reports
        span = now - dq[0][0]
        if span <= 0 or len(dq) / span > self.max_rate:
            return None

        # Mostly repeated ports means normal traffic, not a scan
        if len(counts) / len(dq) < self.min_ratio:
            return None

        self.active[key] = {'start': dq[0][0], 'last': now, 'ports': set(counts)}
        detail = str(len(counts)) + ' ports in ' + str(round(span / 60, 1)) + ' min'
        return Alert('SLOW_SCAN', now, src, dst, detail)

    def tick(self, now):
        alerts = []
        # list() copy because entries are deleted while looping
        for key in list(self.active):
            scan = self.active[key]
            if now - scan['last'] > self.idle:
                minutes = round((scan['last'] - scan['start']) / 60, 1)
                detail = str(len(scan['ports'])) + ' ports in ' + str(minutes) + ' min'
                alerts.append(Alert('SLOW_SCAN_ENDED', scan['last'], key[0], key[1], detail))
                del self.active[key]
                # Clear the pair so a new scan has to build up from zero
                self.pairs.pop(key, None)

        if now - self.last_clean >= self.clean_every:
            self.last_clean = now
            for key in list(self.pairs):
                dq = self.pairs[key][0]
                if not dq or now - dq[-1][0] > self.window:
                    del self.pairs[key]
        return alerts