from collections import defaultdict, deque
from  kite.models import Alert

class DistributedScanDetector:
    def __init__(self, window=10, threshold=15, cooldown=30):
        self.window = window
        self.threshold = threshold
        self.scans = defaultdict(deque) # for each target, the recent (time, sender, port) entries
        self.cooldown = cooldown        # without cooldown every packet past the threshold would fire another alert
        self.last_alert = {}            # last time an alert was raised
        self.last_cleanup = 0           # last time old data was cleared

    def inspect(self, now, src, dst, port): 
        # counted per target, across all senders
        key = dst 
        scans = self.scans[key]
        scans.append((now, src, port))
        while now and now - scans[0][0] > self.window:
            scans.popleft()
        if len(scans) >= self.threshold and now - self.last_alert.get(key, 0) >= self.cooldown:
            ports = {p for _, _, p in scans}
            ports_by_sender = {}
            for _, s, p in scans:
                ports_by_sender.setdefault(s, set()).add(p)
            # a single sender reaching the threshold alone is port_scan.py's job
            busiest = max(len(v) for v in ports_by_sender.values())
            # needs 2+ sources senders, none of them hit the thresold alone
            if len(ports) >= self.threshold and len(ports_by_sender) > 1 and busiest < self.threshold:
                # cooldown starts only when a alert fires
                self.last_alert[key] = now
                return Alert('DISTRIBUTED_SCAN', now, 'multiple', dst, str(len(ports)) + ' ports from ' + str(len(ports_by_sender)) + ' sources in ' + str(self.window) + 's')
        return None
    
    # runs once per window, clears old data
    def tick(self, now):
        if now - self.last_cleanup >= self.window:
            self.last_cleanup = now
            for key in list(self.scans):
                entries = self.scans[key]

                # drops entries older than window
                while entries and now - entries[0][0] > self.window:
                    entries.popleft()
                if not entries:
                    del self.scans[key]

            # forget expired cooldowns
            for key in list(self.last_alert):
                if now - self.last_alert[key] >= self.cooldown:
                    del self.last_alert[key]
        return [] 