from collections import defaultdict, deque
from  kite.models import Alert

class SynFloodDetector:
    def __init__(self, flood_window=1, flood_threshold=100, cooldown=30):
        self.flood_window = flood_window
        self.flood_threshold = flood_threshold
        self.syns = defaultdict(deque)

        # Without cooldown every SYN past the threshold would fire another alert
        self.cooldown = cooldown

        self.last_flood_alert = {}

    # port is unused on purpose: every detector needs the same inspect arguments
    def inspect(self, now, src, dst, port): 
        key = dst
        syns = self.syns[key]
        syns.append((now, src))
        while now and now - syns[0][0] > self.flood_window:
            syns.popleft()
        if len(syns) >= self.flood_threshold and now - self.last_flood_alert.get(key, 0) >= self.cooldown:
            self.last_flood_alert[key] = now
            sources = {s for _, s in syns}
            if len(sources) == 1:
                alert_src = src
            else:
                alert_src = 'multiple'
            return Alert('SYN_FLOOD', now, alert_src, dst, str(len(syns)) + ' SYN from ' + str(len(sources)) + ' sources in ' + str(self.flood_window) + 's')
        return None

    # Nothing to close for a flood. Neaded bacuase engine calls tick on every detector
    def tick(self, now):
        return []