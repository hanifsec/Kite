from dataclasses import dataclass

@dataclass
# One alert = one finding. Detectors create it, listeners display it.
class Alert:
    kind: str        # 'PORT_SCAN', 'SCAN_ENDED' or 'SYN_FLOODS'
    time: float
    src: str
    dst: str
    detail: str