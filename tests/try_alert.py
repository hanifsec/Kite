from kite.models import Alert
from kite.alerts import console

console(Alert('PORT_SCAN', 0.0, '10.0.0.5', '10.0.0.9', '15 ports so far'))
console(Alert('SCAN_ENDED', 0.0, '10.0.0.5', '10.0.0.9', '15 ports in 4.6'))

