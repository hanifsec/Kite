from kite.detectors.syn_flood import SynFloodDetector

d = SynFloodDetector()
for i in range(120):
    alert = d.inspect(100 + i * 0.001, ['a', 'b', 'c'][i % 3], 'b', 80)
    if alert:
        print(i, alert)