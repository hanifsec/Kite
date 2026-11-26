Sniff.py
Everything started out in one file. Tt worked, but detecting, printing and sniffing were mixed together, so adding anything meant touching everything. Splitting it makes kite testable and extendable

models.py
Every detector needed to report what it found in the same way, so I made one Alert object with 5 fields: what happened, when, the sender, the receiver and the detaills. Keeping it in its own file allows the detectors to spot intrusion attempts and create alerts, and for the listeners to display those alerts, without knowing about each other or intertwining the code.

alerts.py
Detectors only decide whether network activity is an attack. They hand back an alert and don't print anything. A seperate console listener shows it, which will make it easier to add a log file or dashboard later without touching the detector code.

port_scan.py
KIte counts the distinct ports one IP probes on one target within a 5 second window. Once the port scan threshold is reached, it raises an alert.

syn_flood.py
All SYN packets arriving at each target are counted. If the count reaches the flood threshold within a 1 secind window, Kite raises a `SYN_FLOOD` alert, then it waits for the cooldown before alerting on that same target again. The alert shows the sender's IP if there is only one, or "multiple" with the number of sources. Everything sent to a target is counted together, a very busy legitimate server can trigger it. In such a case, use `--preset low`
engine.py
Every captured packet goes through each function in the engine. It checks each detector for expired scans, filters out everything excpet TCP SYNs and passes the sender, target and port to each detector. Any alert that comes back goes to every listener. Adding a new detector or a new alert display method doesn't mean touching the others.

config.toml and config.py
Kite's sensitivity is set by presets in the config file. Low is quiet, high catches smaller scans and floods sooner. Choose one with `--preset` or leave it on medium. To add custom presets, copy a preset block in `config.toml`, rename it (for example `[presets.custompresetname.scan]`) and tweak the numbers. Run with `--preset custompresetname`

main.py
Run python main.py to start Kite. launch command: add `__main__.py` (`python -m kite`), then package with `pyproject.toml` so kite `--prset high` works after `pip install`.
