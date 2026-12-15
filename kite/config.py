import tomllib

# The four detectors; each preset needs one block per name
KINDS = ('scan', 'flood', 'distributed', 'slow')

def load_config(path='config.toml', preset=None, overrides=None):
    with open(path, 'rb') as f:
        data = tomllib.load(f)
    # A preset passed with --preset wins, otherwise the file's default is used
    name = preset or data['preset']
    overrides = overrides or {}
    cfg = {}
    for kind in KINDS:
        # A per-detector preset wins over the main one for that detector only
        chosen = overrides.get(kind) or name
        if chosen not in data['presets']:
            # Exits eith clear message instead of a long error
            raise SystemExit(f"Unknown preset '{chosen}'. Choose from: {', '.join(data['presets'])}")
        if kind not in data['presets'][chosen]:
            raise SystemExit(f"Preset '{chosen}' has no [{kind}] block in {path}")
        cfg[kind] = data['presets'][chosen][kind]
    # Adds the per-detector choices to the name Kite prints
    changed = [k + ': ' + overrides[k] for k in KINDS if overrides.get(k)]
    if changed:
        name = name + ' (' + ', '.join(changed) + ')'
    return name, cfg

def load_agent_settings(path='config.toml'):
    # Returns the optional [agent] block, or an empty dictionary if the file has none
    with open(path, 'rb') as f:
        return tomllib.load(f).get('agent', {})
