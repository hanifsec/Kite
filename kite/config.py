import tomllib

def load_config(path='config.toml', preset=None):
    with open(path, 'rb') as f:
        data = tomllib.load(f)
    # A preset passed with --preset wins, otherwise the file's default is used
    name = preset or data['preset']
    if name not in data['presets']:
        # Exits eith clear message instead of a long error
        raise SystemExit(f"Unknown preset '{name}'. Choose from: {', '.join(data['presets'])}")
    return name, data['presets'][name]