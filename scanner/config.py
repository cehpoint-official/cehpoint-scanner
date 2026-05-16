import os, json, yaml

SCAN_PROFILES = {
    'quick': {'deep': False, 'validate': False, 'headless': False, 'phases': [1,2,5,6]},
    'full': {'deep': True, 'validate': True, 'headless': True, 'phases': list(range(1,13))},
    'compliance': {'deep': True, 'validate': True, 'headless': True, 'phases': [1,3,6,9,11]},
    'api': {'deep': True, 'validate': True, 'headless': False, 'phases': [6,7,9]},
    'network': {'deep': False, 'validate': True, 'headless': False, 'phases': [3,10]},
}

def load_config(path=None):
    if path and os.path.exists(path):
        with open(path) as f:
            if path.endswith('.json'):
                return json.load(f)
            else:
                return yaml.safe_load(f)
    return {}

def get_profile(name):
    return SCAN_PROFILES.get(name, SCAN_PROFILES['full'])

def get_merged_config(cli_args=None, config_path=None):
    config = load_config(config_path)
    profile = get_profile(cli_args.get('profile', 'full')) if cli_args else SCAN_PROFILES['full']
    return {**profile, **config, **(cli_args or {})}
