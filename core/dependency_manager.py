import subprocess, sys, importlib, os, re, json

_REQUIREMENTS_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'requirements.txt')

_PACKAGE_IMPORT_MAP = {
    'beautifulsoup4': 'bs4',
    'python-dotenv': 'dotenv',
    'python-docx': 'docx',
    'dnspython': 'dns',
    'pyyaml': 'yaml',
    'Pillow': 'PIL',
}

_UPGRADE_CACHE = set()


def _parse_requirements():
    pkgs = []
    try:
        with open(_REQUIREMENTS_PATH) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                pkg = line.split('>=')[0].split('==')[0].split('<')[0].split('~=')[0].split('!=')[0].strip()
                constraint = line[len(pkg):].strip() if pkg else ''
                if pkg:
                    pkgs.append((pkg, constraint))
    except:
        pass
    return pkgs


def _import_name(pkg):
    return _PACKAGE_IMPORT_MAP.get(pkg, pkg.replace('-', '_').replace('.', '_'))


def _check_version(pkg, constraint):
    if not constraint:
        return True
    try:
        import importlib.metadata as md
        ver = md.version(_import_name(pkg))
    except:
        try:
            import pkg_resources
            ver = pkg_resources.get_distribution(pkg).version
        except:
            return False
    m = re.match(r'>=([\d.]+)', constraint)
    if m:
        required = [int(x) for x in m.group(1).split('.')]
        installed = [int(x) for x in ver.split('.')]
        return installed >= required
    m = re.match(r'==([\d.]+)', constraint)
    if m:
        return ver == m.group(1)
    return True


def _upgrade_packages(pkgs, quiet=True):
    global _UPGRADE_CACHE
    to_upgrade = []
    try:
        result = subprocess.run(
            [sys.executable, '-m', 'pip', 'list', '--outdated', '--format=json'],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode == 0:
            outdated = json.loads(result.stdout)
            outdated_names = {p['name'].lower() for p in outdated}
            for pkg, constraint in pkgs:
                pkg_lower = pkg.replace('_', '-').lower()
                if pkg_lower in outdated_names and pkg not in _UPGRADE_CACHE:
                    to_upgrade.append(pkg)
                    _UPGRADE_CACHE.add(pkg)
    except:
        pass

    if to_upgrade:
        cmd = [sys.executable, '-m', 'pip', 'install', '--upgrade'] + to_upgrade
        if quiet:
            cmd.extend(['--quiet'])
        try:
            subprocess.check_call(cmd, timeout=180, stderr=subprocess.DEVNULL if quiet else None)
        except:
            pass


def ensure_dependencies(quiet=True):
    pkgs = _parse_requirements()
    if not pkgs:
        return True

    missing = []
    outdated_version = []
    for pkg, constraint in pkgs:
        try:
            importlib.import_module(_import_name(pkg))
            if not _check_version(pkg, constraint):
                outdated_version.append(pkg)
        except ImportError:
            missing.append(pkg)

    if missing:
        cmd = [sys.executable, '-m', 'pip', 'install'] + missing
        if quiet:
            cmd.extend(['--quiet'])
        try:
            subprocess.check_call(cmd, timeout=180, stderr=subprocess.DEVNULL if quiet else None)
            importlib.invalidate_caches()
            for pkg in missing:
                try:
                    importlib.import_module(_import_name(pkg))
                except ImportError:
                    import importlib as _il
                    _il.invalidate_caches()
                    importlib.import_module(_import_name(pkg))
        except:
            return False

    if outdated_version:
        cmd = [sys.executable, '-m', 'pip', 'install', '--upgrade'] + outdated_version
        if quiet:
            cmd.extend(['--quiet'])
        try:
            subprocess.check_call(cmd, timeout=180, stderr=subprocess.DEVNULL if quiet else None)
            importlib.invalidate_caches()
        except:
            pass

    # Skip slow network pip upgrade check on every run to ensure rapid startup
    # _upgrade_packages(pkgs, quiet)

    return True


def ensure_playwright(quiet=True):
    try:
        importlib.import_module('playwright')
        return True
    except ImportError:
        pass
    try:
        cmd = [sys.executable, '-m', 'pip', 'install', 'playwright>=1.48.0']
        if quiet:
            cmd.append('--quiet')
        subprocess.check_call(cmd, timeout=120, stderr=subprocess.DEVNULL if quiet else None)
        importlib.invalidate_caches()
        subprocess.check_call(
            [sys.executable, '-m', 'playwright', 'install', 'chromium'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300
        )
        return True
    except:
        return False
