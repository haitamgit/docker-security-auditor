
from base import *
import re

FIXTURES = Path(__file__).with_name('fixtures')
MODES = ('secure', 'intermediate', 'risky')
WEIGHTS = {'Élevé': 20, 'Moyen': 8}

def audit(compose_text, dockerfile):
    config = json.loads(compose_text)
    if not isinstance(config, dict) or not isinstance(config.get('services'), dict) or not config['services']:
        raise ValueError()
    findings = []
    def add(target, code, severity, fix):
        findings.append(dict(target=target, control=code, severity=severity, remediation=fix))
    stages = re.findall(r'(?im)^\s*FROM\s+([^\r\n]+)', dockerfile)
    if not stages:
        raise ValueError()
    effective = re.split(r'(?im)^\s*FROM\s+', dockerfile)[-1]
    users = re.findall(r'(?im)^\s*USER\s+([^\s#]+)', effective)
    if not users or users[-1].split(':')[0] in ('0', 'root'):
        add('Dockerfile', 'USER', 'Élevé', 'Déclarer un utilisateur non privilégié dans le dernier étage.')
    for stage in stages:
        image = next((token for token in stage.split() if not token.startswith('--')), '')
        if image and '@sha256:' not in image and (':' not in image.split('/')[-1] or image.endswith(':latest')):
            add('Dockerfile', 'BASE-TAG', 'Moyen', 'Épingler une version de l’image de base.')
            break
    for name, service in config['services'].items():
        if not isinstance(service, dict):
            raise ValueError()
        for key in ('volumes', 'ports', 'security_opt', 'cap_add', 'cap_drop'):
            if not isinstance(service.get(key, []), list):
                raise ValueError()
        if service.get('privileged') is True:
            add(name, 'PRIVILEGED', 'Élevé', 'Retirer le mode privilégié.')
        if str(service.get('user','')).split(':')[0] in ('0', 'root'):
            add(name, 'ROOT-OVERRIDE', 'Élevé', 'Exécuter le service avec un UID non privilégié.')
        for mount in service.get('volumes', []):
            if isinstance(mount, dict):
                source = str(mount.get('source') or '') if mount.get('type') in (None, 'bind') else ''
            else:
                fields = str(mount).split(':')
                source = fields[0] if len(fields) >= 2 else ''
            normalized = source.rstrip('/')
            sensitive = ('/etc', '/proc', '/sys', '/home')
            if source.startswith('/') and (not normalized or any(
                    normalized == path or normalized.startswith(path + '/') for path in sensitive
            ) or normalized.endswith('/docker.sock')):
                add(name, 'SENSITIVE-MOUNT', 'Élevé', 'Retirer le montage sensible.')
                break
        for port in service.get('ports', []):
            local = (port.get('host_ip') in ('127.0.0.1', '::1') if isinstance(port, dict)
                     else str(port).startswith(('127.0.0.1:', '[::1]:')))
            if not local:
                add(name, 'PORT-BIND', 'Moyen', 'Limiter la publication à une adresse locale si possible.')
                break
        if service.get('cap_add') or 'ALL' not in service.get('cap_drop', []):
            add(name, 'CAPS', 'Moyen', 'Retirer les capacités par défaut puis ajouter le minimum requis.')
        if not service.get('mem_limit') or not service.get('cpus'):
            add(name, 'LIMITS', 'Moyen', 'Fixer des limites de mémoire et de CPU.')
        if service.get('read_only') is not True:
            add(name, 'READONLY', 'Moyen', 'Rendre le système de fichiers racine en lecture seule.')
        if not any(item in ('no-new-privileges:true','no-new-privileges=true') for item in service.get('security_opt', [])):
            add(name, 'NNP', 'Moyen', 'Activer no-new-privileges.')
    return findings

def demo(mode):
    return ((FIXTURES / f'{mode}.json').read_text(encoding='utf-8'),
            (FIXTURES / f'{mode}.Dockerfile.txt').read_text(encoding='utf-8'))

def score(results):
    return max(0, 100 - sum(WEIGHTS[row['severity']] for row in results))

def view(path, params, post):
    mode = params.get('mode', 'secure')
    if mode not in MODES:
        raise ValueError()
    compose, dockerfile = demo(mode)
    if path == '/audit' and post:
        compose, dockerfile = params.get('compose', ''), params.get('dockerfile', '')
    elif post or path not in ('/', '/export.csv', '/export.json'):
        return 404, 'text/plain', 'Route introuvable.'
    results = audit(compose, dockerfile)
    if path.startswith('/export'):
        return (200, *export(results, path.split('.')[-1]))
    comparison = [(label, score(audit(*demo(label)))) for label in MODES]
    return 200, 'text/html', page('Docker Security Auditor', 'Analyse statique · Dockerfile + document Compose au format JSON', f"""
<nav>{''.join(f'<a href="/?mode={label}">{label}</a>' for label in MODES)}</nav>
<section><h2>Résultat · {score(results)}/100</h2><p>Barème indicatif · −20 par constat élevé et −8 par constat moyen, avec un minimum de zéro.</p>
{table(['Cible','Contrôle','Sévérité','Recommandation'],[row.values() for row in results]) if results else '<p>Aucun constat pour les contrôles implémentés.</p>'}
<p class="actions"><a href="/export.csv?mode={mode}">CSV de la démo</a><a href="/export.json?mode={mode}">JSON de la démo</a></p></section>
<section><h2>Comparaison des démonstrations</h2>{table(['Configuration','Score'],comparison)}</section>
<section><h2>Vérifier une configuration</h2><form action="/audit" method="post"><label>Document Compose JSON
<textarea name="compose" required>{escape(compose)}</textarea></label><label>Dockerfile
<textarea name="dockerfile" required>{escape(dockerfile)}</textarea></label><button>Analyser le texte</button></form></section>""")

route(view, 8105)

