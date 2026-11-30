#!/usr/bin/env python3
"""Fail closed on any unreviewed content; never print a potential secret."""
from pathlib import Path
import ast
import hashlib
import json
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = 'PUBLICATION-MANIFEST.json'
ALLOWED_ROOT = {'README.md', 'PUBLICATION.md', 'repository.yaml', MANIFEST}
ALLOWED_DIRS = ('hadc_companion/', '.github/workflows/', 'tools/')
ALLOWED_SUFFIX = {'.py', '.md', '.yaml', '.yml', '.txt', '.json', '.sh'}
PRODUCTION_FILES = frozenset(
    "hadc_companion/hadc_companion/" + name for name in (
        '__init__.py',
        '__main__.py',
        '_reader.py',
        'adapter_policy.py',
        'app.py',
        'backup.py',
        'broker_backup.py',
        'broker_trust.py',
        'file_backup_evidence.py',
        'file_bundle_review.py',
        'file_candidate_review.py',
        'file_checkpoint.py',
        'file_exchange_rehearsal.py',
        'file_revision_vault.py',
        'file_transaction_rehearsal.py',
        'installation_anchor.py',
        'isolated_broker.py',
        'scalar_writer.py',
        'scanner.py',
        'scoped_file_revision.py',
        'source_content_review.py',
        'source_graph_review.py',
        'state.py',
        'target_identity_probe.py',
        'tls.py',
        'yaml_node_review.py',
    )
)
BLOCKED_COMPONENTS = {'.storage', '__pycache__', 'secrets.yaml', 'options.json', 'state.json', 'latest-inventory.json', 'id_rsa', 'id_ed25519', '.env'}
# Deliberately assemble patterns for literal private keys/credentials so that this
# script itself does not contain a matching example of a secret.
RULES = {
    'private-key': re.compile(r'-----BEGIN (?:[A-Z]+ )*PRIVATE' + r' KEY-----'),
    'github-token': re.compile(r'\b(?:gh[pousr]_' + r'[A-Za-z0-9]{25,}|github_pat_' + r'[A-Za-z0-9_]{25,})\b'),
    'jwt': re.compile(r'\beyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b'),
    'local-domain': re.compile(r'(?i)\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:duckdns\.org|home\.arpa)\b'),
    'email-address': re.compile(r'(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b'),
    'private-lan-address': re.compile(r'\b(?:192\.168|10\.[0-9]{1,3})\.[0-9]{1,3}\.[0-9]{1,3}\b'),
}

def check(root=ROOT):
    manifest_path=root/MANIFEST
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise ValueError('Missing or unsafe review manifest')
    manifest=json.loads(manifest_path.read_text(encoding='utf-8'))
    if set(manifest) != {'schema','files'} or manifest['schema']!='hadc.publication-review.v1' or not isinstance(manifest['files'],dict):
        raise ValueError('Invalid review manifest')
    expected=manifest['files']
    actual={}
    for p in root.rglob('*'):
        rel=p.relative_to(root).as_posix()
        if rel=='.git' or rel.startswith('.git/'):
            continue
        if p.is_symlink():
            raise ValueError('Symlink forbidden: '+rel)
        if p.is_dir():
            continue
        if rel==MANIFEST:
            continue
        if not p.is_file() or not (rel in ALLOWED_ROOT or rel.startswith(ALLOWED_DIRS)):
            raise ValueError('File outside public scope: '+rel)
        if set(p.relative_to(root).parts)&BLOCKED_COMPONENTS or (p.suffix not in ALLOWED_SUFFIX and p.name!='Dockerfile'):
            raise ValueError('Forbidden file type/name: '+rel)
        if rel.startswith('hadc_companion/hadc_companion/') and rel not in PRODUCTION_FILES:
            raise ValueError('Unapproved production source: '+rel)
        raw=p.read_bytes()
        if len(raw)>2*1024*1024 or b'\x00' in raw:
            raise ValueError('Binary or oversized file: '+rel)
        try: text=raw.decode('utf-8')
        except UnicodeError: raise ValueError('Non-UTF8 file: '+rel) from None
        if rel.startswith('hadc_companion/hadc_companion/') and p.suffix=='.py':
            ast.parse(text)
        for label,rule in RULES.items():
            if rule.search(text):
                raise ValueError('Potential sensitive content ('+label+'): '+rel)
        actual[rel]=hashlib.sha256(raw).hexdigest()
    if actual!=expected:
        changed=sorted(k for k in actual.keys()|expected.keys() if actual.get(k)!=expected.get(k))
        raise ValueError('Review required for changed file set: '+', '.join(changed))
    return len(actual)

if __name__=='__main__':
    try: print('PASS: reviewed public files:',check())
    except (OSError,ValueError) as exc:
        print('BLOCKED:',exc,file=sys.stderr)
        sys.exit(1)
