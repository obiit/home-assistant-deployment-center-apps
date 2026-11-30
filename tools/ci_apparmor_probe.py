"""Kernel enforcement probe using synthetic mount data and real AppArmor."""
import sys
from pathlib import Path
from hadc_companion.installation_anchor import InstallationAnchor
from hadc_companion.isolated_broker import enter,label

def denied(action):
    try: action()
    except PermissionError: return
    raise AssertionError('Expected kernel permission denial')

data=Path('/data')
key=data/'installation-identity/anchor.pem'
phase=sys.argv[1]
enter('local_hadc_companion','broker' if phase=='broker' else 'reader')
assert '(enforce)' in label()
if phase=='broker':
    # Positive controls: same root UID, same synthetic source and ledger.
    # Open without writing; a failed positive control invalidates the probe.
    assert (data/'isolated-ledger/probe').read_text().strip()=='synthetic ledger'
    with Path('/homeassistant/templates.yaml').open('ab'):
        pass
    denied(lambda:Path('/homeassistant/configuration.yaml').open('ab'))
    denied(key.read_bytes)
    denied(lambda:key.open('ab'))
    denied(lambda:(data/'tls/key.pem').read_bytes())
    print('PASS: broker cannot access identity and TLS private keys')
else:
    public=InstallationAnchor.open_or_initialize(data).attest('a'*64,'b'*64,'c'*64)['public_key']
    if phase=='start': (data/'state.tmp').write_text(public)
    elif phase=='restart': assert (data/'state.tmp').read_text()==public
    else: raise ValueError('Unknown phase')
    denied(lambda:Path('/homeassistant/templates.yaml').open('ab'))
    denied(lambda:(data/'isolated-ledger/probe').read_bytes())
    print('PASS: reader '+phase+', protected source and journal, stable anchor')
