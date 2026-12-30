"""Writes the app source that Feather, AltStore and SideStore read: python scripts/feather-source.py VERSION IPA > feather.json"""
import datetime
import json
import os
import sys

version, ipa = sys.argv[1:]
repo = os.getenv('GITHUB_REPOSITORY', 'palermostest25/DenOps')
release = {'version': version, 'date': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'), 'size': os.path.getsize(ipa), 'minOSVersion': '17.0',
           'downloadURL': f'https://github.com/{repo}/releases/download/v{version}/{os.path.basename(ipa)}', 'localizedDescription': f'See https://github.com/{repo}/releases/tag/v{version}'}
icon = f'https://raw.githubusercontent.com/{repo}/v{version}/app/static/icon-512.png'
app = {'name': 'DenOps', 'bundleIdentifier': 'io.github.palermostest25.denops', 'developerName': repo.split('/')[0], 'subtitle': 'Operations for your own servers', 'iconURL': icon, 'tintColor': '7cc4dd', 'category': 'utilities',
       'localizedDescription': 'The phone app for a DenOps server you run at home: what is broken, why, and what to approve.', 'versions': [release], 'appPermissions': {'entitlements': [], 'privacy': {}}}
json.dump({'name': 'DenOps', 'identifier': 'io.github.palermostest25.denops.source', 'iconURL': icon, 'website': f'https://github.com/{repo}', 'tintColor': '7cc4dd',
           'apps': [app | {k: release[k] for k in ('version', 'downloadURL', 'size')} | {'versionDate': release['date']}], 'news': []}, sys.stdout, indent=1)
