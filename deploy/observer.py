#!/usr/bin/env python3
"""Tells you when DenOps goes silent. Runs on a machine that does not share its power or network, with only Python.

  python3 observer.py https://192.0.2.10:8443 --ca DenOps.crt --ntfy https://ntfy.sh/a-private-topic

It checks /healthz each minute, alerts once after five misses and once on recovery, and stays quiet during the
planned sleep DenOps last reported. If this machine is also at home, use the Outside observer setting in DenOps
as well: nothing at home can report that the whole house is offline.
"""
import argparse
import json
import ssl
import time
import urllib.request


def fetch(url, ctx):
    with urllib.request.urlopen(url + '/healthz', timeout=10, context=ctx) as r:
        return json.load(r)


def tell(topic, title, text, priority):
    urllib.request.urlopen(urllib.request.Request(topic, text.encode(), {'Title': title, 'Priority': priority}), timeout=15).close()


def asleep(plan, now, slack=1500):
    return bool(plan and plan.get('from') and plan['from'] - 120 <= now <= (plan.get('to') or plan['from'] + 36000) + slack)


class Watch:
    def __init__(self, limit=5):
        self.limit, self.missed, self.told, self.plan, self.since = limit, 0, False, None, None

    def step(self, answer, now):
        """Returns the alert to send, if any."""
        if answer and answer.get('status') == 'ok':
            self.plan, self.missed = answer.get('planned_sleep') or self.plan, 0
            if self.told:
                self.told = False
                return 'DenOps is back', f'It was silent for {int((now - self.since) / 60)} minutes.', 'default'
            return None
        if asleep(self.plan, now):
            self.missed = 0
            return None
        self.missed += 1
        self.since = now if self.missed == 1 else self.since
        if self.missed >= self.limit and not self.told:
            self.told = True
            return 'DenOps has gone silent', 'It may be DenOps, its host or the whole rack. Nothing else is watching until it answers.', 'urgent'
        return None


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('url')
    a.add_argument('--ca', help='the certificate from https://…/ca.crt')
    a.add_argument('--ntfy', required=True)
    a.add_argument('--every', type=float, default=60)
    o = a.parse_args()
    ctx, watch, unsent = ssl.create_default_context(cafile=o.ca), Watch(), []
    while True:
        try:
            answer = fetch(o.url.rstrip('/'), ctx)
        except Exception:
            answer = None
        note = watch.step(answer, time.time())
        unsent += [note] if note else []
        while unsent:
            try:
                tell(o.ntfy, *unsent[0])
                print(time.strftime('%F %T'), unsent.pop(0)[0], flush=True)
            except OSError:
                break                              # try again next minute
        time.sleep(o.every)


if __name__ == '__main__':
    main()
