#!/usr/bin/env python3
"""Release two forwards together once both have a proposed channel."""
from pyln.client import Plugin

plugin = Plugin()
pending = []


@plugin.async_hook('htlc_accepted')
def hold_pair(request, forward_to, **kwargs):
    pending.append((request, forward_to))
    if len(pending) == 2:
        plugin.log(f"Releasing forwards to {pending[0][1]} and {pending[1][1]}")
        for req, _ in pending:
            req.set_result({'result': 'continue'})
        pending.clear()


plugin.run()
