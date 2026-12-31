#!/usr/bin/env python3
"""Fail selected channel lookups during pay and record their filters."""
from pyln.client import Plugin

plugin = Plugin()
plugin.remaining = 0
plugin.lookups = []


@plugin.method("fail_pay_lookups")
def fail_pay_lookups(plugin, count):
    plugin.remaining = count
    plugin.lookups = []
    return {}


@plugin.method("pay_lookups")
def pay_lookups(plugin):
    return {'lookups': plugin.lookups}


@plugin.hook("rpc_command")
def on_rpc_command(plugin, rpc_command, **kwargs):
    # Only pay's asynchronous lookups, leaving the initial asset check alone.
    if '/pay:listpeerchannels#' in str(rpc_command['id']):
        plugin.lookups.append(rpc_command['params'])
        if plugin.remaining:
            plugin.remaining -= 1
            return {'return': {'error': {'code': -1, 'message': 'Channel lookup failed'}}}
    return {'result': 'continue'}


plugin.run()
