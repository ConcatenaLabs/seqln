#!/usr/bin/env python3
"""Hold the `pay` plugin between a failed part and its next attempt.

When a part fails with a `channel_update` in the error, `pay` hands that to
`addgossip` before it decides how to retry.  We hold that call until
`release_retry` is called, for `test_listpays_pay_retrying`.
"""
from pyln.client import Plugin

plugin = Plugin()
plugin.held = None
plugin.hold_method = 'addgossip'
plugin.skip_count = 0


@plugin.async_hook("rpc_command")
def on_rpc_command(plugin, rpc_command, request, **kwargs):
    if rpc_command['method'] == plugin.hold_method:
        if plugin.skip_count > 0:
            plugin.skip_count -= 1
            request.set_result({'result': 'continue'})
        else:
            plugin.held = request
    else:
        request.set_result({'result': 'continue'})


@plugin.method("hold_method")
def hold_method(plugin, method, skip=0):
    plugin.hold_method = method
    plugin.skip_count = skip
    return {}


@plugin.method("retry_held")
def retry_held(plugin):
    return {'held': plugin.held is not None}


@plugin.method("release_retry")
def release_retry(plugin):
    plugin.held.set_result({'result': 'continue'})
    plugin.held = None
    return {}


plugin.run()
