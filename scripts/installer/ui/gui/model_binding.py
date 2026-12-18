#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""Model observers that last only as long as the widget they update.

The main window rebuilds its tabs (validation re-entry, switching the run profile), which destroys
the old widgets but would leave their observers registered. MalcolmConfig raises when an observer
fails, so one stale observer touching a destroyed widget would make the next set_value of that key
fail. These wrappers drop themselves the first time they fire after their widget is gone.
"""

from typing import Any, Callable, Optional


def widget_alive(widget: Any) -> bool:
    try:
        return bool(widget.winfo_exists())
    except Exception:
        return False


def _bind(store, key: str, widget, callback: Callable[[Any], None], register_name: str, unregister_name: str):
    register = getattr(store, register_name, None)
    if register is None:
        return None
    unregister = getattr(store, unregister_name, None)

    def while_alive(value):
        if not widget_alive(widget):
            if unregister is not None:
                unregister(key, while_alive)
            return
        callback(value)

    register(key, while_alive)
    return while_alive


def observe_while_alive(store, key: str, widget, callback: Callable[[Any], None]) -> Optional[Callable]:
    """store.observe(key, callback), until widget is destroyed. Returns the registered wrapper (None if store can't observe)."""
    return _bind(store, key, widget, callback, "observe", "unobserve")


def observe_visibility_while_alive(store, key: str, widget, callback: Callable[[bool], None]) -> Optional[Callable]:
    """store.observe_visibility(key, callback), until widget is destroyed."""
    return _bind(store, key, widget, callback, "observe_visibility", "unobserve_visibility")
