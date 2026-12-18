#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Ctrl+C in the GUI installer's terminal ends it.

Tkinter catches a KeyboardInterrupt raised while one of the installer's callbacks is running,
prints it as an "Exception in Tkinter callback" and keeps going, so the GUI's root handles SIGINT
with SystemExit instead (the one exception Tkinter lets through), and runs a little Python
periodically so the signal is acted on while Tk would otherwise sit waiting for an event. These
tests use a stand-in for the root, so they run without Tk.
"""

import signal
import threading

import pytest

from scripts.installer.ui.gui import tk_root


class FakeRoot:
    def __init__(self):
        self.scheduled = []

    def after(self, ms, func, *args):
        self.scheduled.append((ms, func, args))


@pytest.fixture
def restore_sigint():
    previous = signal.getsignal(signal.SIGINT)
    yield
    signal.signal(signal.SIGINT, previous)


def test_ctrl_c_exits_through_tkinter(restore_sigint):
    with pytest.raises(SystemExit) as exit_info:
        tk_root._cancel_on_interrupt(signal.SIGINT, None)
    assert exit_info.value.code == 1
    # Tkinter re-raises SystemExit from a callback; it swallows KeyboardInterrupt
    assert not issubclass(SystemExit, Exception)


def test_the_root_handles_sigint_and_keeps_checking(restore_sigint):
    root = FakeRoot()
    tk_root.end_on_interrupt(root)
    assert signal.getsignal(signal.SIGINT) is tk_root._cancel_on_interrupt

    # the check reschedules itself
    (ms, func, args), = root.scheduled
    assert ms == tk_root._INTERRUPT_CHECK_MS
    func(*args)
    assert len(root.scheduled) == 2


def test_nothing_is_set_up_off_the_main_thread(restore_sigint):
    root = FakeRoot()
    before = signal.getsignal(signal.SIGINT)
    worker = threading.Thread(target=tk_root.end_on_interrupt, args=(root,))
    worker.start()
    worker.join()
    assert signal.getsignal(signal.SIGINT) is before
    assert not root.scheduled


def test_a_real_sigint_raises_system_exit(restore_sigint):
    tk_root.end_on_interrupt(FakeRoot())
    with pytest.raises(SystemExit):
        signal.raise_signal(signal.SIGINT)
