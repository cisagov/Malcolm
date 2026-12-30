#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Dialogs shown before the main window (the root is still hidden) must actually appear: a window
transient for a hidden parent inherits its hidden state, which left the GUI waiting forever on
an invisible "Found Malcolm tarball..." question."""

import pytest

from gui_requirements import require_gui

require_gui()

import customtkinter  # noqa: E402


def _descendants(widget):
    for child in widget.winfo_children():
        yield child
        yield from _descendants(child)


def _answer_when_shown(root, button_text, seen, delay_ms=300):
    def answer():
        dialogs = [w for w in root.winfo_children() if isinstance(w, customtkinter.CTkToplevel)]
        seen.append(bool(dialogs) and bool(dialogs[-1].winfo_viewable()))
        for widget in _descendants(dialogs[-1]) if dialogs else ():
            if isinstance(widget, customtkinter.CTkButton) and widget.cget("text") == button_text:
                widget.invoke()
                return
        for dialog in dialogs:  # don't leave the test waiting
            dialog.destroy()

    root.after(delay_ms, answer)


def test_yes_no_question_shows_while_the_root_is_hidden(root):
    from scripts.installer.ui.gui.components.dialog import show_confirmation_dialog

    assert not root.winfo_viewable()
    seen = []
    _answer_when_shown(root, "Yes", seen)
    assert show_confirmation_dialog(root, "Found Malcolm tarball. Use this file?", ok_text="Yes", cancel_text="No")
    assert seen == [True]


def test_text_prompt_shows_while_the_root_is_hidden(root, monkeypatch):
    from scripts.installer.ui.gui.gui_installer_ui import GUIInstallerUI

    ui = GUIInstallerUI()
    monkeypatch.setattr(ui, "_root", root)
    seen = []
    _answer_when_shown(root, "OK", seen)
    assert ui.ask_string("Enter installation path for Malcolm", "/home/vagrant/Malcolm") == "/home/vagrant/Malcolm"
    assert seen == [True]


def _close_when_shown(root, seen, delay_ms=300):
    """Close the dialog the way its window's close button does."""

    def close():
        dialogs = [w for w in root.winfo_children() if isinstance(w, customtkinter.CTkToplevel)]
        seen.append(bool(dialogs))
        if dialogs:
            handler = root.tk.call("wm", "protocol", dialogs[-1]._w, "WM_DELETE_WINDOW")
            if handler:
                root.tk.eval(handler)  # what the window manager's close button runs
            else:
                dialogs[-1].destroy()

    root.after(delay_ms, close)


@pytest.mark.parametrize("button", ["Cancel", "close"])
def test_cancelling_a_text_prompt_cancels(root, monkeypatch, button):
    from scripts.installer.ui.gui.gui_installer_ui import GUIInstallerUI
    from scripts.malcolm_common import DialogCanceledException

    ui = GUIInstallerUI()
    monkeypatch.setattr(ui, "_root", root)
    seen = []
    if button == "Cancel":
        _answer_when_shown(root, "Cancel", seen)
    else:
        _close_when_shown(root, seen)
    with pytest.raises(DialogCanceledException):
        ui.ask_string("Enter installation path for Malcolm", "/home/vagrant/Malcolm")
    assert seen == [True]


def test_closing_a_yes_no_question_cancels_but_no_is_an_answer(root, monkeypatch):
    from scripts.installer.ui.gui.gui_installer_ui import GUIInstallerUI
    from scripts.malcolm_common import DialogCanceledException

    ui = GUIInstallerUI()
    monkeypatch.setattr(ui, "_root", root)
    seen = []
    _answer_when_shown(root, "No", seen)
    assert ui.ask_yes_no("Found Malcolm tarball. Use this file?") is False
    _close_when_shown(root, seen)
    with pytest.raises(DialogCanceledException):
        ui.ask_yes_no("Found Malcolm tarball. Use this file?")
    assert seen == [True, True]


def test_warning_dialog_shows_and_closes(root, monkeypatch):
    from scripts.installer.ui.gui.gui_installer_ui import GUIInstallerUI

    ui = GUIInstallerUI()
    monkeypatch.setattr(ui, "_root", root)
    seen, titles = [], []

    def check_title():
        dialogs = [w for w in root.winfo_children() if isinstance(w, customtkinter.CTkToplevel)]
        titles.extend(d.title() for d in dialogs)

    root.after(250, check_title)
    _answer_when_shown(root, "OK", seen)
    ui.display_warning("This host has about 4 GiB of RAM. " * 8)  # long text wraps instead of clipping
    assert seen == [True]
    assert titles == ["Warning"]


def test_installation_folder_dialog(root, monkeypatch, tmp_path):
    from scripts.installer.ui.gui.gui_installer_ui import GUIInstallerUI

    ui = GUIInstallerUI()
    monkeypatch.setattr(ui, "_root", root)
    states = []

    def check_then_ok():
        dialogs = [w for w in root.winfo_children() if isinstance(w, customtkinter.CTkToplevel)]
        entry = next(w for w in _descendants(dialogs[-1]) if isinstance(w, customtkinter.CTkEntry))
        ok = next(w for w in _descendants(dialogs[-1]) if isinstance(w, customtkinter.CTkButton) and w.cget("text") == "OK")
        entry.delete(0, "end")
        entry.insert(0, str(tmp_path))  # exists: not allowed
        root.update_idletasks()
        states.append(ok.cget("state"))
        entry.delete(0, "end")
        entry.insert(0, str(tmp_path / "malcolm"))  # new: fine
        root.update_idletasks()
        states.append(ok.cget("state"))
        ok.invoke()

    root.after(300, check_then_ok)
    assert ui.ask_new_directory("Enter installation path for Malcolm", "/nonexistent/malcolm") == str(tmp_path / "malcolm")
    assert states == ["disabled", "normal"]
