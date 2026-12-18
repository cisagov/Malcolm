#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""The final summary's three answers (proceed, back to the settings, cancel) in the TUI and DUI,
and the configuration step install.py repeats when the user goes back."""

import builtins

import pytest

from scripts.installer.configs.constants.enums import BACK_TO_SETTINGS_LABEL, SummaryChoice
from scripts.installer.core.install_context import InstallContext
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.malcolm_common import DialogBackException, UserInterfaceMode, YesOrNo


def test_from_result():
    assert SummaryChoice.from_result(SummaryChoice.BACK) is SummaryChoice.BACK
    assert SummaryChoice.from_result(True) is SummaryChoice.PROCEED
    assert SummaryChoice.from_result(False) is SummaryChoice.CANCEL
    assert SummaryChoice.from_result(None) is SummaryChoice.CANCEL


def test_text_prompt_offers_back_when_there_is_one(monkeypatch):
    prompts = []
    monkeypatch.setattr(builtins, "input", lambda prompt: prompts.append(prompt) or "b")
    with pytest.raises(DialogBackException):
        YesOrNo("Proceed?", default=False, uiMode=UserInterfaceMode.InteractionInput, extraLabel=BACK_TO_SETTINGS_LABEL)
    assert prompts[0].endswith(f"(y / N / b ({BACK_TO_SETTINGS_LABEL})): ")


def test_text_prompt_without_back_is_unchanged(monkeypatch):
    prompts = []
    monkeypatch.setattr(builtins, "input", lambda prompt: prompts.append(prompt) or "y")
    assert YesOrNo("Proceed?", default=False, uiMode=UserInterfaceMode.InteractionInput) is True
    assert prompts[0].endswith("(y / N): ")


def _ui(kind):
    if kind == "tui":
        from scripts.installer.ui.tui import tui_installer_ui as module

        return module, module.TUIInstallerUI()
    from scripts.installer.ui.dui import dui_installer_ui as module

    return module, module.DialogInstallerUI()


@pytest.mark.parametrize("kind", ["tui", "dui"])
@pytest.mark.parametrize(
    "answer, confirm_discard, expected",
    [
        ("back", None, SummaryChoice.BACK),
        (True, None, SummaryChoice.PROCEED),
        (False, True, SummaryChoice.CANCEL),
    ],
)
def test_summary_answers(monkeypatch, kind, answer, confirm_discard, expected):
    try:
        module, ui = _ui(kind)
    except Exception as e:  # e.g., python-dialog missing for the DUI
        pytest.skip(f"{kind} unavailable: {e}")
    monkeypatch.setattr(module, "ClearScreen", lambda *a, **k: None, raising=False)
    monkeypatch.setattr(builtins, "print", lambda *a, **k: None)

    def summary_prompt(question, **kwargs):
        assert kwargs.get("extraLabel") == BACK_TO_SETTINGS_LABEL
        if answer == "back":
            raise DialogBackException(question)
        return answer

    monkeypatch.setattr(module, "InstallerYesOrNo", summary_prompt)
    monkeypatch.setattr(ui, "ask_yes_no", lambda *a, **k: confirm_discard)
    context = InstallContext()
    context.config_only = True
    choice = ui.show_final_configuration_summary(MalcolmConfig(), "/tmp/config", context)
    assert choice is expected


class _FakeUI:
    """Answers the configuration menu from a script: True (saved) or False (cancelled)."""

    def __init__(self, menu_answers, fix_now=True):
        self.menu_answers = list(menu_answers)
        self.fix_now = fix_now
        self.menu_runs = 0

    def run_configuration_menu(self, *args, **kwargs):
        self.menu_runs += 1
        return self.menu_answers.pop(0)

    def ask_yes_no(self, *args, **kwargs):
        return self.fix_now


def test_interactive_configuration_returns_once_settings_are_complete(monkeypatch):
    import scripts.install as install

    monkeypatch.setattr(install, "validate_required", lambda cfg: [])
    ui = _FakeUI([True])
    assert install.run_interactive_configuration(ui, MalcolmConfig(), InstallContext(), False) is True
    assert ui.menu_runs == 1


def test_interactive_configuration_reopens_the_menu_for_missing_settings(monkeypatch):
    import scripts.install as install

    results = [["missing"], []]
    monkeypatch.setattr(install, "validate_required", lambda cfg: results.pop(0))
    monkeypatch.setattr(install, "format_validation_summary", lambda issues: "missing settings")
    ui = _FakeUI([True, True])
    assert install.run_interactive_configuration(ui, MalcolmConfig(), InstallContext(), False) is True
    assert ui.menu_runs == 2


def test_interactive_configuration_cancelled(monkeypatch):
    import scripts.install as install

    ui = _FakeUI([False])
    assert install.run_interactive_configuration(ui, MalcolmConfig(), InstallContext(), False) is False


def test_artifact_prompts_pass_a_cancel_through():
    from scripts.installer.utils import artifact_utils
    from scripts.malcolm_common import DialogCanceledException

    class Cancels:
        def ask_yes_no(self, *a, **k):
            raise DialogCanceledException("closed")

        def ask_string(self, *a, **k):
            raise DialogCanceledException("closed")

    with pytest.raises(DialogCanceledException):
        artifact_utils._ask_yes_no(Cancels(), "Use this file?", True)
    with pytest.raises(DialogCanceledException):
        artifact_utils._ask_string(Cancels(), "Install path", "/x")


@pytest.mark.parametrize(
    "mode, shown",
    [("MODE_TUI", True), ("MODE_DUI", True), ("MODE_GUI", True), ("MODE_SILENT", False)],
)
def test_low_memory_warning_reaches_every_interactive_ui(monkeypatch, mode, shown):
    import scripts.install as install
    from scripts.malcolm_constants import PresentationMode

    monkeypatch.setattr(install, "host_memory_check_applies", lambda *a: True)
    monkeypatch.setattr(install, "low_memory_warning", lambda *a: "This host has about 4 GiB of RAM.")

    class UI:
        warnings = []

        def display_warning(self, message):
            self.warnings.append(message)

    ui = UI()
    assert install.show_host_memory_warning(MalcolmConfig(), ui, getattr(PresentationMode, mode)) is True
    assert ui.warnings == (["This host has about 4 GiB of RAM."] if shown else [])
