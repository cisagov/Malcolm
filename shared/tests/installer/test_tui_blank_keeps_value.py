#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""In the text interface, pressing Enter at a setting that accepts a blank value keeps its current
value: clearing it takes a yes ("Clear it") to "You left ... blank."."""

import builtins

import pytest

from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.ui.shared.prompt_utils import prompt_config_item_value
from scripts.malcolm_common import UserInterfaceMode

CRON = "zeekIntelCronExpression"  # text, accepts blank, '0 0 * * *' by default
DATASETS = "logstashNetBoxEnrichedDatasets"  # list, accepts blank, ['default'] by default


@pytest.fixture
def answers(monkeypatch):
    """Scripted answers to input(); records each prompt asked."""
    state = {"queue": [], "prompts": []}

    def answer(prompt=""):
        state["prompts"].append(str(prompt))
        if not state["queue"]:
            raise AssertionError(f"unexpected prompt: {prompt!r}")
        return state["queue"].pop(0)

    monkeypatch.setattr(builtins, "input", answer)
    return state


def _prompt(cfg, key):
    return prompt_config_item_value(
        ui_mode=UserInterfaceMode.InteractionInput, config_item=cfg.get_item(key), malcolm_config=cfg
    )


@pytest.mark.parametrize("key", [CRON, DATASETS])
def test_enter_keeps_the_current_value(answers, key):
    cfg = MalcolmConfig()
    assert cfg.get_value(key)
    answers["queue"] = ["", ""]  # Enter at the prompt, then Enter ("Keep it") at "You left ... blank."

    assert _prompt(cfg, key) is None  # nothing to set
    assert "(press Enter to keep the current value)" in answers["prompts"][0]
    follow_up = answers["prompts"][1]
    assert f"You left {cfg.get_item(key).label} blank." in follow_up
    assert "y (Clear it) / N (Keep it)" in follow_up


@pytest.mark.parametrize("key", [CRON, DATASETS])
def test_clearing_takes_a_yes(answers, key):
    cfg = MalcolmConfig()
    answers["queue"] = ["", "y"]

    assert _prompt(cfg, key) == ""
    cfg.set_value(key, "")
    assert not cfg.get_value(key)


def test_a_blank_setting_isnt_asked_to_clear(answers):
    cfg = MalcolmConfig()
    cfg.set_value(CRON, "")
    answers["queue"] = [""]

    assert _prompt(cfg, CRON) == ""
    assert len(answers["prompts"]) == 1  # no follow-up


def test_typing_a_new_value_sets_it(answers):
    cfg = MalcolmConfig()
    answers["queue"] = ["0 */6 * * *"]

    assert _prompt(cfg, CRON) == "0 */6 * * *"


def test_password_follow_up_says_what_enter_did(answers, monkeypatch):
    import getpass

    cfg = MalcolmConfig()
    cfg.set_value("authEmailPassword", "hunter22")
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": answers["prompts"].append(prompt) or "")
    answers["queue"] = [""]  # Enter ("Keep it") at "You left ... blank."

    assert _prompt(cfg, "authEmailPassword") is None
    assert "(press Enter to keep the current value)" in answers["prompts"][0]
    assert "You left Email Account Password blank. (y (Clear it) / N (Keep it))" in answers["prompts"][1]
