#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""--gui checks every library the GUI imports before starting, and names whatever's missing."""

import builtins
import importlib.util

import pytest

import scripts.install as install


@pytest.fixture
def libraries(monkeypatch):
    """Pretend the named modules are or aren't importable: set state["missing"] to a set of names."""
    state = {"missing": set()}
    real_find_spec, real_import, real_import_module = importlib.util.find_spec, builtins.__import__, importlib.import_module

    def find_spec(name, *args, **kwargs):
        if name in state["missing"]:
            return None
        return object()  # present

    def fake_import(name, *args, **kwargs):
        if name in state["missing"]:
            raise ModuleNotFoundError(f"No module named '_{name}'")
        if name == "tkinter":
            return object()
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(importlib.util, "find_spec", find_spec)
    monkeypatch.setattr(builtins, "__import__", fake_import)
    monkeypatch.setattr(importlib, "import_module", lambda name, *a, **k: None)
    return state


def test_everything_present(libraries):
    assert install.gui_library_problem() is None


def test_missing_pillow_says_how_to_install_the_requirements(libraries):
    libraries["missing"] = {"PIL"}
    problem = install.gui_library_problem()
    assert "Pillow is not installed" in problem
    assert "-m pip install -r" in problem and problem.rstrip().endswith("requirements-gui.txt")


def test_missing_tkinter_and_customtkinter_are_both_named(libraries):
    libraries["missing"] = {"tkinter", "customtkinter"}
    problem = install.gui_library_problem()
    assert "tkinter can't be imported" in problem
    assert "customtkinter is not installed" in problem


def test_missing_imagetk(libraries):
    libraries["missing"] = {"PIL.ImageTk"}
    assert "ImageTk" in install.gui_library_problem()
