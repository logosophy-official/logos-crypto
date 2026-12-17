import sys

import pytest


@pytest.fixture(autouse=True)
def clean_argv(monkeypatch):
    monkeypatch.setattr(sys, 'argv', ['logos'])
