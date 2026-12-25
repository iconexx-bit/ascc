"""Probe for the code scanning merge rule. Never merged."""


def test_probe() -> None:
    items = [1]
    assert items.pop() == 1
