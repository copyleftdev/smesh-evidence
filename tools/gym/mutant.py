"""Planted-defect switch for failing controls. Only tests and gym_check --mutant set it."""
ACTIVE = set()


def on(name):
    return name in ACTIVE
