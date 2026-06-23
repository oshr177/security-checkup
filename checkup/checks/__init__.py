"""Individual security checks.

Each module here exposes a `check(domain)` function that returns a list of
`Finding`s. To add a new check, create a new module with that function and add
it to the list in `checkup/engine.py`.
"""
