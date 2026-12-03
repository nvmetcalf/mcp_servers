"""The one accessor that owns where this project puts its files.

Restored 2026-11-28. This module had been deleted along with the gate scripts that
imported it, and its absence is the reason generated output used to scatter: a
hand-spelled os.path.abspath("name") resolves against the **process CWD**, not the
project, so a script launched from anywhere but the root writes next to whoever
launched it. Launched from the root, as it always is, it litters the root -- which
is precisely the confusion between project files and disposable output that
clinerules.txt section 4A exists to prevent.

Two rules follow from this file and nothing else:

  * The project root is derived from __file__, never from the CWD.
  * Nothing disposable is written outside scratch_dir() and its children.

Layout only. No policy, no knowledge of what the files contain, and no side effects
at import: creating directories happens in ensure(), because importing this module
from a read-only check must not be able to mutate the tree.
"""

import os

_ROOT = os.path.dirname(os.path.abspath(__file__))


def repo() -> str:
    """Absolute path of the project root, derived from this file."""
    return _ROOT


def join(*parts) -> str:
    """Join onto the root with slash-free components.

    Callers must not pass a component containing a backslash escape. A non-raw
    "_scratch\\rce_proof.txt" embeds a carriage return, and NTFS strips control
    characters from file names instead of failing the create: the write succeeds,
    into the parent directory, with the character removed. That is how a probe
    sentinel once escaped _scratch/ and surfaced in the root as
    _scratchce_proof.txt. Components here are joined, never interpolated, so the
    mistake has nowhere to happen.
    """
    return os.path.join(_ROOT, *parts)


def scratch_dir() -> str:
    """The only directory a cleanup may delete without asking."""
    return join("_scratch")


def smoke_dir() -> str:
    """Scratch subdirectory for smoke-run output and its fixtures."""
    return join("_scratch", "smoke")


def figures_dir() -> str:
    """Scratch subdirectory for rendered crops and generated textures."""
    return join("_scratch", "figures")


def report_path(name: str) -> str:
    """Path of a generated report, always inside _scratch/.

    `name` is a bare file name. A separator in it is refused rather than honoured,
    so a gate cannot accidentally write outside the scratch boundary.
    """
    if os.sep in name or (os.altsep and os.altsep in name):
        raise ValueError("report_path takes a bare file name, got %r" % name)
    return os.path.join(scratch_dir(), name)


def registry_path() -> str:
    return join("master_tool_registry.json")


def settings_path() -> str:
    return join("cline_mcp_settings.json")


def setup_doc_path() -> str:
    return join("mcp_setup.txt")


def rules_path() -> str:
    return join("clinerules.txt")


def skills_root() -> str:
    return join(".cline", "skills")


def ensure(*dirs) -> None:
    """Create scratch directories. Explicit, because import must not write."""
    for d in dirs or (scratch_dir(),):
        if not os.path.isdir(d):
            os.makedirs(d)


if __name__ == "__main__":
    # Printing the layout is how a gate's report line stays checkable, and how a
    # human confirms the root resolved to this checkout and not to a CWD.
    for label, value in (("repo", repo()), ("scratch", scratch_dir()),
                         ("smoke", smoke_dir()), ("registry", registry_path()),
                         ("settings", settings_path())):
        print("%-9s %s" % (label, value))
