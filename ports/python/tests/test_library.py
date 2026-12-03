"""Where the shared library is loaded from, checked against what docs/python.md
promises: ``SOYOKAZE_LIBRARY`` alone when set; otherwise the bundled copy, and
the repository's builds, newest first, only from a recognised checkout."""

import os
import pathlib

import pytest

from soyokaze.ffi import Library

def installed(root: pathlib.Path) -> pathlib.Path:
    """A package laid out as an installed one: ``<prefix>/lib/pythonX/site-packages/soyokaze``."""
    package = root / "lib" / "python3" / "site-packages" / "soyokaze"
    package.mkdir(parents=True)
    return package

def checkout(root: pathlib.Path) -> pathlib.Path:
    """A package laid out as the repository's own source tree."""
    package = root / "ports" / "python" / "src" / "soyokaze"
    package.mkdir(parents=True)
    (root / "ports" / "python" / "pyproject.toml").write_text("")
    (root / "Cargo.toml").write_text("")
    (root / "include").mkdir()
    (root / "include" / "soyokaze.h").write_text("")
    return package

def test_the_environment_variable_is_the_only_place_looked_at_when_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOYOKAZE_LIBRARY", "/nowhere/libsoyokaze.so")
    assert Library.locate() == ["/nowhere/libsoyokaze.so"]

def test_an_installed_package_is_not_taken_for_a_checkout(tmp_path: pathlib.Path) -> None:
    # A system install under /usr would otherwise reach /usr/target/release.
    package = installed(tmp_path)
    (tmp_path / "target" / "release").mkdir(parents=True)
    (tmp_path / "Cargo.toml").write_text("")
    assert Library.checkout(package) is None

def test_a_package_inside_a_checkout_is_recognised_by_its_layout(tmp_path: pathlib.Path) -> None:
    assert Library.checkout(checkout(tmp_path)) == tmp_path

def test_a_layout_missing_a_marker_is_not_a_checkout(tmp_path: pathlib.Path) -> None:
    package = checkout(tmp_path)
    (tmp_path / "include" / "soyokaze.h").unlink()
    assert Library.checkout(package) is None

def test_the_newest_build_in_a_checkout_is_tried_first(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SOYOKAZE_LIBRARY", raising=False)
    package = checkout(tmp_path)
    name = Library.filename()

    release = tmp_path / "target" / "release" / name
    debug = tmp_path / "target" / "debug" / name
    for build in (release, debug):
        build.parent.mkdir(parents=True)
        build.write_bytes(b"")
    os.utime(release, (1_000_000, 1_000_000))
    os.utime(debug, (2_000_000, 2_000_000))

    monkeypatch.setattr("soyokaze.ffi.__file__", str(package / "ffi.py"))
    assert Library.locate() == [str(debug.resolve()), str(release.resolve())]

def test_an_installed_package_looks_only_beside_itself(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SOYOKAZE_LIBRARY", raising=False)
    package = installed(tmp_path)
    bundled = package / Library.filename()
    bundled.write_bytes(b"")
    stray = tmp_path / "target" / "release" / Library.filename()
    stray.parent.mkdir(parents=True)
    stray.write_bytes(b"")

    monkeypatch.setattr("soyokaze.ffi.__file__", str(package / "ffi.py"))
    assert Library.locate() == [str(bundled.resolve())]
