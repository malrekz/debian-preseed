"""Executable and argument construction for managed applications."""

from __future__ import annotations

import os
from urllib.parse import urlsplit

from .profiles import APPS
from .runtime import fail, validate_absolute_path

def resolved_executable(app_name: str, mode: str) -> str:
    app = APPS[app_name]
    if mode == "pure-privacy":
        executable = app.get("privacy_exec", app["exec"])
        candidates = app.get("privacy_exec_candidates", app.get("exec_candidates", ()))
    else:
        executable = app["exec"]
        candidates = app.get("exec_candidates", ())
    for candidate in candidates:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return executable


def validate_required_runtime_files(app_name: str) -> None:
    for runtime_file in APPS[app_name].get("required_runtime_files", ()):
        validate_absolute_path(f"{app_name} runtime file", runtime_file)
        if not os.path.isfile(runtime_file) or not os.access(runtime_file, os.R_OK):
            fail(f"{app_name} runtime file is missing or unreadable: {runtime_file}")



def build_argv(app_name: str, mode: str, extra_args: list[str]) -> list[str]:
    app = APPS[app_name]
    extra_args = normalize_managed_arguments(app_name, extra_args)
    validate_managed_arguments(mode, extra_args, app_name=app_name)
    argv = [resolved_executable(app_name, mode)]
    if mode == "intel":
        argv.extend(app.get("intel_args", app["args"]))
    elif mode == "nvidia":
        argv.extend(app.get("nvidia_args", app["args"]))
    else:
        argv.extend(app["args"])
    argv.extend(extra_args)
    return argv


def normalize_managed_arguments(app_name: str, extra_args: list[str]) -> list[str]:
    if app_name in {"discord", "zoom"}:
        fail("retired managed application")
    return list(extra_args)


def validate_managed_arguments(mode: str, extra_args: list[str], *, app_name: str | None = None) -> None:
    if app_name == "tor-browser":
        if len(extra_args) > 1:
            fail("Tor Browser accepts at most one web URI")
        for argument in extra_args:
            try:
                uri = urlsplit(argument)
                accepted = uri.scheme in {"http", "https"} and uri.hostname and uri.username is None and uri.password is None
            except ValueError:
                accepted = False
            if not accepted or len(argument) > 8192 or any(ord(c) < 32 or ord(c) == 127 for c in argument):
                fail("Tor Browser accepts only HTTP or HTTPS web/onion URIs")
        return
    if app_name in {"discord", "zoom"}:
        fail("retired managed application")
    hardware_tokens = (
        "angle",
        "gpu",
        "vaapi",
        "vulkan",
        "zero-copy",
    )
    sandbox_weakening_arguments = {
        "--disable-gpu-sandbox",
        "--disable-namespace-sandbox",
        "--disable-sandbox",
        "--disable-seccomp-filter-sandbox",
        "--disable-setuid-sandbox",
        "--no-sandbox",
        "--no-zygote",
        "--in-process-gpu",
        "--single-process",
    }
    operands = False
    renderer_value_options = {
        "--use-angle", "--use-gl", "--use-vulkan", "--enable-features",
        "--disable-features", "--use-skia-renderer", "--skia-graphite-backend",
    }
    for argument in extra_args:
        if argument == "--":
            operands = True
            continue
        if operands or not argument.startswith("-"):
            continue
        normalized = argument.lower()
        # Chromium accepts both '-' and '--' switches. A boolean switch remains
        # present with '=false' or any other value; match its name, not its value.
        if normalized.startswith("-") and not normalized.startswith("--"):
            normalized = "-" + normalized
        option, separator, _value = normalized.partition("=")
        renderer_argument = option + ("=" + _value if option in renderer_value_options else "")
        if option in sandbox_weakening_arguments:
            fail(f"managed launchers forbid sandbox-disabling arguments: {argument}")
        if option in {
            "--ozone-platform", "--ozone-platform-hint", "--use-angle", "--use-gl",
            "--enable-features", "--disable-features",
        } and not separator:
            fail(f"managed platform switches require an explicit =value: {argument}")
        if normalized.startswith("--ozone-platform=") and normalized != "--ozone-platform=wayland":
            fail(f"refusing non-Wayland Ozone platform override: {argument}")
        if (
            normalized.startswith("--ozone-platform-hint=")
            and normalized != "--ozone-platform-hint=wayland"
        ):
            fail(f"refusing non-Wayland Ozone platform hint: {argument}")
        if normalized.startswith("--disable-features=") and "useozoneplatform" in normalized:
            fail(f"refusing argument that disables the managed Wayland platform: {argument}")
        if "vulkan" in renderer_argument:
            fail(f"managed Wayland launchers forbid Vulkan arguments: {argument}")
        if "graphite" in renderer_argument:
            fail(f"managed Wayland launchers forbid Skia Graphite arguments: {argument}")
        if mode == "launch" and normalized.startswith("--") and any(
            token in renderer_argument for token in hardware_tokens
        ):
            fail(f"normal launch accepts Wayland flags only, not GPU overrides: {argument}")
        if mode in {"intel", "nvidia"}:
            expected_angle = "gles" if mode == "nvidia" else "gl"
            if normalized.startswith("--use-angle=") and normalized != "--use-angle=" + expected_angle:
                fail(f"refusing ANGLE override outside the managed OpenGL path: {argument}")
            if normalized.startswith("--use-gl=") and normalized != "--use-gl=angle":
                fail(f"refusing GL override outside the managed ANGLE path: {argument}")
            if option in {
                "--disable-gpu",
                "--disable-gpu-compositing",
                "--disable-gpu-rasterization",
            }:
                fail(f"refusing argument that disables managed hardware acceleration: {argument}")
        if mode == "pure-privacy":
            if normalized.startswith("--use-angle=") and normalized != "--use-angle=gl":
                fail(f"refusing ANGLE override outside the privacy OpenGL path: {argument}")
            if normalized.startswith("--use-gl=") and normalized != "--use-gl=angle":
                fail(f"refusing GL override outside the privacy ANGLE path: {argument}")
