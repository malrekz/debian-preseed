"""Browser launch profiles for the managed Labwc application launcher."""

from __future__ import annotations

from .runtime import ANGLE_GL_ARGS, NVIDIA_ANGLE_GL_ARGS, NVIDIA_VIDEO_ARGS, wayland_ozone_args

EDGE_ON_DEVICE_MODEL_DISABLE_FEATURE = "OptimizationGuideModelExecution"


BROWSER_PROFILES = {
    "chromium": {
        "force_gpu_rasterization": True,
        "privacy_disable_features": (),
        "launch_disable_features": ("WaylandWpColorManagerV1",),
        "intel_features": (
            "UseOzonePlatform",
            "AcceleratedVideoDecoder",
            "AcceleratedVideoDecodeLinuxGL",
            "AcceleratedVideoEncoder",
        ),
        "intel_disable_features": (
            "WaylandWpColorManagerV1",
        ),
        "intel_extra_args": ("--enable-zero-copy",),
        "nvidia_features": ("UseOzonePlatform",),
        "nvidia_disable_features": (
            "WaylandWpColorManagerV1",
        ),
        "nvidia_extra_args": NVIDIA_VIDEO_ARGS,
    },
    "microsoft-edge": {
        "force_gpu_rasterization": True,
        "privacy_disable_features": (EDGE_ON_DEVICE_MODEL_DISABLE_FEATURE,),
        "launch_disable_features": (EDGE_ON_DEVICE_MODEL_DISABLE_FEATURE,),
        "intel_features": (
            "UseOzonePlatform",
            "AcceleratedVideoDecoder",
            "AcceleratedVideoDecodeLinuxGL",
            "AcceleratedVideoEncoder",
        ),
        "intel_disable_features": (
            EDGE_ON_DEVICE_MODEL_DISABLE_FEATURE,
        ),
        "intel_extra_args": (),
        "nvidia_features": ("UseOzonePlatform",),
        "nvidia_disable_features": (
            EDGE_ON_DEVICE_MODEL_DISABLE_FEATURE,
        ),
        "nvidia_extra_args": NVIDIA_VIDEO_ARGS,
    },
    "vivaldi": {
        "force_gpu_rasterization": False,
        "privacy_disable_features": (),
        "launch_disable_features": (),
        "intel_features": (
            "UseOzonePlatform",
            "AcceleratedVideoDecoder",
            "AcceleratedVideoDecodeLinuxGL",
        ),
        "intel_disable_features": (),
        "intel_extra_args": (),
        "nvidia_features": ("UseOzonePlatform",),
        "nvidia_disable_features": (),
        # Keep Chromium's driver workarounds and blocklist decisions. PRIME
        # selects the GPU; it does not establish that every accelerated path
        # is safe on that driver.
        "nvidia_extra_args": NVIDIA_VIDEO_ARGS,
    },
}


def browser_args(app_name: str, mode: str) -> list[str]:
    profile = BROWSER_PROFILES[app_name]
    # Keep Chromium's Linux initialization order: ANGLE must load the native
    # EGL/GL driver before the GPU sandbox restricts library access. Forcing
    # --gpu-sandbox-start-early makes Vivaldi fail to dlopen libEGL.so.1.
    # Chromium still installs its GPU sandbox after driver initialization.
    if mode == "launch":
        return [
            *wayland_ozone_args(
                disable_features=profile["launch_disable_features"],
            ),
            *(NVIDIA_ANGLE_GL_ARGS if mode == "nvidia" else ANGLE_GL_ARGS),
        ]

    features = profile[f"{mode}_features"]
    disabled_features = profile[f"{mode}_disable_features"]
    return [
        *wayland_ozone_args(
            enable_features=features,
            disable_features=disabled_features,
        ),
        *(() if not profile["force_gpu_rasterization"] else (
            "--ignore-gpu-blocklist", "--enable-gpu-rasterization",
        )),
        *(NVIDIA_ANGLE_GL_ARGS if mode == "nvidia" else ANGLE_GL_ARGS),
        *profile[f"{mode}_extra_args"],
    ]
