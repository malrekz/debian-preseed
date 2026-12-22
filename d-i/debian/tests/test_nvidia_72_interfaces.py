"""Static contract checks for the split Pika NVIDIA 580 Wayland set."""
from __future__ import annotations

from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / "tools"))
_isolation_sys.path.insert(0, "/workspace/repository/tools")
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

from payload_fixture import read_text as payload_read_text
import unittest

SEED = _IsolationPath(__file__).resolve().parents[1]


class Nvidia580VendorSourceTests(unittest.TestCase):
    def test_split_wayland_packages_are_selected_without_meta_or_xorg(self):
        for suite in ("forky", "trixie"):
            text = payload_read_text(SEED.parent / suite / "classes/class-select/optional/nvidia-legacy.cfg")
            self.assertIn("nvidia-alternative-580", text)
            self.assertIn("nvidia-kernel-dkms-580", text)
            self.assertIn("nvidia-kernel-source-580", text)
            self.assertIn("nvidia-egl-icd-580", text)
            self.assertIn("libnvidia-glvkspirv-580", text)
            self.assertIn("libcuda1-580", text)
            self.assertIn("libnvidia-ml1-580", text)
            self.assertNotIn("d-i pkgsel/include string firmware-misc-nonfree", text)
            self.assertNotIn("nvidia-driver-580 nvidia-kernel", text)
            self.assertNotIn("nvidia-driver-bin-580", text)
            self.assertNotIn("xserver-xorg-video-nvidia-580", text)
            self.assertNotIn("libglx-nvidia0-580", text)
            self.assertNotIn("libnvidia-glcore-580", text)
            self.assertNotIn("nvidia-vulkan-icd-580", text)
            self.assertNotIn("nvidia-dkms-580", text)
            self.assertNotIn("nvidia-persistenced-580", text)
            self.assertNotIn("nvidia-powerd-580", text)

            preference = payload_read_text(
                SEED.parent / suite / "hooks/target/etc/apt/desktop/preferences.d/optional/nvidia-legacy.pref"
            )
            self.assertIn("Package: nvidia-alternative-580:any", preference)
            self.assertIn("Pin: version *580.196.07-101pika2", preference)
            self.assertIn("Package: libnvidia-egl-wayland1:any", preference)
            self.assertIn("Pin: version 1:1.1.24-101pika1", preference)
            self.assertNotIn("libmesa-stable:any", preference)
            self.assertNotIn("Pin: version 26.3.1-101pika1", preference)
            self.assertIn("libgbm1 >= 26.2.5", preference)
            desktop_mesa = payload_read_text(
                SEED.parent / suite / "hooks/target/etc/apt/desktop/preferences.d/24-pika-graphics.pref"
            )
            self.assertIn("Package: libgbm-dev:any libgbm1:any libgl1-mesa-dri:any libegl-mesa0:any "
                          "libglx-mesa0:any mesa-libgallium:any", desktop_mesa)
            self.assertIn("Pin: release o=Debian,n=forky\nPin-Priority: 1001", desktop_mesa)
            self.assertIn("Pin: version 26.2.8-1\nPin-Priority: -1", desktop_mesa)
            if suite == "forky":
                self.assertIn("mesa-vulkan-drivers:any", desktop_mesa)
                self.assertIn("https://ppa.pika-os.com/ pika cockatiel", text)
                self.assertNotIn("https://ppa.pika-os.com/ pika nest", text)
            else:
                self.assertNotIn("mesa-vulkan-drivers", desktop_mesa)
            self.assertIn("Package: libmesa-stable:any\nPin: version *\nPin-Priority: -1", desktop_mesa)
            self.assertIn("Package: libdrm-common libdrm2 libdrm-intel1 mesa-utils", desktop_mesa)
            self.assertNotIn("libdrm-radeon1 mesa-utils", desktop_mesa)
            self.assertNotIn("libdrm-nouveau2 libdrm-radeon1", desktop_mesa)
            self.assertNotIn("libdrm-amdgpu1 libdrm-intel1", desktop_mesa)
            self.assertIn("mesa-va-drivers:any mesa-vdpau-drivers:any mesa-drm-shim:any", desktop_mesa)
            for family in ("desktop", "server"):
                pika_pref = payload_read_text(
                    SEED.parent / suite / f"hooks/target/etc/apt/{family}/preferences.d/pikaos.pref"
                )
                self.assertIn("Package: libmesa-stable:any\nPin: version *\nPin-Priority: -1", pika_pref)
            self.assertNotIn(" mesa-libgallium libmesa-stable ", text)
            # Server legacy policy matches desktop's coherent Debian Forky Mesa
            # closure (no stale Pika Mesa point-release pins or libmesa-stable).
            server_mesa = payload_read_text(
                SEED.parent / suite / "hooks/target/etc/apt/server/preferences.d/optional/nvidia-legacy.pref"
            )
            self.assertNotIn("libmesa-stable:any", server_mesa)
            self.assertNotIn("Pin: version 26.3.1-101pika1", server_mesa)
            self.assertIn("mesa-va-drivers:any mesa-vdpau-drivers:any mesa-drm-shim:any", server_mesa)
            self.assertIn("Pin: release o=Debian,n=forky\nPin-Priority: 1001", server_mesa)
            self.assertIn("Pin: version 26.2.8-1\nPin-Priority: -1", server_mesa)
            expected_deps = (
                "Package: src:glibc:any src:libdrm:any src:wayland:any"
                if suite == "forky"
                else "Package: src:glibc:any src:libdrm:any src:wayland:any libllvm22"
            )
            self.assertIn(expected_deps, preference)
            self.assertIn("Pin: release o=Debian,n=forky", preference)
            self.assertIn("Package: nvidia-vaapi-driver:any", preference)
            self.assertIn("xserver-xorg-video-nvidia-580:any", preference)
            self.assertIn("libnvidia-glcore-580:any", preference)
            self.assertIn("Pin-Priority: -1", preference)

    def test_open_kernel_wayland_packages_are_concrete_and_exact_pinned(self):
        for suite, vaapi_version in (("forky", "0.0.18-1"), ("trixie", "0.0.13-1")):
            text = payload_read_text(SEED.parent / suite / "classes/class-select/optional/nvidia.cfg")
            self.assertIn("nvidia-kernel-open-dkms", text)
            self.assertIn("nvidia-kernel-support", text)
            self.assertIn("nvidia-smi", text)
            self.assertIn("libnvidia-egl-wayland21", text)
            self.assertIn("libcuda1", text)
            self.assertNotIn("nvidia-driver-cuda", text)
            self.assertNotIn("nvidia-driver-libs", text)
            self.assertNotIn("xserver-xorg-video-nvidia", text)
            self.assertNotIn("nvidia-vulkan-icd", text)
            self.assertNotIn("libglx-nvidia0", text)
            self.assertNotIn("libnvidia-glcore", text)

            for family in ("desktop", "server"):
                preference = payload_read_text(
                    SEED.parent / suite / f"hooks/target/etc/apt/{family}/preferences.d/optional/nvidia.pref"
                )
                self.assertIn("Package: firmware-nvidia-gsp:any", preference)
                self.assertIn("Pin: version 620.70.10-1", preference)
                self.assertIn("Package: libnvidia-egl-wayland21:any", preference)
                self.assertIn("Pin: version 1.0.2-1", preference)
                self.assertIn("Package: libnvidia-egl-gbm1:any", preference)
                self.assertIn("Pin: version 1.1.4-2", preference)
                self.assertIn(f"Pin: version {vaapi_version}", preference)
                self.assertIn("Package: nvidia-driver:any nvidia-driver-cuda:any", preference)
                self.assertIn("xserver-xorg-video-nvidia:any", preference)
                self.assertIn("Pin-Priority: -1", preference)

    def test_mesa_validation_covers_every_desktop_gpu_branch(self):
        validation = payload_read_text(SEED / "scripts/firstboot/04-validation.sh.tmpl")
        start = validation.index("  check_command desktop-mesa-egl-package-closure")
        end = validation.index("  desktop_nvidia_acceleration_available=$(", start)
        check = validation[start:end]
        self.assertEqual(validation.count("mesa_source_version="), 2)
        self.assertIn("libgbm-dev libgbm1 libgl1-mesa-dri libegl-mesa0 libglx-mesa0 mesa-libgallium", check)
        self.assertIn("mesa-vulkan-drivers", check)
        self.assertIn("libmesa-stable", check)
        self.assertIn('dpkg --compare-versions "$version" ge 26.2.8-2', check)
        self.assertIn('case "$version" in *pika*|*Pika*) exit 1 ;; esac', check)
        self.assertIn('[ "$source" = mesa ] || exit 1', check)
        self.assertIn('[ "$version" != "$mesa_source_version" ]', check)

    def test_installer_leaves_pika_native_kernel_compatibility_untouched(self):
        text = payload_read_text(SEED / "hooks/installer/pre-pkgsel.d/92nvidia-legacy-dkms.sh")
        self.assertIn("drm_atomic_commit", text)
        self.assertIn("strscpy", text)
        self.assertNotIn("NV_INSTALLER_NVIDIA_LEGACY_DRM_PROBE", text)
        self.assertNotIn("NV_INSTALLER_NVIDIA_LEGACY_BOUNDED_COPY", text)
        self.assertNotIn("NV_INSTALLER_NVIDIA_LEGACY_STRNCPY_COMPAT", text)

    def test_dkms_source_is_built_by_normal_package_hooks(self):
        text = payload_read_text(SEED / "hooks/installer/pre-pkgsel.d/92nvidia-legacy-dkms.sh")
        self.assertIn("package's normal DKMS", text)
        self.assertIn("Secure Boot framework signs", text)


if __name__ == "__main__":
    unittest.main()
