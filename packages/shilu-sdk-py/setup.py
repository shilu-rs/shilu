"""A bundled executable is platform-specific but independent of the CPython ABI."""
from pathlib import Path

from setuptools import setup
from setuptools.command.bdist_wheel import bdist_wheel


class PlatformWheel(bdist_wheel):
    def finalize_options(self):
        super().finalize_options()
        if any(Path("src/shilu/_bin", name).is_file() for name in ("shilu", "shilu.exe")):
            self.root_is_pure = False

    def get_tag(self):
        python, abi, platform = super().get_tag()
        return (python, abi, platform) if self.root_is_pure else ("py3", "none", platform)


setup(cmdclass={"bdist_wheel": PlatformWheel})
