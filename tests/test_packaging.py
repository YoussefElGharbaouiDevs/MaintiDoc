"""L’installation normale (sans « -e ») doit contenir tout le code et toute la configuration."""
import tomllib
import unittest
from pathlib import Path

from cybersecassist.settings import PROJECT_ROOT


class PackagingTests(unittest.TestCase):
    def setUp(self):
        self.settings = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]

    def test_every_package_is_listed(self):
        source = PROJECT_ROOT / "src"
        found = {".".join(p.parent.relative_to(source).parts) for p in (source / "cybersecassist").rglob("__init__.py")}
        self.assertEqual({p for p in self.settings["packages"] if "._assets." not in p}, found)

    def test_configuration_files_are_included(self):
        for package, patterns in self.settings["package-data"].items():
            mapped = self.settings["package-dir"].get(package)
            folder = PROJECT_ROOT / (mapped or Path("src", *package.split(".")))
            for pattern in patterns:
                self.assertTrue(list(folder.glob(pattern)), f"{package}: {pattern}")


if __name__ == "__main__":
    unittest.main()
