"""The settlement plugin the install script put under bin/home wins over the person's own plugin roots."""

from hello import evidence


def test_local_plugins_override_the_persons_plugin_roots(tmp_path, monkeypatch):
    plugins = tmp_path / "bin" / "home" / ".local" / "lib" / "capsulectl" / "plugins"
    plugins.mkdir(parents=True)
    monkeypatch.setattr(evidence, "ROOT", tmp_path)
    monkeypatch.setenv("CAPSULECTL_PLUGIN_ROOTS", "/elsewhere")
    assert evidence._env()["CAPSULECTL_PLUGIN_ROOTS"] == str(plugins)


def test_without_an_install_the_persons_roots_stand(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "ROOT", tmp_path)
    monkeypatch.setenv("CAPSULECTL_PLUGIN_ROOTS", "/elsewhere")
    assert evidence._env()["CAPSULECTL_PLUGIN_ROOTS"] == "/elsewhere"
