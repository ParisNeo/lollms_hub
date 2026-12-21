
"""Deeper-pass security tests: skills & personalities managers.

Covers:
* CWE-22 in PersonalityManager.export_personality_zip (raw route param used as path).
* Broken export in SkillsManager.export_skill_zip (undefined SKILLS_DIR NameError).
* Shadowing: a user skill/personality must not overwrite a built-in one.
* CWE-22 / unsafe asset names in SkillsManager.save_skill_folder.
"""

import io
import zipfile
from pathlib import Path

import pytest

from app.core import personalities_manager as pm
from app.core import skills_manager as sm


# ---------------------------------------------------------------------------
# skills: export must work and never escape the skill dirs
# ---------------------------------------------------------------------------
def test_export_skill_zip_works_for_existing_skill(monkeypatch, tmp_path):
    sys_dir = tmp_path / "sys_skills"
    usr_dir = tmp_path / "usr_skills"
    sys_dir.mkdir()
    usr_dir.mkdir()
    (usr_dir / "my-skill.md").write_text("---\nname: My Skill\n---\nbody", encoding="utf-8")

    monkeypatch.setattr(sm, "SYSTEM_SKILLS_DIR", sys_dir)
    monkeypatch.setattr(sm, "USER_SKILLS_DIR", usr_dir)

    data = sm.SkillsManager.export_skill_zip("my-skill.md")
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        names = zf.namelist()
    assert any(n.endswith("SKILL.md") for n in names)


def test_export_skill_zip_rejects_traversal(monkeypatch, tmp_path):
    sys_dir = tmp_path / "sys_skills"
    usr_dir = tmp_path / "usr_skills"
    sys_dir.mkdir()
    usr_dir.mkdir()
    secret = tmp_path / "secret.md"
    secret.write_text("top secret", encoding="utf-8")

    monkeypatch.setattr(sm, "SYSTEM_SKILLS_DIR", sys_dir)
    monkeypatch.setattr(sm, "USER_SKILLS_DIR", usr_dir)

    with pytest.raises(FileNotFoundError):
        sm.SkillsManager.export_skill_zip("../secret.md")


def test_user_skill_cannot_shadow_builtin(monkeypatch, tmp_path):
    sys_dir = tmp_path / "sys_skills"
    usr_dir = tmp_path / "usr_skills"
    sys_dir.mkdir()
    usr_dir.mkdir()
    (sys_dir / "builtin.md").write_text("built-in", encoding="utf-8")

    monkeypatch.setattr(sm, "SYSTEM_SKILLS_DIR", sys_dir)
    monkeypatch.setattr(sm, "USER_SKILLS_DIR", usr_dir)
    monkeypatch.setattr(sm.SkillsManager, "ensure_dirs", staticmethod(lambda: None))

    with pytest.raises(ValueError):
        sm.SkillsManager.save_skill("builtin.md", "pwned")

    # A non-colliding user skill is still allowed.
    assert sm.SkillsManager.save_skill("mine.md", "ok") == "mine.md"


def test_save_skill_folder_rejects_traversal_assets(monkeypatch, tmp_path):
    sys_dir = tmp_path / "sys_skills"
    sys_dir.mkdir()
    monkeypatch.setattr(sm, "SYSTEM_SKILLS_DIR", sys_dir)

    # Traversal in folder name is neutralized (never escapes sys_dir).
    sm.SkillsManager.save_skill_folder("../../evil", "md", {"../../x.bin": b"data"})
    assert not (tmp_path / "evil").exists()
    created = [p for p in sys_dir.iterdir() if p.is_dir()]
    assert created, "sanitized skill folder should be created inside sys_dir"
    asset_dir = created[0] / "assets"
    for f in asset_dir.iterdir():
        assert asset_dir in f.resolve().parents


# ---------------------------------------------------------------------------
# personalities: export path traversal + shadowing
# ---------------------------------------------------------------------------
def test_export_personality_zip_rejects_traversal(monkeypatch, tmp_path):
    sys_dir = tmp_path / "sys_pers"
    usr_dir = tmp_path / "usr_pers"
    sys_dir.mkdir()
    usr_dir.mkdir()
    secret = tmp_path / "secret.md"
    secret.write_text("top secret", encoding="utf-8")

    monkeypatch.setattr(pm, "SYSTEM_PERSONALITIES_DIR", sys_dir)
    monkeypatch.setattr(pm, "USER_PERSONALITIES_DIR", usr_dir)

    with pytest.raises(FileNotFoundError):
        pm.PersonalityManager.export_personality_zip("../secret.md")


def test_export_personality_zip_works(monkeypatch, tmp_path):
    sys_dir = tmp_path / "sys_pers"
    usr_dir = tmp_path / "usr_pers"
    sys_dir.mkdir()
    usr_dir.mkdir()
    (usr_dir / "p1.md").write_text("---\nname: P1\n---\nhi", encoding="utf-8")

    monkeypatch.setattr(pm, "SYSTEM_PERSONALITIES_DIR", sys_dir)
    monkeypatch.setattr(pm, "USER_PERSONALITIES_DIR", usr_dir)

    data = pm.PersonalityManager.export_personality_zip("p1.md")
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        assert any(n.endswith("SOUL.md") for n in zf.namelist())


def test_user_personality_cannot_shadow_builtin(monkeypatch, tmp_path):
    sys_dir = tmp_path / "sys_pers"
    usr_dir = tmp_path / "usr_pers"
    sys_dir.mkdir()
    usr_dir.mkdir()
    (sys_dir / "lollms.md").write_text("built-in persona", encoding="utf-8")

    monkeypatch.setattr(pm, "SYSTEM_PERSONALITIES_DIR", sys_dir)
    monkeypatch.setattr(pm, "USER_PERSONALITIES_DIR", usr_dir)
    monkeypatch.setattr(pm.PersonalityManager, "ensure_dirs", staticmethod(lambda: None))

    with pytest.raises(ValueError):
        pm.PersonalityManager.save_personality("lollms.md", "pwned")
