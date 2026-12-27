import pytest

from core.store import (History, Profile, ProfileBusy, WrongPassword, clean_filename,
                        clean_name, clean_text)


def test_profile_password(tmp_path):
    p = Profile.create(tmp_path, "Ann", "secret")
    public = p.identity.public
    with pytest.raises(ProfileBusy):
        Profile.open(tmp_path, "secret")
    p.close()
    assert Profile.has_password(tmp_path)
    with pytest.raises(WrongPassword):
        Profile.open(tmp_path, "wrong")
    p = Profile.open(tmp_path, "secret")
    assert p.identity.public == public
    p.set_password("")
    p.close()
    p = Profile.open(tmp_path)
    assert p.data["name"] == "Ann"
    p.close()


def test_history_is_encrypted_and_erasable(tmp_path):
    p = Profile.create(tmp_path, "Ann")
    h = History(p, True)
    h.put("bob", {"id": "1", "text": "topsecret"}, {"id": "2", "text": "b"})
    h.put("bob", {"id": "1", "text": "topsecret2"})
    h.close()
    assert b"topsecret" not in (tmp_path / "history.db").read_bytes()
    h = History(p, True)
    assert [m["text"] for m in h.chat("bob").values()] == ["topsecret2", "b"]
    h.enable(False)
    assert not (tmp_path / "history.db").exists()
    assert len(h.chat("bob")) == 2          # still visible until the app closes
    h.enable(True)
    h.close()
    h = History(p, True)
    assert len(h.chat("bob")) == 2
    h.close()
    p.close()


@pytest.mark.parametrize("bad,good", [
    ("../../etc/passwd", "passwd"), ("C:\\Windows\\x.exe", "x.exe"), ("..", "file"),
    ("con.txt", "_con.txt"), ("a:b?.txt", "a_b_.txt"), ("", "file")])
def test_filenames(bad, good):
    assert clean_filename(bad) == good


def test_long_filename_and_text():
    name = clean_filename("é" * 400 + ".txt")
    assert name.endswith(".txt") and len(name.encode()) <= 180
    assert clean_text("a\x1b[2Jb\n😀") == "a[2Jb\n😀"
    assert clean_name("  a\nb  ") == "a b"
