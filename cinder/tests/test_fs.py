import os

from cinder.fs import Root


def test_absolute_symlink_stays_inside_the_image(tree, tmp_path):
    outside = tmp_path / "examiner-secret"
    outside.write_text("examiner data")
    tree.file("/etc/shadow", "root:image-shadow")
    tree.link("/etc/innocent", "/etc/shadow")
    tree.link("/etc/escape", str(outside))
    root = tree.root
    assert root.read_text("/etc/innocent") == "root:image-shadow"
    assert root.read_text("/etc/escape") is None, "absolute link must be rebased into the image"


def test_dotdot_cannot_climb_out(tree, tmp_path):
    (tmp_path / "loot").write_text("outside")
    tree.link("/etc/up", "../../../../../../loot")
    assert tree.root.read_text("/etc/up") is None
    assert tree.root.read_text("/../../loot") is None


def test_symlink_loop_is_contained(tree):
    tree.link("/a", "/b")
    tree.link("/b", "/a")
    assert tree.root.read_text("/a") is None


def test_merged_usr_resolves(tree):
    tree.file("/usr/bin/tool", "#!/bin/sh\n")
    tree.link("/bin", "usr/bin")
    assert tree.root.read_text("/bin/tool") == "#!/bin/sh\n"


def test_fifo_is_never_opened(tree):
    os.mkfifo(tree.base / "pipe")
    assert tree.root.read_bytes("/pipe") is None


def test_glob_double_star_and_homes(tree):
    tree.file("/etc/systemd/system/a.service")
    tree.file("/etc/systemd/system/multi-user.target.wants/b.service")
    tree.file("/home/user/.ssh/authorized_keys")
    root = tree.root
    assert root.glob("/etc/systemd/system/**/*.service") == [
        "/etc/systemd/system/a.service",
        "/etc/systemd/system/multi-user.target.wants/b.service",
    ]
    assert "/home/user" in root.home_dirs()


def test_live_root_skips_pseudo_filesystems():
    root = Root("/")
    assert root.live
    assert root.read_bytes("/proc/self/environ") is None
