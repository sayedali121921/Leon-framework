"""Platform-independent tests for Bubblewrap mount argument construction."""

from framework.tools.bwrap_mounts import append_nikto_data_mount


def test_nikto_data_mount_is_read_only_and_creates_sandbox_parents(tmp_path):
    data_dir = tmp_path / "nikto-data"
    data_dir.mkdir()
    command = ["/usr/bin/bwrap"]

    append_nikto_data_mount(command, data_dir)

    assert command == [
        "/usr/bin/bwrap",
        "--dir", "/var",
        "--dir", "/var/lib",
        "--ro-bind", str(data_dir), "/var/lib/nikto",
    ]


def test_nikto_data_mount_is_skipped_when_source_directory_is_missing(tmp_path):
    command = ["/usr/bin/bwrap"]

    append_nikto_data_mount(command, tmp_path / "missing")

    assert command == ["/usr/bin/bwrap"]
