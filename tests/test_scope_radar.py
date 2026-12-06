from tools.scope_radar import compare_and_store


def test_first_snapshot_creates_baseline(tmp_path):
    result = compare_and_store("example.com", ["www.example.com"], ["www.example.com:443"], tmp_path)
    assert result["has_baseline"] is False
    assert result["new_hosts"] == []
    assert (tmp_path / "example.com.json").exists()


def test_second_snapshot_reports_added_and_missing_assets(tmp_path):
    compare_and_store("example.com", ["old.example.com"], ["old.example.com:80"], tmp_path)
    result = compare_and_store(
        "example.com",
        ["new.example.com"],
        ["new.example.com:443"],
        tmp_path,
    )
    assert result["has_baseline"] is True
    assert result["new_hosts"] == ["new.example.com"]
    assert result["missing_hosts"] == ["old.example.com"]
    assert result["new_ports"] == ["new.example.com:443"]
    assert result["missing_ports"] == ["old.example.com:80"]
