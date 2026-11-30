"""Tests de la agregación de reportes de un engagement."""

from __future__ import annotations

import json

from wiron.aggregate import (
    aggregate_reports,
    load_reports,
    write_summary,
)


def _report(stamp: str, *, authorized=True, networks=None, credentials=None, captures=None,
            interfaces=None) -> dict:
    return {
        "generated_at": stamp,
        "authorized": authorized,
        "interfaces": interfaces or [],
        "networks": networks or [],
        "credentials": credentials or [],
        "captures": captures or [],
    }


def test_aggregate_empty():
    summary = aggregate_reports([])
    assert summary.runs == 0
    assert summary.all_authorized is False
    assert summary.networks == []


def test_aggregate_dedups_networks_and_counts():
    net_a = {"bssid": "AA:BB:CC:DD:EE:FF", "ssid": "LAB", "channel": 6,
             "encryption": "WPA2", "signal_dbm": -60}
    net_a_again = {"bssid": "aa:bb:cc:dd:ee:ff", "ssid": "LAB", "signal_dbm": -40}
    net_b = {"bssid": "11:22:33:44:55:66", "ssid": "OTRA", "channel": 1, "encryption": "WPA3"}
    reports = [
        _report("2026-01-01T10:00:00Z", networks=[net_a]),
        _report("2026-01-02T10:00:00Z", networks=[net_a_again, net_b]),
    ]
    summary = aggregate_reports(reports)

    assert summary.runs == 2
    assert summary.first_run == "2026-01-01T10:00:00Z"
    assert summary.last_run == "2026-01-02T10:00:00Z"
    by_bssid = {n.bssid: n for n in summary.networks}
    # BSSID normalizado a minúsculas y consolidado.
    assert set(by_bssid) == {"aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"}
    assert by_bssid["aa:bb:cc:dd:ee:ff"].times_seen == 2
    # Mejor señal = máxima observada; se conservan ssid/canal/cifrado.
    assert by_bssid["aa:bb:cc:dd:ee:ff"].best_signal_dbm == -40
    assert by_bssid["aa:bb:cc:dd:ee:ff"].channel == 6
    assert by_bssid["aa:bb:cc:dd:ee:ff"].encryption == "WPA2"
    # Orden: la vista en más corridas primero.
    assert summary.networks[0].bssid == "aa:bb:cc:dd:ee:ff"


def test_aggregate_credentials_and_captures_unique():
    cred = {"bssid": "AA", "ssid": "LAB", "password": "clave"}
    reports = [
        _report("2026-01-01T10:00:00Z", credentials=[cred], captures=["c/1.pcapng"]),
        _report("2026-01-02T10:00:00Z", credentials=[cred], captures=["c/1.pcapng", "c/2.pcapng"]),
    ]
    summary = aggregate_reports(reports)
    assert len(summary.credentials) == 1  # misma credencial no se duplica
    assert summary.captures == ["c/1.pcapng", "c/2.pcapng"]


def test_aggregate_authorization_flags():
    reports = [
        _report("2026-01-01T10:00:00Z", authorized=True),
        _report("2026-01-02T10:00:00Z", authorized=False),
    ]
    summary = aggregate_reports(reports)
    assert summary.any_authorized is True
    assert summary.all_authorized is False


def test_aggregate_interfaces_prefers_chipset():
    reports = [
        _report("2026-01-01T10:00:00Z", interfaces=[
            {"name": "wlan0", "driver": "ath9k_htc", "chipset": "Atheros AR9271"}
        ]),
    ]
    summary = aggregate_reports(reports)
    assert summary.interfaces == ["Atheros AR9271"]


def test_markdown_and_json_sections():
    summary = aggregate_reports([
        _report("2026-01-01T10:00:00Z",
                networks=[{"bssid": "AA", "ssid": "LAB", "channel": 6, "encryption": "WPA2"}],
                credentials=[{"bssid": "AA", "ssid": "LAB", "password": "clave"}]),
    ])
    md = summary.to_markdown()
    assert "# Resumen de engagement WIRON" in md
    assert "## Redes únicas" in md
    assert "clave" in md

    data = json.loads(summary.to_json())
    assert data["runs"] == 1
    assert data["networks"][0]["bssid"] == "aa"  # normalizado
    assert "disclaimer" in data


def test_load_reports_reads_and_skips_corrupt(tmp_path):
    (tmp_path / "reporte_1.json").write_text(
        json.dumps(_report("2026-01-01T10:00:00Z")), encoding="utf-8"
    )
    (tmp_path / "reporte_2.json").write_text("{no es json", encoding="utf-8")
    (tmp_path / "otro.json").write_text("{}", encoding="utf-8")  # no coincide con el glob
    reports = load_reports(tmp_path)
    assert len(reports) == 1  # el corrupto se omite; 'otro.json' no entra


def test_load_reports_missing_dir(tmp_path):
    assert load_reports(tmp_path / "no-existe") == []


def test_write_summary_creates_files(tmp_path):
    summary = aggregate_reports([_report("2026-01-01T10:00:00Z")])
    paths = write_summary(summary, tmp_path)
    assert {p.suffix for p in paths} == {".md", ".json"}
    for p in paths:
        assert p.is_file() and p.stat().st_size > 0
