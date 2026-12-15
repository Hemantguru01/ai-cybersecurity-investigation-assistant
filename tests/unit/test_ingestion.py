import json

import pytest

from app.ingestion.service import IngestionService
from app.ingestion.validation import UploadValidationError, sanitize_filename

HEADER = "timestamp,username,source_ip,hostname,event_type,status\n"


@pytest.fixture
def svc(repo, settings):
    return IngestionService(repo, settings)


def ingest(svc, name, text):
    return svc.ingest_bytes(name, text.encode("utf-8"))


# ------------------------------------------------------------------ CSV / JSON
def test_csv_parsing_and_alias_mapping(svc):
    s, evs = ingest(svc, "a.csv", HEADER + "2026-10-01T10:00:00Z,Alice,10.0.0.5,WS-1,login,failed\n")
    assert s.accepted == 1 and s.rejected == 0 and s.file_format == "csv"
    e = evs[0]
    assert (e.user, e.src_ip, e.host, e.outcome, e.event_category) == ("alice", "10.0.0.5", "ws-1", "failure",
                                                                         "authentication")
    assert e.raw["username"] == "Alice"  # original preserved verbatim
    assert e.source_file == "a.csv" and e.source_record_index == 0


def test_json_array_object_and_jsonl(svc):
    rec = {"@timestamp": "2026-10-01T10:00:00Z", "user": {"name": "bob"}, "source": {"ip": "10.0.0.9"},
           "outcome": "success", "event_type": "login"}
    s1, e1 = ingest(svc, "a.json", json.dumps([rec]))
    assert s1.accepted == 1 and e1[0].user == "bob" and e1[0].src_ip == "10.0.0.9"  # nested keys flattened
    rec2 = {"timestamp": "2026-10-01T11:00:00Z", "username": "bob", "source": {"ip": "10.0.0.9"}, "status": "ok"}
    s2, e2 = ingest(svc, "b.json", json.dumps({"events": [rec2]}))
    assert s2.accepted == 1 and e2[0].src_ip == "10.0.0.9"  # flattened source.ip
    s3, e3 = ingest(svc, "c.jsonl", json.dumps({**rec2, "timestamp": "2026-10-01T12:00:00Z"}) + "\n{bad json\n")
    assert s3.accepted == 1 and s3.rejected == 1
    assert s3.errors[0].reason.startswith("invalid_json_line")


def test_network_and_system_events(svc):
    data = [{"timestamp": "2026-10-01T10:00:00Z", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443},
            {"timestamp": "2026-10-01T10:00:01Z", "hostname": "srv", "event_type": "audit_log_cleared",
             "account": "admin"}]
    s, evs = ingest(svc, "m.json", json.dumps(data))
    assert s.category_counts == {"network": 1, "system": 1}
    net = next(e for e in evs if e.event_category == "network")
    assert net.event_type == "connection" and net.dst_port == 443


def test_windows_event_codes(svc):
    data = [{"TimeCreated": "2026-10-01T10:00:00.000Z", "EventID": 4625, "TargetUserName": "Eve",
             "IpAddress": "192.0.2.4"},
            {"TimeCreated": "2026-10-01T10:00:05.000Z", "EventID": "1102", "Computer": "DC1",
             "TargetUserName": "admin"}]
    _, evs = ingest(svc, "w.json", json.dumps(data))
    assert evs[0].event_type == "login" and evs[0].outcome == "failure" and evs[0].user == "eve"
    assert evs[1].event_category == "system" and evs[1].event_type == "audit_log_cleared"


# ------------------------------------------------------------------ timestamps
@pytest.mark.parametrize("value,expected,flag", [
    ("2026-10-01T10:00:00Z", "2026-10-01T10:00:00+00:00", None),
    ("2026-10-01T12:00:00+02:00", "2026-10-01T10:00:00+00:00", None),
    ("2026-10-01 10:00:00", "2026-10-01T10:00:00+00:00", "timezone_assumed"),
    ("1790848800", "2026-10-01T10:00:00+00:00", "timestamp_epoch_s"),
    ("1790848800000", "2026-10-01T10:00:00+00:00", "timestamp_epoch_ms"),
    ("01/10/2026 10:00:00", "2026-10-01T10:00:00+00:00", "timestamp_nonstandard_format"),
])
def test_timestamp_normalization(svc, value, expected, flag):
    _, evs = ingest(svc, "t.csv", HEADER + f"{value},alice,10.0.0.5,ws,login,success\n")
    assert evs[0].timestamp.isoformat() == expected
    if flag:
        assert flag in evs[0].quality_flags


def test_assumed_timezone_is_configurable(repo, settings):
    settings.assume_timezone = "Asia/Kolkata"
    _, evs = IngestionService(repo, settings).ingest_bytes(
        "t.csv", (HEADER + "2026-10-01 15:30:00,alice,10.0.0.5,ws,login,success\n").encode())
    assert evs[0].timestamp.isoformat() == "2026-10-01T10:00:00+00:00"


@pytest.mark.parametrize("value,reason", [("not-a-date", "unparseable_timestamp"), ("", "missing_timestamp"),
                                          ("1890-01-01T00:00:00Z", "timestamp_out_of_range"),
                                          ("2999-01-01T00:00:00Z", "timestamp_out_of_range")])
def test_bad_timestamps_rejected(svc, value, reason):
    s, _ = ingest(svc, "t.csv", HEADER + f"{value},alice,10.0.0.5,ws,login,success\n")
    assert s.rejected == 1 and s.errors[0].reason == reason


# ------------------------------------------------------- missing / malformed
def test_missing_and_malformed_fields(svc):
    text = (HEADER
            + "2026-10-01T10:00:00Z,,10.0.0.5,ws,login,success\n"        # missing user -> rejected
            + "2026-10-01T10:00:01Z,bob,999.1.1.1,ws,login,success\n"     # invalid IP -> flagged, accepted
            + "2026-10-01T10:00:02Z,carol,10.0.0.6\n"                      # wrong column count -> rejected
            + "2026-10-01T10:00:03Z,dave,10.0.0.7,ws,login,weird\n")      # unknown outcome -> flagged
    s, evs = ingest(svc, "m.csv", text)
    assert s.total_records == 4 and s.accepted == 2 and s.rejected == 2
    reasons = {e.reason.split(":")[0] for e in s.errors}
    assert reasons == {"missing_user", "column_count_mismatch"}
    bob = next(e for e in evs if e.user == "bob")
    assert bob.src_ip is None and "invalid_src_ip" in bob.quality_flags
    dave = next(e for e in evs if e.user == "dave")
    assert dave.outcome == "unknown" and "unrecognized_outcome" in dave.quality_flags


def test_control_characters_and_long_fields(svc):
    long_user = "u" * 600
    s, evs = ingest(svc, "c.json", json.dumps([{"timestamp": "2026-10-01T10:00:00Z", "user": long_user,
                                                 "outcome": "failure", "message": "a\x07b"}]))
    assert len(evs[0].user) == 512 and "user_truncated" in evs[0].quality_flags
    assert evs[0].message == "ab"


# --------------------------------------------------------------- duplicates
def test_duplicates_in_file_and_existing(svc):
    row = "2026-10-01T10:00:00Z,alice,10.0.0.5,ws,login,failure\n"
    s1, _ = ingest(svc, "d.csv", HEADER + row + row)
    assert s1.accepted == 1 and s1.duplicates_in_file == 1
    s2, _ = ingest(svc, "d2.csv", HEADER + row)
    assert s2.accepted == 0 and s2.duplicates_existing == 1


def test_stable_event_ids(repo, settings, tmp_path):
    row = HEADER + "2026-10-01T10:00:00Z,alice,10.0.0.5,ws,login,failure\n"
    _, a = IngestionService(repo, settings).ingest_bytes("x.csv", row.encode())
    from tests.conftest import make_settings
    from app.database.repository import Repository
    s2 = make_settings(tmp_path / "other")
    _, b = IngestionService(Repository(s2.database_path), s2).ingest_bytes("renamed.csv", row.encode())
    assert a[0].event_id == b[0].event_id and a[0].event_id.startswith("evt_")


# ----------------------------------------------------------- upload checks
@pytest.mark.parametrize("name,expected", [("../../etc/passwd.csv", "passwd.csv"),
                                           ("..\\..\\evil.json", "evil.json"),
                                           ("my log (1).csv", "my_log_1_.csv")])
def test_sanitize_filename(name, expected):
    assert sanitize_filename(name) == expected


def test_rejects_unsupported_type_and_bad_content(svc):
    with pytest.raises(UploadValidationError) as e:
        svc.ingest_bytes("evil.exe", b"MZ")
    assert e.value.status_code == 415
    with pytest.raises(UploadValidationError):
        svc.ingest_bytes("empty.csv", b"")
    with pytest.raises(UploadValidationError):
        svc.ingest_bytes("bin.csv", b"timestamp\x00user\n")
    with pytest.raises(UploadValidationError):
        svc.ingest_bytes("latin.csv", "timestamp,user\n2026,\xe9".encode("latin-1"))
    with pytest.raises(UploadValidationError):
        svc.ingest_bytes("bad.json", b"{not json")


def test_oversized_upload_rejected(repo, settings):
    settings.max_upload_mb = 0.001
    with pytest.raises(UploadValidationError) as e:
        IngestionService(repo, settings).ingest_bytes("big.csv", b"x" * 2000)
    assert e.value.status_code == 413


def test_record_limit(repo, settings):
    settings.max_records_per_file = 2
    rows = "".join(f"2026-10-01T10:00:0{i}Z,alice,10.0.0.5,ws,login,failure\n" for i in range(3))
    with pytest.raises(UploadValidationError) as e:
        IngestionService(repo, settings).ingest_bytes("many.csv", (HEADER + rows).encode())
    assert e.value.status_code == 413


def test_demo_sample_matches_expected(svc):
    from app.core.config import PROJECT_ROOT
    exp = json.loads((PROJECT_ROOT / "evaluation" / "datasets" / "ingestion_expected.json").read_text())
    data = (PROJECT_ROOT / exp["file"]).read_bytes()
    s, _ = svc.ingest_bytes("demo_auth_logs.csv", data)
    assert s.total_records == exp["total_records"]
    assert s.rejected == exp["expected_rejected"]
    assert s.duplicates_in_file == exp["expected_duplicates_in_file"]
    assert s.accepted == exp["expected_accepted_on_empty_db"]
    assert s.quality_flag_counts.get("invalid_src_ip") == 1
