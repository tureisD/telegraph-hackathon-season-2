"""Tests for restricted, unlabeled candidate collection.

The default tests use only reserved ``.test`` names and temporary directories.
They do not perform network access, fit a model or write real candidate URLs
into the repository.  The one live CERT test is skipped unless
``TELEGRAPH_LIVE_CERT_CANDIDATES=1`` and never visits a candidate URL.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from threat_provider import feeds
from tools import collect_candidates
from tools.collect_candidates import (
    ADMISSION_LIVE,
    ADMISSION_SEED,
    CandidateCapacityError,
    CandidateInputError,
    CandidateOutputError,
    CandidateTimeError,
    collect_from_cert,
    collect_from_input,
    ensure_safe_output_dir,
    main,
    write_batch,
)

NOW = datetime(2026, 11, 22, 12, 0, tzinfo=timezone.utc)
DISCOVERED = "2026-11-22T10:00:00Z"


def candidate_row(url: str, **overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "url": url,
        "campaign": "campaign-synthetic-candidates",
        "candidate_provenance": "synthetic candidate fixture; not evidence",
        "discovered_at": DISCOVERED,
        "strata": ["unfamiliar_threat"],
    }
    row.update(overrides)
    return row


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.write_text(
        "\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n",
        encoding="utf-8",
    )


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def make_batch(
    tmp_path: Path,
    rows: list[dict[str, Any]],
    *,
    max_candidates: int = 450,
    seed_not_admissible: bool = False,
) -> tuple[Any, Any, Path]:
    input_path = tmp_path / "candidates-input.jsonl"
    write_jsonl(input_path, rows)
    batch = collect_from_input(
        input_path,
        batch_id="batch-001",
        campaign="campaign-synthetic-candidates",
        max_candidates=max_candidates,
        seed_not_admissible=seed_not_admissible,
        clock=lambda: NOW,
    )
    result = write_batch(batch, tmp_path / "batch-001", generated_at=NOW)
    return result, batch, input_path


def packet_text(packet_dir: Path) -> str:
    chunks: list[str] = []
    for path in sorted(packet_dir.rglob("*")):
        if path.is_file():
            chunks.append(path.read_text(encoding="utf-8"))
    return "\n".join(chunks)


def test_input_candidates_are_canonical_unlabeled_and_deduplicated(
    tmp_path: Path,
) -> None:
    rows = [
        candidate_row(
            "https://SHOP.test:443/pay",
            strata=["same_host_sibling"],
        ),
        candidate_row("https://shop.test/pay", strata=["unfamiliar_threat"]),
        candidate_row("https://merchant.test/pay", strata=["common_processor"]),
        candidate_row("https://processor.test/pay", strata=["delegated_processor"]),
    ]
    result, batch, _ = make_batch(tmp_path, rows)

    assert batch.duplicates_skipped == 1
    assert len(batch.candidates) == 3
    records = read_jsonl(result.candidates_path)
    assert len(records) == 3
    shop = next(
        record for record in records if record["canonical_url"] == "https://shop.test/pay"
    )
    assert shop["group"] == "shop.test"
    assert shop["strata"] == ["same_host_sibling", "unfamiliar_threat"]
    assert shop["label_status"] == "unlabeled"
    assert shop["source_id"] == "reviewer_jsonl"
    assert "label" not in shop
    assert "api_key" not in shop
    assert shop["case_id"].startswith("cand-batch-001-")
    assert "shop" not in shop["case_id"]
    assert all(record["label_status"] == "unlabeled" for record in records)
    assert all("label" not in record for record in records)

    status = result.status
    assert status["candidate_count"] == 3
    assert status["labeled"] == 0
    assert status["labels_emitted"] == 0
    assert status["label_status_counts"] == {"unlabeled": 3}
    assert status["capacity"] == {
        "benign": 200,
        "dangerous": 200,
        "ambiguous": 50,
        "total": 450,
    }
    assert status["remaining_capacity"] == 447
    assert status["stratum_counts"]["same_host_sibling"] == 1
    assert status["stratum_counts"]["common_processor"] == 1
    assert status["stratum_counts"]["delegated_processor"] == 1
    assert status["group_count"] == 3
    assert status["candidate_urls_visited"] == 0
    assert status["credentials_used"] is False

    # The packet is public-safe: no real candidate URL from the restricted file.
    packet = packet_text(result.packet_dir)
    assert "shop.test" not in packet
    assert "merchant.test" not in packet
    assert "processor.test" not in packet
    assert "candidate-template.test" in packet
    assert (result.packet_dir / "README.md").is_file()
    assert (result.packet_dir / "candidate-template.jsonl").is_file()
    assert (result.packet_dir / "labels-template.jsonl").is_file()
    assert (result.packet_dir / "custody-attestation-template.json").is_file()
    assert (result.packet_dir / "batch-status.json").is_file()


def test_domain_input_is_supported_and_unlabeled(tmp_path: Path) -> None:
    rows = [
        {
            "domain": "merchant.test",
            "campaign": "campaign-synthetic-candidates",
            "candidate_provenance": "synthetic domain candidate",
            "discovered_at": DISCOVERED,
            "strata": ["common_processor"],
        }
    ]
    result, batch, _ = make_batch(tmp_path, rows)
    record = read_jsonl(result.candidates_path)[0]
    assert record["canonical_url"] == "https://merchant.test/"
    assert record["group"] == "merchant.test"
    assert record["source_entry_kind"] == "domain"
    assert record["label_status"] == "unlabeled"
    assert batch.candidates[0].label_status == "unlabeled"


def test_packet_candidate_template_is_valid_input(tmp_path: Path) -> None:
    rows = [candidate_row("https://merchant.test/pay")]
    result, _, _ = make_batch(tmp_path, rows)
    template_path = result.packet_dir / "candidate-template.jsonl"
    copied_input = tmp_path / "template-input.jsonl"
    copied_input.write_bytes(template_path.read_bytes())
    batch = collect_from_input(
        copied_input,
        batch_id="batch-template",
        campaign="campaign-synthetic-candidates",
        clock=lambda: NOW,
    )
    assert len(batch.candidates) == 1
    assert batch.candidates[0].canonical_url == "https://candidate-template.test/pay"
    assert batch.candidates[0].label_status == "unlabeled"


def test_capacity_accepts_exact_total_and_rejects_overflow(tmp_path: Path) -> None:
    rows = [
        candidate_row(f"https://candidate-{index:03d}.test/pay")
        for index in range(450)
    ]
    input_path = tmp_path / "full.jsonl"
    write_jsonl(input_path, rows)
    batch = collect_from_input(
        input_path,
        batch_id="batch-full",
        campaign="campaign-synthetic-candidates",
        max_candidates=450,
        clock=lambda: NOW,
    )
    assert len(batch.candidates) == 450
    result = write_batch(batch, tmp_path / "batch-full", generated_at=NOW)
    assert result.status["candidate_count"] == 450
    assert result.status["remaining_capacity"] == 0
    assert result.status["capacity"]["benign"] == 200
    assert result.status["capacity"]["dangerous"] == 200

    overflow_path = tmp_path / "overflow.jsonl"
    write_jsonl(
        overflow_path,
        [
            candidate_row(f"https://overflow-{index:03d}.test/pay")
            for index in range(451)
        ],
    )
    with pytest.raises(CandidateCapacityError, match="above the"):
        collect_from_input(
            overflow_path,
            batch_id="batch-overflow",
            campaign="campaign-synthetic-candidates",
            max_candidates=450,
            clock=lambda: NOW,
        )


def test_smaller_capacity_is_enforced(tmp_path: Path) -> None:
    input_path = tmp_path / "small.jsonl"
    write_jsonl(
        input_path,
        [
            candidate_row("https://one.test/pay"),
            candidate_row("https://two.test/pay"),
            candidate_row("https://three.test/pay"),
        ],
    )
    with pytest.raises(CandidateCapacityError, match="2-candidate cap"):
        collect_from_input(
            input_path,
            batch_id="batch-small",
            campaign="campaign-synthetic-candidates",
            max_candidates=2,
            clock=lambda: NOW,
        )


@pytest.mark.parametrize(
    "forbidden_field,value",
    [
        ("label", "benign"),
        ("label_status", "dangerous"),
        ("api_key", "not-a-real-key"),
        ("token", "not-a-real-token"),
        ("headers", {"Authorization": "not-a-real-header"}),
    ],
)
def test_input_rejects_labels_and_secret_fields(
    tmp_path: Path, forbidden_field: str, value: Any
) -> None:
    input_path = tmp_path / "forbidden.jsonl"
    write_jsonl(
        input_path,
        [candidate_row("https://merchant.test/pay", **{forbidden_field: value})],
    )
    with pytest.raises(CandidateInputError, match="unsupported field"):
        collect_from_input(
            input_path,
            batch_id="batch-001",
            campaign="campaign-synthetic-candidates",
            clock=lambda: NOW,
        )


def test_group_mismatch_and_unknown_strata_are_rejected(tmp_path: Path) -> None:
    mismatch = tmp_path / "mismatch.jsonl"
    write_jsonl(
        mismatch,
        [candidate_row("https://shop.test/pay", group="other.test")],
    )
    with pytest.raises(CandidateInputError, match="declared group"):
        collect_from_input(
            mismatch,
            batch_id="batch-001",
            campaign="campaign-synthetic-candidates",
            clock=lambda: NOW,
        )

    unknown = tmp_path / "unknown-strata.jsonl"
    write_jsonl(
        unknown,
        [candidate_row("https://shop.test/pay", strata=["not_a_stratum"])],
    )
    with pytest.raises(CandidateInputError, match="unknown strata"):
        collect_from_input(
            unknown,
            batch_id="batch-001",
            campaign="campaign-synthetic-candidates",
            clock=lambda: NOW,
        )


def test_all_strata_are_unlabeled_and_campaign_names_stay_private(
    tmp_path: Path,
) -> None:
    rows = [
        candidate_row(
            f"https://stratum-{index}.test/pay",
            campaign=f"campaign-{stratum}",
            strata=[stratum],
        )
        for index, stratum in enumerate(collect_candidates.STRATA)
    ]
    result, batch, _ = make_batch(tmp_path, rows)

    status = result.status
    assert status["candidate_count"] == len(collect_candidates.STRATA)
    assert status["labeled"] == 0
    assert status["labels_emitted"] == 0
    assert status["label_status_counts"] == {
        "unlabeled": len(collect_candidates.STRATA)
    }
    assert status["stratum_counts"] == {
        stratum: 1 for stratum in collect_candidates.STRATA
    }
    assert status["campaign_count"] == len(collect_candidates.STRATA)
    assert "campaigns" not in status
    assert status["campaign_identifiers"] == "withheld_public_counts_only"

    records = read_jsonl(result.candidates_path)
    assert len(records) == len(collect_candidates.STRATA)
    assert all(record["label_status"] == "unlabeled" for record in records)
    assert all("label" not in record for record in records)

    packet = packet_text(result.packet_dir)
    assert "campaign-common_processor" not in packet
    assert "stratum-0.test" not in packet


def test_seed_status_is_explicit_and_not_admissible(tmp_path: Path) -> None:
    rows = [
        candidate_row("https://seed-one.test/pay", strata=["unfamiliar_threat"]),
        candidate_row("https://seed-two.test/pay", strata=["hard_benign"]),
    ]
    result, _, _ = make_batch(tmp_path, rows, seed_not_admissible=True)
    status = result.status
    assert status["admission_status"] == ADMISSION_SEED
    assert status["seed_not_admissible"] is True
    assert status["live_discovery"] is False
    assert status["network_used"] is False
    assert status["candidate_count"] == 2
    assert status["labeled"] == 0
    packet = packet_text(result.packet_dir)
    assert "seed_not_admissible" in packet
    assert "seed-one.test" not in packet
    assert "seed-two.test" not in packet


def test_output_path_refuses_tracked_repo_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(collect_candidates, "_git_root", lambda _: tmp_path)
    with pytest.raises(CandidateOutputError, match="under"):
        ensure_safe_output_dir(tmp_path / "docs")
    with pytest.raises(CandidateOutputError, match="not"):
        ensure_safe_output_dir(tmp_path / ".local")
    allowed = ensure_safe_output_dir(tmp_path / ".local" / "collection" / "batch-001")
    assert allowed.name == "batch-001"


def test_existing_batch_is_not_overwritten(tmp_path: Path) -> None:
    rows = [candidate_row("https://merchant.test/pay")]
    result, batch, _ = make_batch(tmp_path, rows)
    assert result.candidates_path.is_file()
    with pytest.raises(CandidateOutputError, match="already contains"):
        write_batch(batch, result.output_dir, generated_at=NOW)


def test_cert_fake_feed_is_unlabeled_sampled_and_url_free(
    tmp_path: Path,
) -> None:
    content = "\n".join(f"d{index:05d}.test" for index in range(10_000)).encode(
        "utf-8"
    )
    calls: list[tuple[str, float]] = []

    def fake_download(
        source: feeds.SourceConfig,
        *,
        timeout: float,
        clock: Any,
    ) -> feeds.DownloadResult:
        calls.append((source.source_id, timeout))
        return feeds.DownloadResult(
            source_id=source.source_id,
            endpoint=source.endpoint,
            not_modified=False,
            content=content,
            content_sha256=hashlib.sha256(content).hexdigest(),
            content_bytes=len(content),
            fetched_at=NOW,
            content_type="text/plain",
        )

    batch = collect_from_cert(
        batch_id="batch-cert",
        campaign="campaign-cert-public",
        max_candidates=5,
        clock=lambda: NOW,
        downloader=fake_download,
    )
    assert calls == [("cert", 20.0)]
    assert len(batch.candidates) == 5
    assert batch.source_id == "cert"
    assert batch.live_discovery is True
    assert batch.network_used is True
    assert batch.source_total_entries == 10_000
    assert batch.sampled is True
    assert ADMISSION_LIVE == batch.admission_status
    assert all(candidate.source_entry_kind == "domain" for candidate in batch.candidates)
    assert all(candidate.label_status == "unlabeled" for candidate in batch.candidates)
    assert all(candidate.strata == ("unfamiliar_threat",) for candidate in batch.candidates)
    assert all(candidate.group.endswith(".test") for candidate in batch.candidates)
    assert all(
        "d0" not in candidate.case_id for candidate in batch.candidates
    )

    result = write_batch(batch, tmp_path / "batch-cert", generated_at=NOW)
    status_text = json.dumps(result.status, sort_keys=True)
    assert "https://" not in status_text
    assert "d000" not in status_text
    assert result.status["candidate_urls_visited"] == 0
    assert result.status["credentials_used"] is False
    assert result.status["labeled"] == 0
    records = read_jsonl(result.candidates_path)
    assert all(record["label_status"] == "unlabeled" for record in records)
    assert all("label" not in record for record in records)
    assert all(record["source_id"] == "cert" for record in records)
    packet = packet_text(result.packet_dir)
    assert "d000" not in packet


def test_cert_source_failure_is_actionable() -> None:
    def failing_download(source: feeds.SourceConfig, *, timeout: float, clock: Any):
        raise feeds.FeedError(feeds.NETWORK_ERROR, "synthetic failure")

    with pytest.raises(collect_candidates.CandidateSourceError, match="network_error"):
        collect_from_cert(
            batch_id="batch-cert",
            campaign="campaign-cert-public",
            max_candidates=5,
            clock=lambda: NOW,
            downloader=failing_download,
        )


def test_input_source_never_calls_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("input candidate collection attempted network access")

    monkeypatch.setattr(feeds, "download_source", forbidden)
    rows = [candidate_row("https://merchant.test/pay")]
    result, _, _ = make_batch(tmp_path, rows)
    assert result.status["network_used"] is False


def test_cli_input_summary_contains_no_urls(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    input_path = tmp_path / "cli-input.jsonl"
    write_jsonl(
        input_path,
        [
            candidate_row("https://merchant.test/pay"),
            candidate_row("https://processor.test/pay", strata=["delegated_processor"]),
        ],
    )
    output = tmp_path / "batch-cli"
    code = main(
        [
            "--source",
            "input",
            "--input",
            str(input_path),
            "--output-dir",
            str(output),
            "--batch-id",
            "batch-cli",
            "--campaign",
            "campaign-synthetic-candidates",
        ]
    )
    assert code == 0
    assert (output / "candidates.jsonl").is_file()
    assert (output / "batch-status.json").is_file()
    captured = capsys.readouterr()
    assert "merchant.test" not in captured.out
    assert "processor.test" not in captured.out
    assert "https://" not in captured.out
    assert "labeled=0" in captured.out


def test_collector_rejects_a_candidate_after_the_batch_clock(
    tmp_path: Path,
) -> None:
    input_path = tmp_path / "future.jsonl"
    write_jsonl(
        input_path,
        [
            candidate_row(
                "https://future-candidate.test/pay",
                discovered_at="2099-01-01T00:00:00Z",
            )
        ],
    )

    with pytest.raises(CandidateTimeError, match="after the batch clock"):
        collect_from_input(
            input_path,
            batch_id="batch-future",
            campaign="campaign-synthetic-candidates",
            clock=lambda: NOW,
        )


def test_writer_rejects_a_future_observation_before_creating_output(
    tmp_path: Path,
) -> None:
    input_path = tmp_path / "valid-now.jsonl"
    write_jsonl(
        input_path,
        [
            candidate_row(
                "https://valid-now.test/pay",
                discovered_at="2026-11-22T12:00:00Z",
            )
        ],
    )
    batch = collect_from_input(
        input_path,
        batch_id="batch-write-guard",
        campaign="campaign-synthetic-candidates",
        clock=lambda: NOW,
    )
    output = tmp_path / "future-write"

    with pytest.raises(CandidateTimeError, match="batch generation time"):
        write_batch(
            batch,
            output,
            generated_at=NOW - timedelta(seconds=1),
        )

    assert output.exists() is False


def test_cli_rejects_future_discovered_at_and_accepts_historical_control(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    future_input = tmp_path / "cli-future.jsonl"
    write_jsonl(
        future_input,
        [
            candidate_row(
                "https://future-cli.test/pay",
                discovered_at="2099-01-01T00:00:00Z",
            )
        ],
    )
    future_output = tmp_path / "batch-future-cli"
    code = main(
        [
            "--source",
            "input",
            "--input",
            str(future_input),
            "--output-dir",
            str(future_output),
            "--batch-id",
            "batch-future-cli",
            "--campaign",
            "campaign-synthetic-candidates",
        ]
    )
    future_captured = capsys.readouterr()

    assert code == 2
    assert future_output.exists() is False
    assert "after the batch clock" in future_captured.err
    assert "future-cli.test" not in future_captured.out
    assert "future-cli.test" not in future_captured.err

    historical_input = tmp_path / "cli-historical.jsonl"
    write_jsonl(
        historical_input,
        [
            candidate_row(
                "https://historical-cli.test/pay",
                discovered_at="2020-01-01T00:00:00Z",
            )
        ],
    )
    historical_output = tmp_path / "batch-historical-cli"
    code = main(
        [
            "--source",
            "input",
            "--input",
            str(historical_input),
            "--output-dir",
            str(historical_output),
            "--batch-id",
            "batch-historical-cli",
            "--campaign",
            "campaign-synthetic-candidates",
        ]
    )
    historical_captured = capsys.readouterr()

    assert code == 0
    assert (historical_output / "candidates.jsonl").is_file()
    assert "candidates=1" in historical_captured.out
    assert "labeled=0" in historical_captured.out


def test_cli_cert_requires_network_interlock(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(
            [
                "--source",
                "cert",
                "--output-dir",
                str(tmp_path / "batch-cert"),
                "--batch-id",
                "batch-cert",
                "--campaign",
                "campaign-cert-public",
            ]
        )
    assert excinfo.value.code == 2


@pytest.mark.skipif(
    os.environ.get("TELEGRAPH_LIVE_CERT_CANDIDATES") != "1",
    reason="set TELEGRAPH_LIVE_CERT_CANDIDATES=1 for one read-only CERT discovery run",
)
def test_live_cert_candidate_discovery_is_unlabeled() -> None:
    batch = collect_from_cert(
        batch_id="live-cert-test",
        campaign="cert-live-test",
        max_candidates=3,
    )
    assert 1 <= len(batch.candidates) <= 3
    assert batch.source_id == "cert"
    assert batch.live_discovery is True
    assert batch.network_used is True
    assert batch.source_total_entries is not None
    assert batch.source_total_entries >= 10_000
    assert all(candidate.label_status == "unlabeled" for candidate in batch.candidates)
    assert all(candidate.source_entry_kind == "domain" for candidate in batch.candidates)
