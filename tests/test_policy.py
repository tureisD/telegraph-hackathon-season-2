"""W04 pure decision-policy acceptance tests.

Every record is synthetic and every host uses a reserved ``.test`` name or a
reserved documentation IP range.  The suite builds the documented demo
generation in a temporary state directory, injects the fixture clock and makes
no network request.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from threat_provider.policy import (
    DEFAULT_POLICY,
    Decision,
    Policy,
    SourceMatch,
    decide,
)
from threat_provider.store import (
    EvidenceMatch,
    GenerationStore,
    Snapshot,
    SourceRecord,
)
from threat_provider.urls import parse_url
from tools.sync_feeds import sync_from_fixtures

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_DIR = REPO_ROOT / "fixtures" / "feeds" / "demo"
FIXTURE_CLOCK = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
CLEAN_URL = "https://merchant.test/pay"
THRESHOLD_POLICY = Policy(
    policy_id="model-thresholds-test-v1",
    low_threshold=0.2,
    high_threshold=0.8,
)


class FixedModel:
    """A test-only model adapter with a frozen score and scope gate."""

    model_id = "test-only-model-v1"

    def __init__(self, score: float | None, *, accepts: bool = True) -> None:
        self._score = score
        self._accepts = accepts

    def accepts(self, parsed: object) -> bool:
        return self._accepts

    def score(self, parsed: object) -> float | None:
        return self._score


class SnapshotView:
    """A read-only wrapper that substitutes matches or source records."""

    def __init__(
        self,
        inner: Snapshot,
        *,
        matches: tuple[EvidenceMatch, ...] | None = None,
        records: object | None = None,
    ) -> None:
        self._inner = inner
        self._matches = matches
        self._records = records
        self.snapshot_id = inner.snapshot_id

    def source_details(self) -> object:
        if self._records is not None:
            return self._records
        return self._inner.source_details()

    def lookup(self, parsed: object, at: datetime) -> tuple[EvidenceMatch, ...]:
        if self._matches is not None:
            return self._matches
        return self._inner.lookup(parsed, at)  # type: ignore[arg-type]


@pytest.fixture(scope="session")
def demo_state(tmp_path_factory: pytest.TempPathFactory) -> Path:
    state_dir = tmp_path_factory.mktemp("w04-policy") / "state"
    sync_from_fixtures(DEMO_DIR, state_dir)
    return state_dir


@pytest.fixture
def snapshot(demo_state: Path) -> Snapshot:
    store = GenerationStore(demo_state, clock=lambda: FIXTURE_CLOCK)
    opened = store.open_snapshot()
    assert opened is not None
    yield opened
    opened.close()


def classify(
    snapshot: Snapshot,
    url: str,
    *,
    at: datetime = FIXTURE_CLOCK,
    policy: Policy = DEFAULT_POLICY,
    model: object | None = None,
) -> Decision:
    return decide(
        parsed=parse_url(url),
        snapshot=snapshot,
        policy=policy,
        at=at,
        model=model,  # type: ignore[arg-type]
    )


def iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# Demo cases
# ---------------------------------------------------------------------------


def test_exact_checkout_url_is_malicious(snapshot: Snapshot) -> None:
    decision = classify(snapshot, "https://checkout.test/a")

    assert decision.verdict == "Malicious"
    assert decision.detections == 1
    assert decision.matched_scope == "exact_url"
    assert decision.matched_sources == (
        SourceMatch(
            source_id="phishtank",
            scope="exact_url",
            checked_at=FIXTURE_CLOCK,
        ),
    )
    assert decision.reason_codes == ("exact_url_match", "fresh_abuse_match")


def test_fragment_is_part_of_the_exact_match_key(snapshot: Snapshot) -> None:
    hit = classify(snapshot, "https://checkout.test/a#step-2")
    miss = classify(snapshot, "https://checkout.test/a#step-3")

    assert hit.verdict == "Malicious"
    assert hit.matched_scope == "exact_url"
    assert miss.verdict == "Unknown"
    assert miss.detections == 0


def test_same_host_different_path_misses(snapshot: Snapshot) -> None:
    decision = classify(snapshot, "https://checkout.test/other")

    assert decision.verdict == "Unknown"
    assert decision.detections == 0
    assert decision.matched_sources == ()
    assert decision.matched_scope is None
    assert decision.reason_codes == ("no_fresh_match",)


def test_sibling_path_misses_exact_entry(snapshot: Snapshot) -> None:
    decision = classify(snapshot, "https://checkout.test/ab")

    assert decision.verdict == "Unknown"
    assert decision.detections == 0


def test_both_sources_flag_one_url(snapshot: Snapshot) -> None:
    decision = classify(snapshot, "https://both.test/pay")

    assert decision.verdict == "Malicious"
    assert decision.detections == 2
    assert decision.matched_scope == "mixed"
    assert [match.source_id for match in decision.matched_sources] == [
        "cert",
        "phishtank",
    ]
    assert {match.scope for match in decision.matched_sources} == {
        "domain",
        "exact_url",
    }
    assert decision.reason_codes == (
        "domain_match",
        "exact_url_match",
        "fresh_abuse_match",
    )


def test_cert_domain_covers_descendants_on_a_label_boundary(snapshot: Snapshot) -> None:
    descendant = classify(snapshot, "https://pay.both.test/checkout")
    suffix_only = classify(snapshot, "https://notboth.test/checkout")

    assert descendant.verdict == "Malicious"
    assert descendant.detections == 1
    assert descendant.matched_scope == "domain"
    assert suffix_only.verdict == "Unknown"
    assert suffix_only.detections == 0


def test_clean_merchant_misses(snapshot: Snapshot) -> None:
    decision = classify(snapshot, CLEAN_URL)

    assert decision.verdict == "Unknown"
    assert decision.detections == 0
    assert decision.reason_codes == ("no_fresh_match",)
    assert decision.source_check_times == (
        ("cert", iso(FIXTURE_CLOCK)),
        ("phishtank", iso(FIXTURE_CLOCK)),
    )


# ---------------------------------------------------------------------------
# Freshness
# ---------------------------------------------------------------------------


def test_expired_sources_contribute_no_matches(snapshot: Snapshot) -> None:
    expired_at = FIXTURE_CLOCK + timedelta(hours=4)
    decision = classify(snapshot, "https://checkout.test/a", at=expired_at)

    assert decision.verdict == "Unknown"
    assert decision.detections == 0
    assert decision.matched_sources == ()
    assert "required_evidence_stale_or_missing" in decision.reason_codes
    assert decision.source_check_times == (
        ("cert", iso(FIXTURE_CLOCK)),
        ("phishtank", iso(FIXTURE_CLOCK)),
    )
    health = {source.source_id: source for source in snapshot.source_health(expired_at)}
    assert health["cert"].status == "stale"
    assert health["phishtank"].status == "stale"


def test_fresh_adverse_hit_survives_another_required_source_being_stale(
    snapshot: Snapshot,
) -> None:
    # At +1h the CERT source (30 min limit) is stale while PhishTank (3 h) is
    # still fresh.  A fresh exact hit must remain Malicious.
    stale_cert_at = FIXTURE_CLOCK + timedelta(hours=1)
    decision = classify(snapshot, "https://checkout.test/a", at=stale_cert_at)

    assert decision.verdict == "Malicious"
    assert decision.detections == 1
    assert decision.matched_sources[0].source_id == "phishtank"
    assert "required_evidence_stale_or_missing" not in decision.reason_codes


def test_stale_domain_source_does_not_extend_to_a_fresh_exact_source(
    snapshot: Snapshot,
) -> None:
    stale_cert_at = FIXTURE_CLOCK + timedelta(hours=1)
    decision = classify(snapshot, "https://both.test/pay", at=stale_cert_at)

    assert decision.verdict == "Malicious"
    assert decision.detections == 1
    assert decision.matched_sources[0].source_id == "phishtank"


def test_naive_decision_instant_is_rejected(snapshot: Snapshot) -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        classify(
            snapshot,
            CLEAN_URL,
            at=datetime(2026, 11, 21, 12, 0),
        )


# ---------------------------------------------------------------------------
# Deduplication and scope selection
# ---------------------------------------------------------------------------


def test_distinct_source_dedupe_keeps_most_specific_scope(snapshot: Snapshot) -> None:
    rows = (
        EvidenceMatch(
            source_id="cert",
            scope="domain",
            key="both.test",
            checked_at=FIXTURE_CLOCK,
        ),
        EvidenceMatch(
            source_id="cert",
            scope="domain",
            key="pay.both.test",
            checked_at=FIXTURE_CLOCK,
        ),
        EvidenceMatch(
            source_id="cert",
            scope="exact_url",
            key="https://both.test/pay",
            checked_at=FIXTURE_CLOCK,
        ),
    )
    view = SnapshotView(snapshot, matches=rows)
    decision = classify(view, "https://both.test/pay")  # type: ignore[arg-type]

    assert decision.detections == 1
    assert decision.matched_sources == (
        SourceMatch(
            source_id="cert",
            scope="exact_url",
            checked_at=FIXTURE_CLOCK,
        ),
    )
    assert decision.matched_scope == "exact_url"


def test_multiple_domain_rows_for_one_source_count_once(snapshot: Snapshot) -> None:
    rows = (
        EvidenceMatch(
            source_id="cert",
            scope="domain",
            key="both.test",
            checked_at=FIXTURE_CLOCK,
        ),
        EvidenceMatch(
            source_id="cert",
            scope="domain",
            key="pay.both.test",
            checked_at=FIXTURE_CLOCK,
        ),
    )
    view = SnapshotView(snapshot, matches=rows)
    decision = classify(view, "https://pay.both.test/pay")  # type: ignore[arg-type]

    assert decision.detections == 1
    assert decision.matched_scope == "domain"


def test_two_sources_matching_the_same_key_count_twice(snapshot: Snapshot) -> None:
    rows = (
        EvidenceMatch(
            source_id="cert",
            scope="exact_url",
            key="https://shop.test/a",
            checked_at=FIXTURE_CLOCK,
        ),
        EvidenceMatch(
            source_id="phishtank",
            scope="exact_url",
            key="https://shop.test/a",
            checked_at=FIXTURE_CLOCK,
        ),
    )
    view = SnapshotView(snapshot, matches=rows)
    decision = classify(view, "https://shop.test/a")  # type: ignore[arg-type]

    assert decision.detections == 2
    assert decision.matched_scope == "exact_url"


# ---------------------------------------------------------------------------
# Internal record
# ---------------------------------------------------------------------------


def test_reason_codes_and_record_are_stable_and_do_not_leak_keys(
    snapshot: Snapshot,
) -> None:
    decision = classify(snapshot, "https://checkout.test/a")

    assert list(decision.reason_codes) == sorted(set(decision.reason_codes))
    record = decision.to_record()
    rendered = json.dumps(record)
    assert "checkout.test" not in rendered
    assert "https://" not in rendered
    assert set(record) == {
        "verdict",
        "reason_codes",
        "matched_sources",
        "matched_scope",
        "detections",
        "snapshot_id",
        "policy_id",
        "model_id",
        "decided_at",
        "source_check_times",
    }
    assert record["snapshot_id"] == snapshot.snapshot_id
    assert record["policy_id"] == DEFAULT_POLICY.policy_id
    assert record["model_id"] is None
    assert record["decided_at"] == iso(FIXTURE_CLOCK)
    assert record["detections"] == 1
    assert record["matched_sources"] == [
        {
            "source_id": "phishtank",
            "scope": "exact_url",
            "checked_at": iso(FIXTURE_CLOCK),
        }
    ]
    for source_id, checked_at in record["source_check_times"]:  # type: ignore[union-attr]
        assert source_id in {"cert", "phishtank"}
        assert checked_at is None or checked_at.endswith("Z")


def test_deterministic_same_inputs_are_equal(snapshot: Snapshot) -> None:
    first = classify(snapshot, "https://both.test/pay")
    second = classify(snapshot, "https://both.test/pay")

    assert first == second
    assert first.to_record() == second.to_record()


def test_source_check_times_include_absent_checks(snapshot: Snapshot) -> None:
    # A missing check time exists when a generation never fetched a source.
    records = tuple(
        record
        if record.source_id != "cert"
        else SourceRecord(
            source_id=record.source_id,
            scope=record.scope,
            required=record.required,
            stale_after_seconds=record.stale_after_seconds,
            checked_at=None,
            fetched_at=None,
            content_sha256=None,
            content_bytes=0,
            entry_count=0,
            etag=None,
            last_modified=None,
            last_result="unavailable",
            last_error_category="download_failed",
            last_error_at=FIXTURE_CLOCK,
        )
        for record in snapshot.source_details()
    )
    view = SnapshotView(snapshot, records=records, matches=())
    decision = classify(view, CLEAN_URL)  # type: ignore[arg-type]

    assert decision.verdict == "Unknown"
    assert ("cert", None) in decision.source_check_times
    assert decision.source_check_times[0] == ("cert", None)
    assert "required_evidence_stale_or_missing" in decision.reason_codes


# ---------------------------------------------------------------------------
# Frozen model thresholds
# ---------------------------------------------------------------------------


def test_baseline_never_emits_safe(snapshot: Snapshot) -> None:
    decision = classify(snapshot, CLEAN_URL)

    assert decision.verdict == "Unknown"
    assert decision.model_id is None


def test_model_below_low_threshold_is_safe(snapshot: Snapshot) -> None:
    model = FixedModel(0.199)
    decision = classify(
        snapshot, CLEAN_URL, policy=THRESHOLD_POLICY, model=model
    )

    assert decision.verdict == "Safe"
    assert decision.detections == 0
    assert decision.model_id == FixedModel.model_id
    assert decision.reason_codes == (
        "model_below_low_threshold",
        "no_fresh_match",
    )


def test_model_at_low_threshold_abstains(snapshot: Snapshot) -> None:
    decision = classify(
        snapshot,
        CLEAN_URL,
        policy=THRESHOLD_POLICY,
        model=FixedModel(0.2),
    )

    assert decision.verdict == "Unknown"
    assert "model_between_thresholds" in decision.reason_codes
    assert "model_below_low_threshold" not in decision.reason_codes


def test_model_between_thresholds_is_unknown(snapshot: Snapshot) -> None:
    decision = classify(
        snapshot,
        CLEAN_URL,
        policy=THRESHOLD_POLICY,
        model=FixedModel(0.5),
    )

    assert decision.verdict == "Unknown"
    assert decision.reason_codes == (
        "model_between_thresholds",
        "no_fresh_match",
    )


@pytest.mark.parametrize("score", [0.8, 0.95])
def test_model_at_or_above_high_threshold_is_suspicious(
    snapshot: Snapshot, score: float
) -> None:
    decision = classify(
        snapshot,
        CLEAN_URL,
        policy=THRESHOLD_POLICY,
        model=FixedModel(score),
    )

    assert decision.verdict == "Suspicious"
    assert decision.detections == 0
    assert decision.matched_sources == ()
    assert decision.reason_codes == (
        "model_above_high_threshold",
        "no_fresh_match",
    )


@pytest.mark.parametrize(
    "kwargs",
    [
        {"low_threshold": 0.2},
        {"high_threshold": 0.8},
        {"low_threshold": 0.8, "high_threshold": 0.2},
        {"low_threshold": 0.5, "high_threshold": 0.5},
        {"low_threshold": -0.1, "high_threshold": 0.8},
        {"low_threshold": 0.2, "high_threshold": 1.1},
        {"low_threshold": True, "high_threshold": 0.8},
        {"low_threshold": 0.2, "high_threshold": float("nan")},
    ],
)
def test_invalid_thresholds_are_rejected(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        Policy(policy_id="invalid", **kwargs)  # type: ignore[arg-type]


def test_model_unavailable_abstains(snapshot: Snapshot) -> None:
    decision = classify(
        snapshot,
        CLEAN_URL,
        policy=THRESHOLD_POLICY,
        model=FixedModel(None),
    )

    assert decision.verdict == "Unknown"
    assert decision.reason_codes == ("model_unavailable", "no_fresh_match")


@pytest.mark.parametrize(
    "score",
    [
        -0.1,
        -1.0,
        1.1,
        2.0,
        float("nan"),
        float("inf"),
        float("-inf"),
        True,
        False,
        "0.5",
        None,
    ],
)
def test_invalid_model_scores_abstain_without_a_favorable_verdict(
    snapshot: Snapshot, score: object
) -> None:
    decision = classify(
        snapshot,
        CLEAN_URL,
        policy=THRESHOLD_POLICY,
        model=FixedModel(score),  # type: ignore[arg-type]
    )

    assert decision.verdict == "Unknown"
    assert decision.verdict not in {"Safe", "Suspicious"}
    assert decision.detections == 0
    assert decision.reason_codes == ("model_unavailable", "no_fresh_match")


def test_model_score_exception_abstains(snapshot: Snapshot) -> None:
    class RaisingModel(FixedModel):
        def score(self, parsed: object) -> object:
            raise RuntimeError("scorer failed")

    decision = classify(
        snapshot,
        CLEAN_URL,
        policy=THRESHOLD_POLICY,
        model=RaisingModel(0.0),
    )

    assert decision.verdict == "Unknown"
    assert decision.reason_codes == ("model_unavailable", "no_fresh_match")


@pytest.mark.parametrize(
    ("score", "verdict"),
    [(0.0, "Safe"), (1.0, "Suspicious")],
)
def test_closed_probability_interval_is_accepted(
    snapshot: Snapshot, score: float, verdict: str
) -> None:
    decision = classify(
        snapshot,
        CLEAN_URL,
        policy=THRESHOLD_POLICY,
        model=FixedModel(score),
    )

    assert decision.verdict == verdict
    assert decision.detections == 0


def test_model_outside_scope_abstains(snapshot: Snapshot) -> None:
    decision = classify(
        snapshot,
        CLEAN_URL,
        policy=THRESHOLD_POLICY,
        model=FixedModel(0.0, accepts=False),
    )

    assert decision.verdict == "Unknown"
    assert decision.reason_codes == (
        "input_outside_model_scope",
        "no_fresh_match",
    )


def test_ip_literal_is_outside_model_scope_on_a_miss(snapshot: Snapshot) -> None:
    decision = classify(
        snapshot,
        "https://192.0.2.7/pay",
        policy=THRESHOLD_POLICY,
        model=FixedModel(0.0),
    )

    assert decision.verdict == "Unknown"
    assert decision.detections == 0
    assert decision.reason_codes == (
        "ip_literal_outside_model_scope",
        "no_fresh_match",
    )


def test_model_cannot_override_a_fresh_malicious_hit(snapshot: Snapshot) -> None:
    decision = classify(
        snapshot,
        "https://checkout.test/a",
        policy=THRESHOLD_POLICY,
        model=FixedModel(0.0),
    )

    assert decision.verdict == "Malicious"
    assert decision.detections == 1
    assert "model_below_low_threshold" not in decision.reason_codes


def test_stale_required_evidence_blocks_a_low_model_score(snapshot: Snapshot) -> None:
    decision = classify(
        snapshot,
        CLEAN_URL,
        at=FIXTURE_CLOCK + timedelta(hours=4),
        policy=THRESHOLD_POLICY,
        model=FixedModel(0.0),
    )

    assert decision.verdict == "Unknown"
    assert "required_evidence_stale_or_missing" in decision.reason_codes
    assert "model_below_low_threshold" not in decision.reason_codes


def test_model_without_frozen_thresholds_is_unavailable(snapshot: Snapshot) -> None:
    decision = classify(
        snapshot,
        CLEAN_URL,
        policy=DEFAULT_POLICY,
        model=FixedModel(0.0),
    )

    assert decision.verdict == "Unknown"
    assert "model_unavailable" in decision.reason_codes
