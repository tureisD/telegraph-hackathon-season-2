"""Card I: admission integrity for scored events, splits and accounting.

These tests are offline and use reserved ``.test`` fixtures only.  They cover
the two reproduced failures in the empirical loader:

* duplicate aliases were collapsed before split leakage was checked, so file
  order decided whether the train or the blind assignment survived; and
* rows with different decision instants and pinned generations collapsed into
  one case because the key omitted the frozen decision context.

Every duplicate pair runs in both file orders.  A cross-split duplicate must
raise the same named error in either order, an invalid row must never displace
a valid alias, and the original ten-case empirical fixture must still admit ten
cases.
"""

from __future__ import annotations

import json
import socket
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import pytest

from evaluation.dataset import (
    SCORED_EVENT_KEY_DESCRIPTION,
    SCORED_EVENT_KEY_FIELDS,
    ConflictingLabelError,
    CrossSplitDuplicateError,
    ExactDuplicateError,
    NoAdmissibleCasesError,
    load_empirical_manifest,
    load_manifest,
)
from evaluation.splits import SplitLeakageError
from threat_provider.urls import parse_url

REPO_ROOT = Path(__file__).resolve().parents[1]
ADMISSION_FIXTURES = REPO_ROOT / "fixtures" / "evaluation"
EMPIRICAL = ADMISSION_FIXTURES / "empirical.jsonl"
PINNED_SNAPSHOT_ID = "snap-20261121T120000Z-01d6f6e9d9"
T2_SNAPSHOT_ID = "snap-20261122T120000Z-dfa182dbca"

Loader = Callable[..., Any]

BOTH_LOADERS: tuple[Loader, ...] = (load_empirical_manifest, load_manifest)


def fixture_rows(name: str) -> list[dict[str, Any]]:
    path = ADMISSION_FIXTURES / name
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def ordered_copy(
    tmp_path: Path, name: str, rows: list[dict[str, Any]], *, reverse: bool
) -> Path:
    """Write the focused fixture in the requested row order."""

    ordered = list(reversed(rows)) if reverse else list(rows)
    suffix = "-reversed" if reverse else ""
    path = tmp_path / f"{Path(name).stem}{suffix}.jsonl"
    path.write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in ordered) + "\n",
        encoding="utf-8",
    )
    return path


# ---------------------------------------------------------------------------
# Cross-split duplicates
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("loader", BOTH_LOADERS, ids=lambda fn: fn.__name__)
@pytest.mark.parametrize("reverse", [False, True], ids=["as-written", "reversed"])
def test_cross_split_duplicate_raises_named_error_in_both_orders(
    tmp_path: Path, loader: Loader, reverse: bool
) -> None:
    rows = fixture_rows("admission-cross-split-pair.jsonl")
    path = ordered_copy(
        tmp_path, "admission-cross-split-pair.jsonl", rows, reverse=reverse
    )

    with pytest.raises(CrossSplitDuplicateError) as caught:
        loader(path, require_reserved_test_domains=True)

    error = caught.value
    assert type(error) is CrossSplitDuplicateError
    assert error.reason == "duplicate_event_across_splits"
    assert len(error.duplicates) == 1
    duplicate = error.duplicates[0]
    assert duplicate.splits == ("train", "blind")
    assert duplicate.case_ids == (
        "admission-cross-blind",
        "admission-cross-train",
    )
    assert duplicate.event.canonical_url == "https://duplicate-event.test/pay"
    # A free-text or URL locator must not leak into the public message.
    assert "duplicate-event.test" not in str(error)
    assert str(path) not in str(error)


@pytest.mark.parametrize("exact_policy", ["collapse", "keep", "error"])
@pytest.mark.parametrize("reverse", [False, True], ids=["as-written", "reversed"])
def test_cross_split_duplicate_is_always_named_even_with_leakage_allowed(
    tmp_path: Path, exact_policy: str, reverse: bool
) -> None:
    rows = fixture_rows("admission-cross-split-pair.jsonl")
    path = ordered_copy(
        tmp_path, "admission-cross-split-pair.jsonl", rows, reverse=reverse
    )

    with pytest.raises(CrossSplitDuplicateError) as caught:
        load_empirical_manifest(
            path,
            exact_duplicate_policy=exact_policy,
            allow_leakage=True,
            require_reserved_test_domains=True,
        )

    assert caught.value.reason == "duplicate_event_across_splits"


# ---------------------------------------------------------------------------
# Same-context aliases versus distinct dated decisions
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("loader", BOTH_LOADERS, ids=lambda fn: fn.__name__)
@pytest.mark.parametrize("reverse", [False, True], ids=["as-written", "reversed"])
def test_same_context_canonical_aliases_collapse_deterministically(
    tmp_path: Path, loader: Loader, reverse: bool
) -> None:
    rows = fixture_rows("admission-alias-collapse-pair.jsonl")
    path = ordered_copy(
        tmp_path, "admission-alias-collapse-pair.jsonl", rows, reverse=reverse
    )

    result = loader(path, require_reserved_test_domains=True)

    assert result.original_row_count == 2
    assert result.admitted_count == 1
    assert result.excluded_count == 0
    assert result.collapsed_count == 1
    assert result.reconciles is True
    assert result.leakage.has_leakage is False

    assert [case.case_id for case in result.cases] == ["admission-alias-a"]
    assert len(result.exact_duplicates) == 1
    group = result.exact_duplicates[0]
    assert group.url == "https://alias-event.test/%E2%82%AC"
    assert group.case_ids == ("admission-alias-a", "admission-alias-b")
    assert group.kept_case_id == "admission-alias-a"
    assert group.split == "train"
    assert group.campaigns == ("campaign-admission-alias",)
    assert group.decision_at == "2026-11-21T12:15:00+00:00"
    assert group.snapshot_id == PINNED_SNAPSHOT_ID
    assert group.policy_id == "baseline-feed-only-v1"


@pytest.mark.parametrize("reverse", [False, True], ids=["as-written", "reversed"])
def test_distinct_dated_decisions_are_preserved_as_separate_cases(
    tmp_path: Path, reverse: bool
) -> None:
    rows = fixture_rows("admission-distinct-decisions-pair.jsonl")
    path = ordered_copy(
        tmp_path, "admission-distinct-decisions-pair.jsonl", rows, reverse=reverse
    )

    result = load_empirical_manifest(
        path, require_reserved_test_domains=True
    )

    assert result.original_row_count == 2
    assert result.admitted_count == 2
    assert result.excluded_count == 0
    assert result.collapsed_count == 0
    assert result.reconciles is True
    assert result.exact_duplicates == ()
    assert {case.case_id for case in result.cases} == {
        "admission-dated-t1",
        "admission-dated-t2",
    }
    by_id = {case.case_id: case for case in result.cases}
    assert by_id["admission-dated-t1"].decision_at == datetime(
        2026, 11, 21, 12, 15, tzinfo=timezone.utc
    )
    assert by_id["admission-dated-t1"].snapshot_id == PINNED_SNAPSHOT_ID
    assert by_id["admission-dated-t2"].decision_at == datetime(
        2026, 11, 22, 12, 15, tzinfo=timezone.utc
    )
    assert by_id["admission-dated-t2"].snapshot_id == T2_SNAPSHOT_ID
    assert (
        by_id["admission-dated-t1"].scored_event_key
        != by_id["admission-dated-t2"].scored_event_key
    )
    assert result.decision_times == (
        datetime(2026, 11, 21, 12, 15, tzinfo=timezone.utc),
        datetime(2026, 11, 22, 12, 15, tzinfo=timezone.utc),
    )
    assert result.snapshot_ids == (PINNED_SNAPSHOT_ID, T2_SNAPSHOT_ID)


@pytest.mark.parametrize("reverse", [False, True], ids=["as-written", "reversed"])
def test_policy_identity_is_part_of_the_scored_event(
    tmp_path: Path, reverse: bool
) -> None:
    base = fixture_rows("admission-alias-collapse-pair.jsonl")[0]
    rows = [
        dict(base, case_id="admission-policy-a"),
        dict(
            base,
            case_id="admission-policy-b",
            policy_id="baseline-feed-only-v2",
        ),
    ]
    path = ordered_copy(
        tmp_path, "admission-policy-pair.jsonl", rows, reverse=reverse
    )

    result = load_empirical_manifest(
        path, require_reserved_test_domains=True
    )

    assert result.original_row_count == 2
    assert result.admitted_count == 2
    assert result.collapsed_count == 0
    assert result.excluded_count == 0
    assert result.reconciles is True
    assert result.exact_duplicates == ()
    assert result.decision_policy_ids == (
        "baseline-feed-only-v1",
        "baseline-feed-only-v2",
    )


def test_scored_event_key_interface_is_stable() -> None:
    assert SCORED_EVENT_KEY_FIELDS == (
        "canonical_url",
        "label",
        "observation_time",
        "decision_at",
        "snapshot_id",
        "policy_id",
    )
    assert SCORED_EVENT_KEY_DESCRIPTION == " + ".join(SCORED_EVENT_KEY_FIELDS)
    assert set(SCORED_EVENT_KEY_FIELDS) <= {
        "canonical_url",
        "label",
        "observation_time",
        "decision_at",
        "snapshot_id",
        "policy_id",
    }


# ---------------------------------------------------------------------------
# Invalid rows cannot displace valid aliases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("loader", BOTH_LOADERS, ids=lambda fn: fn.__name__)
@pytest.mark.parametrize("reverse", [False, True], ids=["as-written", "reversed"])
def test_invalid_group_cannot_displace_valid_alias(
    tmp_path: Path, loader: Loader, reverse: bool
) -> None:
    rows = fixture_rows("admission-invalid-displacement-pair.jsonl")
    path = ordered_copy(
        tmp_path,
        "admission-invalid-displacement-pair.jsonl",
        rows,
        reverse=reverse,
    )

    result = loader(path, require_reserved_test_domains=True)

    assert result.original_row_count == 2
    assert result.admitted_count == 1
    assert result.excluded_count == 1
    assert result.collapsed_count == 0
    assert result.reconciles is True
    assert [case.case_id for case in result.cases] == ["admission-valid-group"]
    assert result.exclusion_reason_counts == {"group_mismatch": 1}
    exclusion = result.exclusions[0]
    assert exclusion.case_id == "admission-invalid-group"
    assert exclusion.field == "group"
    assert result.exact_duplicates == ()


@pytest.mark.parametrize("reverse", [False, True], ids=["as-written", "reversed"])
def test_invalid_decision_context_cannot_displace_valid_alias(
    tmp_path: Path, reverse: bool
) -> None:
    rows = fixture_rows("admission-invalid-decision-pair.jsonl")
    path = ordered_copy(
        tmp_path, "admission-invalid-decision-pair.jsonl", rows, reverse=reverse
    )

    result = load_empirical_manifest(
        path, require_reserved_test_domains=True
    )

    assert result.original_row_count == 2
    assert result.admitted_count == 1
    assert result.excluded_count == 1
    assert result.collapsed_count == 0
    assert result.reconciles is True
    assert [case.case_id for case in result.cases] == [
        "admission-decision-valid"
    ]
    assert result.exclusion_reason_counts == {"observation_after_decision": 1}
    assert result.exclusions[0].case_id == "admission-decision-invalid"


@pytest.mark.parametrize("reverse", [False, True], ids=["as-written", "reversed"])
@pytest.mark.parametrize("field", ["decision_at", "snapshot_id"])
def test_missing_empirical_context_cannot_displace_valid_alias(
    tmp_path: Path, field: str, reverse: bool
) -> None:
    rows = fixture_rows("admission-alias-collapse-pair.jsonl")
    del rows[0][field]
    path = ordered_copy(
        tmp_path,
        f"admission-missing-{field}-pair.jsonl",
        rows,
        reverse=reverse,
    )

    result = load_empirical_manifest(
        path, require_reserved_test_domains=True
    )

    assert result.original_row_count == 2
    assert result.admitted_count == 1
    assert result.excluded_count == 1
    assert result.collapsed_count == 0
    assert result.reconciles is True
    assert [case.case_id for case in result.cases] == ["admission-alias-b"]
    assert result.exclusion_reason_counts == {f"missing_{field}": 1}
    assert result.exclusions[0].field == field


def test_campaign_assignment_on_a_collapsed_alias_is_still_checked(
    tmp_path: Path,
) -> None:
    rows = fixture_rows("admission-alias-collapse-pair.jsonl")
    rows[1]["campaign"] = "campaign-hidden-leak"
    rows.append(
        dict(
            rows[0],
            case_id="admission-other-blind",
            url="https://other-event.test/pay",
            label="dangerous",
            observation_time="2026-11-21T12:06:00Z",
            decision_at="2026-11-21T12:16:00Z",
            campaign="campaign-hidden-leak",
            group="other-event.test",
            split="blind",
            expected_verdict="Malicious",
        )
    )
    path = ordered_copy(
        tmp_path, "admission-hidden-campaign-leak.jsonl", rows, reverse=False
    )

    with pytest.raises(SplitLeakageError) as caught:
        load_empirical_manifest(path, require_reserved_test_domains=True)

    campaign_leaks = caught.value.leakage.campaign_leaks
    assert [leak.value for leak in campaign_leaks] == ["campaign-hidden-leak"]
    assert campaign_leaks[0].splits == ("train", "blind")
    assert "admission-alias-b" in campaign_leaks[0].case_ids


def test_original_invalid_collapsed_and_admitted_counts_reconcile(
    tmp_path: Path,
) -> None:
    rows = fixture_rows("admission-alias-collapse-pair.jsonl") + fixture_rows(
        "admission-invalid-displacement-pair.jsonl"
    )
    path = ordered_copy(
        tmp_path, "admission-accounting.jsonl", rows, reverse=False
    )

    result = load_empirical_manifest(
        path, require_reserved_test_domains=True
    )

    assert result.original_row_count == 4
    assert result.admitted_count == 2
    assert result.excluded_count == 1
    assert result.collapsed_count == 1
    assert (
        result.admitted_count + result.excluded_count + result.collapsed_count
        == result.original_row_count
    )
    assert result.reconciles is True
    assert result.exclusion_reason_counts == {"group_mismatch": 1}


# ---------------------------------------------------------------------------
# Canonical aliases and conflicting labels
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("loader", BOTH_LOADERS, ids=lambda fn: fn.__name__)
@pytest.mark.parametrize("reverse", [False, True], ids=["as-written", "reversed"])
def test_conflicting_labels_on_canonical_aliases_raise_in_both_orders(
    tmp_path: Path, loader: Loader, reverse: bool
) -> None:
    rows = fixture_rows("admission-label-conflict-pair.jsonl")
    path = ordered_copy(
        tmp_path, "admission-label-conflict-pair.jsonl", rows, reverse=reverse
    )

    with pytest.raises(ConflictingLabelError) as caught:
        loader(path, require_reserved_test_domains=True)

    assert len(caught.value.groups) == 1
    group = caught.value.groups[0]
    assert group.canonical_url == "https://conflict-event.test/%E2%82%AC"
    assert group.labels == ("benign", "dangerous")
    assert group.case_ids == (
        "admission-conflict-benign",
        "admission-conflict-dangerous",
    )
    assert group.contradictory is True


def test_alias_duplicates_with_different_events_are_not_exact_duplicates(
    tmp_path: Path,
) -> None:
    """Same URL and label, different observation time: two real observations."""

    rows = fixture_rows("admission-alias-collapse-pair.jsonl")
    second = dict(
        rows[1],
        case_id="admission-alias-later",
        observation_time="2026-11-21T12:06:00Z",
        label_time="2026-11-21T18:00:00Z",
    )
    path = ordered_copy(
        tmp_path,
        "admission-alias-different-times.jsonl",
        [rows[0], second],
        reverse=False,
    )

    result = load_empirical_manifest(
        path, require_reserved_test_domains=True
    )

    assert result.admitted_count == 2
    assert result.collapsed_count == 0
    assert result.reconciles is True
    assert result.exact_duplicates == ()


# ---------------------------------------------------------------------------
# Existing behavior remains reproducible
# ---------------------------------------------------------------------------


def test_existing_empirical_fixture_still_admits_all_ten_cases() -> None:
    result = load_empirical_manifest(
        EMPIRICAL, require_reserved_test_domains=True
    )

    assert result.original_row_count == 10
    assert result.admitted_count == 10
    assert result.excluded_count == 0
    assert result.collapsed_count == 0
    assert result.reconciles is True
    assert result.snapshot_ids == (PINNED_SNAPSHOT_ID, T2_SNAPSHOT_ID)
    assert result.decision_time_min == datetime(
        2026, 11, 21, 12, 15, tzinfo=timezone.utc
    )
    assert result.decision_time_max == datetime(
        2026, 11, 22, 12, 21, tzinfo=timezone.utc
    )
    assert len(result.conflicting_labels) == 1
    assert result.conflicting_labels[0].contradictory is False
    assert all(
        case.decision_at is not None and case.observation_time <= case.decision_at
        for case in result.cases
    )


def test_exact_duplicate_error_policy_still_reports_the_groups(
    tmp_path: Path,
) -> None:
    rows = fixture_rows("admission-alias-collapse-pair.jsonl")
    path = ordered_copy(
        tmp_path, "admission-alias-error-policy.jsonl", rows, reverse=False
    )

    with pytest.raises(ExactDuplicateError) as caught:
        load_empirical_manifest(path, exact_duplicate_policy="error")

    assert caught.value.groups[0].case_ids == (
        "admission-alias-a",
        "admission-alias-b",
    )


# ---------------------------------------------------------------------------
# Offline and reserved-data boundaries
# ---------------------------------------------------------------------------


def test_admission_fixtures_use_reserved_test_hosts_only() -> None:
    paths = sorted(ADMISSION_FIXTURES.glob("admission-*.jsonl"))
    assert paths
    for path in paths:
        for row in fixture_rows(path.name):
            parsed = parse_url(row["url"])
            assert parsed.hostname == "test" or parsed.hostname.endswith(".test")


def test_admission_loaders_make_no_network_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(urllib.request, "urlopen", forbidden)

    alias_path = ordered_copy(
        tmp_path,
        "admission-alias-collapse-pair.jsonl",
        fixture_rows("admission-alias-collapse-pair.jsonl"),
        reverse=False,
    )
    assert load_empirical_manifest(alias_path).admitted_count == 1
    assert load_manifest(alias_path).admitted_count == 1

    empirical = load_empirical_manifest(EMPIRICAL)
    assert empirical.admitted_count == 10


def test_no_admissible_empirical_row_still_raises_with_counts(
    tmp_path: Path,
) -> None:
    rows = fixture_rows("admission-invalid-decision-pair.jsonl")
    # Both rows decide before their own observation.
    rows = [
        dict(row, decision_at="2026-11-21T12:00:00Z") for row in rows
    ]
    path = ordered_copy(
        tmp_path, "admission-all-invalid.jsonl", rows, reverse=False
    )

    with pytest.raises(NoAdmissibleCasesError) as caught:
        load_empirical_manifest(path)

    assert caught.value.original_rows == 2
    assert caught.value.reasons == {"observation_after_decision": 2}
