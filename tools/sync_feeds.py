"""Publish an immutable feed generation from fixtures or configured vendors.

Fixture mode is the offline demo and test path::

    python -m tools.sync_feeds --fixture-dir fixtures/feeds/demo --state-dir .local/demo

It reads only the fixture directory, makes no network request and publishes a
synthetic generation.  ``sync_from_fixtures`` is the function API used by
tests, so they never need to spawn a process.

Operational mode is the scheduled refresh path::

    python -m tools.sync_feeds --mode operational --state-dir /var/lib/telegraph \
        --source cert --allow-network

It never accepts ``--fixture-dir``, always publishes ``synthetic=False`` and
requires an explicit ``--allow-network`` flag.  PhishTank additionally requires
``--allow-phishtank`` and either an app key or an explicit operator permission
statement; without both it is reported as disabled and is not contacted.

The refresh plan captures the pre-fetch generation id.  If ``current.json`` is
removed while the fetch is in flight, publication aborts with
``refresh_plan_previous_missing`` (exit 2) instead of installing a generation
that omits the unselected source.  A fresh process that finds immutable
generation files but no pointer fails the same way before fetching, so repeated
scheduled retries cannot replace recoverable evidence.  Immutable generations
and the absent pointer state are preserved.  If a pointer was published before,
restore its exact bytes through the explicit recovery action, then rerun the
refresh; the error summary reports ``retry: "restore_current_pointer"`` and
``recovery: "explicit_pointer_restoration"``.  If the first pointer publication
was interrupted and no pointer ever existed, do not adopt the orphan files:
preserve the old directory and initialize a separate clean state as documented
in ``docs/feed-operations.md``.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from threat_provider import feeds
from threat_provider.feeds import ensure_aware_utc
from threat_provider.store import (
    EntryInput,
    GenerationStore,
    RefreshPlan,
    SnapshotError,
    SourceRecord,
    SourceUpdate,
    publish_generation,
)

MODE_FIXTURE = "fixture"
MODE_OPERATIONAL = "operational"
PHISHTANK_KEY_ENV = "TELEGRAPH_PHISHTANK_KEY"
SOURCE_IDS = tuple(sorted(feeds.LIVE_CONFIGS))
PHISHTANK_KEY_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


class FeedSyncError(RuntimeError):
    """A refresh precondition or publication failure with a stable category."""

    def __init__(
        self,
        category: str,
        detail: str = "",
        *,
        summary: Mapping[str, Any] | None = None,
    ) -> None:
        self.category = category
        self.detail = detail
        self.summary = dict(summary) if summary else {}
        super().__init__(f"{category}: {detail}" if detail else category)


# ---------------------------------------------------------------------------
# Shared source-update helpers
# ---------------------------------------------------------------------------


def _failed_update(
    source: feeds.SourceConfig | SourceRecord,
    *,
    attempted_at: datetime,
    error_category: str,
) -> SourceUpdate:
    """Carry a source's previous successful state forward.

    ``SourceRecord`` is accepted as well as ``SourceConfig`` so a previously
    published source that is no longer selected can be retained without a
    synthetic placeholder.
    """

    return SourceUpdate(
        source_id=source.source_id,
        scope=source.scope,
        required=source.required,
        stale_after_seconds=source.stale_after_seconds,
        result="failed",
        error_category=error_category,
        attempted_at=attempted_at,
    )


def _prior_is_verified(record: SourceRecord | None) -> bool:
    """True only for a prior successful check with content to retain."""

    return (
        record is not None
        and record.checked_at is not None
        and record.content_sha256 is not None
    )


def _source_report(
    source_id: str,
    attempt: str,
    *,
    previous_count: int | None = None,
    count: int | None = None,
    parsed: feeds.ParsedFeed | None = None,
    error_category: str | None = None,
    error_detail: str | None = None,
    metrics: Mapping[str, int] | None = None,
    config: feeds.SourceConfig | None = None,
) -> dict[str, Any]:
    report: dict[str, Any] = {
        "source_id": source_id,
        "attempt": attempt,
    }
    if error_category is not None:
        report["error_category"] = error_category
    if error_detail:
        report["error_detail"] = error_detail
    if metrics:
        report.update(metrics)
    if parsed is not None:
        report["total_rows"] = parsed.total_rows
        report["invalid_rows"] = parsed.invalid_rows
        report["skipped_rows"] = parsed.skipped_rows
        report["invalid_rows_allowed"] = parsed.invalid_rows_allowed
    if previous_count is not None:
        report["previous_count"] = previous_count
    if count is not None:
        report["count"] = count
    if previous_count is not None and count is not None:
        report["count_change"] = count - previous_count
        if (
            config is not None
            and config.max_drop_fraction is not None
            and previous_count > 0
        ):
            floor = previous_count * (1.0 - config.max_drop_fraction)
            if count < floor:
                # Advisory only: an out-of-date count must never cause a newer
                # successful observation to be rejected or overwritten.
                report["advisory"] = "anomalous_count_drop"
    return report


def _merge_source_reports(
    published_sources: Sequence[Mapping[str, Any]],
    reports: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {
        str(source["source_id"]): dict(source) for source in published_sources
    }
    for source_id, report in reports.items():
        target = merged.setdefault(source_id, {"source_id": source_id})
        for key, value in report.items():
            if key != "source_id":
                target[key] = value
    return [merged[source_id] for source_id in sorted(merged)]


# ---------------------------------------------------------------------------
# Fixture mode
# ---------------------------------------------------------------------------


def sync_from_fixtures(
    fixture_dir: str | Path,
    state_dir: str | Path,
    *,
    keep_generations: int = 5,
) -> dict[str, object]:
    """Parse one fixture generation, publish it and return a JSON-ready summary."""

    # A fixture must never replace operational evidence, even when its clock is
    # newer.  The store repeats this check under the writer lock, so a writer
    # that changes the pointer after this check still cannot be bypassed.
    previous_counts: dict[str, int] = {}
    store = GenerationStore(state_dir)
    previous = store.open_snapshot()
    if previous is not None:
        try:
            if not previous.synthetic:
                raise FeedSyncError(
                    "operational_state_rejected",
                    "fixture mode refuses to replace an operational generation",
                    summary={
                        "published": False,
                        "mode": MODE_FIXTURE,
                        "synthetic": True,
                        "prior_generation": "operational",
                    },
                )
            previous_counts = {
                record.source_id: record.entry_count
                for record in previous.source_details()
            }
        finally:
            previous.close()

    plan = feeds.load_demo_plan(fixture_dir)

    updates: list[SourceUpdate] = []
    for source in plan.sources:
        if source.result == "downloaded":
            try:
                prepared = feeds.prepare_demo_source(
                    source,
                    fixture_dir,
                    previous_count=previous_counts.get(source.config.source_id),
                )
            except feeds.FeedError as exc:
                updates.append(
                    _failed_update(
                        source.config,
                        attempted_at=plan.fixture_clock,
                        error_category=exc.category,
                    )
                )
                continue
            updates.append(
                SourceUpdate(
                    source_id=source.config.source_id,
                    scope=source.config.scope,
                    required=source.config.required,
                    stale_after_seconds=source.config.stale_after_seconds,
                    result="downloaded",
                    checked_at=source.checked_at,
                    fetched_at=prepared.fetched_at,
                    entries=tuple(
                        EntryInput(
                            key=entry.key,
                            source_timestamp=entry.source_timestamp,
                        )
                        for entry in prepared.entries
                    ),
                    content_sha256=prepared.content_sha256,
                    content_bytes=prepared.content_bytes,
                    etag=prepared.etag,
                    last_modified=prepared.last_modified,
                )
            )
        elif source.result == "unchanged":
            updates.append(
                SourceUpdate(
                    source_id=source.config.source_id,
                    scope=source.config.scope,
                    required=source.config.required,
                    stale_after_seconds=source.config.stale_after_seconds,
                    result="unchanged",
                    checked_at=source.checked_at,
                    etag=source.etag,
                    last_modified=source.last_modified,
                )
            )
        else:
            updates.append(
                _failed_update(
                    source.config,
                    attempted_at=plan.fixture_clock,
                    error_category=source.error_category or "download_failed",
                )
            )

    try:
        return publish_generation(
            state_dir,
            updates,
            created_at=plan.fixture_clock,
            synthetic=plan.synthetic,
            fixture_clock=plan.fixture_clock,
            keep_generations=keep_generations,
            reject_operational_prior=True,
        )
    except SnapshotError as exc:
        if "fixture_over_operational_state" in str(exc):
            raise FeedSyncError(
                "operational_state_rejected",
                "fixture mode refuses to replace an operational generation",
                summary={
                    "published": False,
                    "mode": MODE_FIXTURE,
                    "synthetic": True,
                    "prior_generation": "operational",
                },
            ) from None
        if "prior_generation_unreadable" in str(exc):
            # The pointer exists but could not be read under the writer lock.
            # Treating it as an empty state would replace evidence this process
            # never proved was absent.
            raise FeedSyncError(
                "prior_generation_unreadable",
                "the current generation could not be read; no publication occurred",
                summary={
                    "published": False,
                    "mode": MODE_FIXTURE,
                    "synthetic": True,
                    "prior_generation": "unreadable",
                    "publication": "aborted",
                    "retry": "rerun_refresh",
                },
            ) from None
        raise


# ---------------------------------------------------------------------------
# Operational mode
# ---------------------------------------------------------------------------


def _phishtank_endpoint(config: feeds.SourceConfig, key: str) -> str:
    """Build the documented app-key endpoint without ever logging the key."""

    if not isinstance(key, str) or PHISHTANK_KEY_PATTERN.fullmatch(key) is None:
        raise FeedSyncError("phishtank_key_invalid", "configured app key is not valid")
    endpoint = f"https://data.phishtank.com/data/{key}/online-valid.json"
    try:
        feeds.validate_endpoint(config, endpoint)
    except feeds.FeedError:
        raise FeedSyncError(
            "phishtank_key_invalid", "configured app key is not allowed"
        ) from None
    return endpoint


def _disabled_sources(
    selected: Sequence[str],
    *,
    allow_phishtank: bool,
    phishtank_key: str | None,
    phishtank_access_confirmed: bool,
) -> dict[str, str]:
    disabled: dict[str, str] = {}
    if "phishtank" not in selected:
        return disabled
    if not allow_phishtank:
        disabled["phishtank"] = "explicit_opt_in_required"
    elif phishtank_key is None and not phishtank_access_confirmed:
        disabled["phishtank"] = "no_configured_key_or_permission"
    return disabled


def _coverage(
    selected: Sequence[str],
    disabled: Mapping[str, str],
) -> tuple[str, str, list[str]]:
    enabled = [source_id for source_id in selected if source_id not in disabled]
    if enabled == ["cert"]:
        coverage = "cert-only"
        note = "CERT-only coverage"
    elif enabled == ["phishtank"]:
        coverage = "phishtank-only"
        note = "PhishTank-only coverage"
    elif set(enabled) == {"cert", "phishtank"}:
        coverage = "cert+phishtank"
        note = "CERT and PhishTank coverage"
    else:
        coverage = "none"
        note = "No source coverage"
    if "phishtank" not in selected:
        note += "; PhishTank not selected"
    elif "phishtank" in disabled:
        note += f"; PhishTank disabled: {disabled['phishtank']}"
    return coverage, note, enabled


def _base_summary(
    *,
    selected: Sequence[str],
    disabled: Mapping[str, str],
    enabled: Sequence[str],
    coverage: str,
    coverage_note: str,
    allow_network: bool,
    configs: Mapping[str, feeds.SourceConfig],
) -> dict[str, Any]:
    return {
        "published": False,
        "mode": MODE_OPERATIONAL,
        "synthetic": False,
        "network_allowed": bool(allow_network),
        "selected_sources": list(selected),
        "enabled_sources": list(enabled),
        "coverage": coverage,
        "coverage_note": coverage_note,
        "source_state": {
            source_id: ("disabled" if source_id in disabled else "enabled")
            for source_id in selected
        },
        "disabled_sources": [
            {"source_id": source_id, "reason": reason}
            for source_id, reason in sorted(disabled.items())
        ],
        "cadence_seconds": {
            source_id: configs[source_id].cadence_seconds for source_id in selected
        },
    }


def _previous_missing_error(
    summary: Mapping[str, Any],
    *,
    expected_snapshot_id: str | None,
) -> FeedSyncError:
    """Build the stable pointer-loss failure without exposing state details."""

    payload: dict[str, Any] = {
        **summary,
        "prior_generation": "missing",
        "publication": "aborted",
        "retry": "restore_current_pointer",
        "recovery": "explicit_pointer_restoration",
        "refresh_plan": {
            "expected_snapshot_id": expected_snapshot_id,
            "status": "previous_missing",
        },
    }
    if expected_snapshot_id is None:
        # A fresh process cannot know whether a pointer was ever published.
        # Keep the restore hint, but name the only safe alternative when the
        # history proves the first pointer publication was interrupted.
        payload["recovery_if_never_published"] = "initialize_clean_state"
    return FeedSyncError(
        "refresh_plan_previous_missing",
        "the generation this refresh expected is no longer published; "
        "no publication occurred",
        summary=payload,
    )


def sync_operational(
    state_dir: str | Path,
    *,
    sources: Sequence[str],
    allow_network: bool,
    allow_phishtank: bool = False,
    phishtank_key: str | None = None,
    phishtank_access_confirmed: bool = False,
    clock: Callable[[], datetime] = feeds.utc_now,
    opener_factory: Callable[
        [feeds.SourceConfig], Callable[[Any, float], Any]
    ]
    | None = None,
    configs: Mapping[str, feeds.SourceConfig] | None = None,
    timeout: float = 15.0,
    keep_generations: int = 5,
) -> dict[str, object]:
    """Refresh selected vendor sources and publish one real generation.

    ``opener_factory`` and ``configs`` are test seams.  Production callers
    leave them unset.  Network access still requires ``allow_network=True`` so
    a misconfigured scheduler fails closed instead of fetching during an
    offline test or demo.

    The publication plan records the pre-fetch snapshot id.  If that pointer is
    removed while a fetch is in flight, publication raises
    ``FeedSyncError("refresh_plan_previous_missing")`` without creating a
    replacement pointer; the summary names the explicit pointer recovery before
    a retry.  A later process that finds no pointer but immutable generation
    files still present fails the same way before fetching, so scheduled retries
    cannot initialize a replacement generation over recoverable evidence.  A
    first refresh of a genuinely empty store has no expected prior generation
    and still publishes normally.  A never-published store left with orphan
    immutable files is recovered in a separate clean state directory; this
    function never adopts those files as authoritative.
    """

    if not callable(clock):
        raise TypeError("clock must be callable")
    if isinstance(keep_generations, bool) or not isinstance(keep_generations, int):
        raise ValueError("keep_generations must be an integer")
    if keep_generations < 1:
        raise ValueError("keep_generations must be at least one")
    if timeout <= 0:
        raise ValueError("timeout must be positive")

    selected: list[str] = []
    for source_id in sources:
        if not isinstance(source_id, str) or source_id not in feeds.LIVE_CONFIGS:
            raise FeedSyncError("unsupported_source", "selected source is not configured")
        if source_id not in selected:
            selected.append(source_id)
    if not selected:
        raise FeedSyncError("no_sources_selected", "select at least one source")

    active_configs = dict(feeds.LIVE_CONFIGS)
    if configs is not None:
        for source_id, config in configs.items():
            if source_id not in feeds.LIVE_CONFIGS or config.source_id != source_id:
                raise FeedSyncError("invalid_source_config", "source configuration is invalid")
            if config.synthetic:
                raise FeedSyncError(
                    "synthetic_source_config_rejected",
                    "operational mode refuses a synthetic source configuration",
                )
            active_configs[source_id] = config

    key = phishtank_key.strip() if isinstance(phishtank_key, str) else None
    if key == "":
        key = None

    disabled = _disabled_sources(
        selected,
        allow_phishtank=allow_phishtank,
        phishtank_key=key,
        phishtank_access_confirmed=phishtank_access_confirmed,
    )
    coverage, coverage_note, enabled = _coverage(selected, disabled)
    base = _base_summary(
        selected=selected,
        disabled=disabled,
        enabled=enabled,
        coverage=coverage,
        coverage_note=coverage_note,
        allow_network=allow_network,
        configs=active_configs,
    )

    if not allow_network:
        raise FeedSyncError(
            "network_not_allowed",
            "operational retrieval requires --allow-network",
            summary=base,
        )

    endpoint_override: str | None = None
    if "phishtank" in selected and "phishtank" not in disabled and key is not None:
        try:
            endpoint_override = _phishtank_endpoint(active_configs["phishtank"], key)
        except FeedSyncError as exc:
            raise FeedSyncError(exc.category, exc.detail, summary=base) from None

    store = GenerationStore(state_dir)
    try:
        previous = store.open_snapshot()
    except SnapshotError as exc:
        raise FeedSyncError(
            "invalid_prior_generation",
            str(exc),
            summary={**base, "prior_generation": "invalid"},
        ) from None
    if previous is None and store.has_published_generations():
        # The pointer is gone but immutable generations remain.  This is
        # pointer loss, not an empty store; refuse before fetching so a
        # scheduled retry cannot publish a replacement over recoverable
        # evidence.  The publisher repeats this check under its writer lock.
        raise _previous_missing_error(
            {**base, "sources": [], "attempted_sources": []},
            expected_snapshot_id=None,
        )
    if previous is not None and (
        previous.synthetic or previous.fixture_clock is not None
    ):
        prior_kind = "synthetic" if previous.synthetic else "fixture_clock"
        previous.close()
        raise FeedSyncError(
            "synthetic_state_rejected",
            "operational refresh refuses to extend a synthetic or fixture-clock generation",
            summary={**base, "prior_generation": prior_kind},
        )
    prior_records: dict[str, SourceRecord] = {}
    prior_snapshot_id: str | None = None
    if previous is not None:
        try:
            prior_snapshot_id = previous.snapshot_id
            prior_records = {
                record.source_id: record for record in previous.source_details()
            }
        finally:
            previous.close()
    # The publisher compares this pre-fetch id under its own lock.  A non-None
    # id that is no longer published is a stale plan, not a first publication.
    refresh_plan = RefreshPlan(
        snapshot_id=prior_snapshot_id,
        sources=tuple(
            prior_records[source_id].identity() for source_id in sorted(prior_records)
        ),
    )

    if not enabled:
        reason_summary = {**base, "prior_generation": "present" if prior_records else "absent"}
        raise FeedSyncError(
            "no_source_attempted",
            "every selected source is disabled or unconfigured",
            summary=reason_summary,
        )

    started_at = ensure_aware_utc(clock())
    updates: list[SourceUpdate] = []
    reports: dict[str, dict[str, Any]] = {}
    successes = 0

    for source_id in selected:
        config = active_configs[source_id]
        prior = prior_records.get(source_id)
        previous_count = prior.entry_count if prior is not None else None

        if source_id in disabled:
            reports[source_id] = _source_report(
                source_id,
                "disabled",
                previous_count=previous_count,
                error_category="source_disabled",
                error_detail=disabled[source_id],
            )
            if prior is not None:
                updates.append(
                    _failed_update(
                        config,
                        attempted_at=started_at,
                        error_category="source_disabled",
                    )
                )
            continue

        verified_prior = _prior_is_verified(prior)
        etag = prior.etag if verified_prior and prior is not None else None
        last_modified = (
            prior.last_modified if verified_prior and prior is not None else None
        )
        opener = opener_factory(config) if opener_factory is not None else None
        attempt_at = ensure_aware_utc(clock())

        def attempt_clock() -> datetime:
            return attempt_at

        try:
            result = feeds.download_source(
                config,
                endpoint=endpoint_override if source_id == "phishtank" else None,
                etag=etag,
                last_modified=last_modified,
                timeout=timeout,
                opener=opener,
                clock=attempt_clock,
            )
            if result.not_modified:
                if not verified_prior:
                    raise feeds.FeedError(
                        feeds.NO_PRIOR_SOURCE,
                        "304 without a previously verified source",
                    )
                updates.append(
                    SourceUpdate(
                        source_id=config.source_id,
                        scope=config.scope,
                        required=config.required,
                        stale_after_seconds=config.stale_after_seconds,
                        result="unchanged",
                        checked_at=result.fetched_at,
                        etag=result.etag,
                        last_modified=result.last_modified,
                        condition_sent=result.condition_sent,
                        conditional_etag=result.sent_etag,
                        conditional_last_modified=result.sent_last_modified,
                    )
                )
                reports[source_id] = _source_report(
                    source_id,
                    "unchanged",
                    previous_count=previous_count,
                    config=config,
                )
                successes += 1
                continue

            if result.content is None:
                raise feeds.FeedError(
                    feeds.INVALID_RESPONSE, "downloaded response has no content"
                )
            parsed = feeds.parse_feed_with_stats(config, result.content)
            # Absolute structural checks only.  A previous count is deliberately
            # not used as a rejection gate: a slow fetch must never be allowed
            # to reject or replace a newer observation based on stale counts.
            feeds.validate_feed(config, parsed.entries)
            updates.append(
                SourceUpdate(
                    source_id=config.source_id,
                    scope=config.scope,
                    required=config.required,
                    stale_after_seconds=config.stale_after_seconds,
                    result="downloaded",
                    checked_at=result.fetched_at,
                    fetched_at=result.fetched_at,
                    entries=tuple(
                        EntryInput(
                            key=entry.key,
                            source_timestamp=entry.source_timestamp,
                        )
                        for entry in parsed.entries
                    ),
                    content_sha256=result.content_sha256,
                    content_bytes=result.content_bytes,
                    etag=result.etag,
                    last_modified=result.last_modified,
                )
            )
            reports[source_id] = _source_report(
                source_id,
                "downloaded",
                previous_count=previous_count,
                count=len(parsed.entries),
                parsed=parsed,
                config=config,
            )
            successes += 1
        except feeds.FeedError as exc:
            updates.append(
                _failed_update(
                    config,
                    attempted_at=attempt_at,
                    error_category=exc.category,
                )
            )
            reports[source_id] = _source_report(
                source_id,
                "failed",
                previous_count=previous_count,
                error_category=exc.category,
                error_detail=exc.detail,
                metrics=exc.metrics,
            )

    # A source that is not selected is carried forward, not erased.  The store
    # represents that as a retained-after-error source, so its original check
    # time keeps aging and no freshness is invented.
    for source_id, prior in prior_records.items():
        if source_id in selected:
            continue
        carrier = active_configs.get(source_id, prior)
        updates.append(
            _failed_update(
                carrier,
                attempted_at=started_at,
                error_category="source_not_selected",
            )
        )
        reports[source_id] = _source_report(
            source_id,
            "not_selected",
            previous_count=prior.entry_count,
            error_category="source_not_selected",
        )

    if not updates:
        raise FeedSyncError(
            "no_publishable_source",
            "no source was fetched and no prior generation can be retained",
            summary=base,
        )
    if successes == 0 and not prior_records:
        raise FeedSyncError(
            "no_publishable_source",
            "every attempted source failed and no prior generation exists",
            summary={
                **base,
                "sources": _merge_source_reports((), reports),
                "attempted_sources": [
                    source_id for source_id in selected if source_id not in disabled
                ],
            },
        )

    finished_at = ensure_aware_utc(clock())
    publication_error = {
        **base,
        "sources": _merge_source_reports((), reports),
        "attempted_sources": [
            source_id for source_id in selected if source_id not in disabled
        ],
    }
    stale_plan_error = {
        **publication_error,
        "refresh_plan": {
            "expected_snapshot_id": prior_snapshot_id,
            "status": "stale",
        },
    }
    try:
        summary = publish_generation(
            state_dir,
            updates,
            created_at=finished_at,
            synthetic=False,
            fixture_clock=None,
            keep_generations=keep_generations,
            refresh_plan=refresh_plan,
        )
    except SnapshotError as exc:
        if "refresh_plan_stale" in str(exc):
            # The representation this 304 would confirm is no longer current.
            # Rerunning the source rebuilds the plan from the latest generation.
            raise FeedSyncError(
                "refresh_plan_stale",
                "the generation or source changed during the fetch; rerun this refresh",
                summary=stale_plan_error,
            ) from None
        if "prior_generation_unreadable" in str(exc):
            # The current pointer could not be read or validated under the
            # writer lock.  Publication aborted without changing it, so a
            # later retry that can read the generation is safe.
            raise FeedSyncError(
                "prior_generation_unreadable",
                "the current generation could not be read; no publication occurred",
                summary={
                    **publication_error,
                    "prior_generation": "unreadable",
                    "publication": "aborted",
                    "retry": "rerun_refresh",
                },
            ) from None
        if "refresh_plan_previous_missing" in str(exc):
            # The plan read this generation before fetching, but the pointer is
            # now absent, or immutable generations remain without a pointer.
            # Publishing would install a generation without the sources this
            # refresh did not select, so abort.  The publisher never recreates
            # an externally removed pointer; that is an explicit recovery
            # action followed by a retry.
            raise _previous_missing_error(
                publication_error,
                expected_snapshot_id=prior_snapshot_id,
            ) from None
        raise FeedSyncError(
            "store_rejected_generation",
            str(exc),
            summary=publication_error,
        ) from None
    except (OSError, ValueError) as exc:
        raise FeedSyncError(
            "store_rejected_generation",
            str(exc),
            summary=publication_error,
        ) from None

    merged: dict[str, Any] = dict(base)
    merged.update(summary)
    merged["mode"] = MODE_OPERATIONAL
    merged["synthetic"] = False
    merged["coverage"] = coverage
    merged["coverage_note"] = coverage_note
    merged["disabled_sources"] = base["disabled_sources"]
    plan_summary = summary.get("refresh_plan")
    if isinstance(plan_summary, dict):
        for source_id in plan_summary.get("merged_sources", []):
            reports.setdefault(
                source_id,
                {"source_id": source_id, "attempt": "merged"},
            )
    merged["sources"] = _merge_source_reports(summary["sources"], reports)
    merged["attempted_sources"] = [
        source_id for source_id in selected if source_id not in disabled
    ]
    merged["successful_sources"] = [
        source_id
        for source_id in selected
        if reports.get(source_id, {}).get("attempt") in ("downloaded", "unchanged")
    ]
    if successes == 0:
        merged["warnings"] = ["all_attempted_sources_failed"]
    return merged


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def _emit_json(payload: Mapping[str, Any]) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _emit_error(
    category: str,
    detail: str = "",
    *,
    mode: str | None = MODE_OPERATIONAL,
    summary: Mapping[str, Any] | None = None,
) -> int:
    payload: dict[str, Any] = {
        "published": False,
        "error": "FeedSyncError",
        "category": category,
    }
    if mode is not None:
        payload["mode"] = mode
    if detail:
        payload["detail"] = detail
    if summary:
        payload.update(summary)
    payload["published"] = False
    print(json.dumps(payload, indent=2, sort_keys=True), file=sys.stderr)
    return 2


def _read_phishtank_key(path: str) -> str:
    try:
        value = Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        raise FeedSyncError(
            "phishtank_key_unreadable", "configured app-key file is unreadable"
        ) from None
    if value == "":
        raise FeedSyncError(
            "phishtank_key_missing", "configured app-key file is empty"
        )
    return value


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Publish an immutable generation from local fixtures or configured "
            "vendor feeds."
        )
    )
    parser.add_argument(
        "--mode",
        choices=(MODE_FIXTURE, MODE_OPERATIONAL),
        default=None,
        help="fixture (synthetic, offline) or operational (vendor refresh)",
    )
    parser.add_argument(
        "--fixture-dir",
        help="fixture directory containing meta.json; fixture mode only",
    )
    parser.add_argument(
        "--state-dir",
        required=True,
        help="state directory that receives the snapshot and pointer",
    )
    parser.add_argument(
        "--source",
        action="append",
        choices=SOURCE_IDS,
        dest="sources",
        help="operational source to refresh; repeat for more than one",
    )
    parser.add_argument(
        "--allow-network",
        action="store_true",
        help="required for operational retrieval; fixture mode never fetches",
    )
    parser.add_argument(
        "--allow-phishtank",
        action="store_true",
        help="explicit opt-in to attempt PhishTank under permitted access",
    )
    parser.add_argument(
        "--phishtank-key-file",
        help="file containing a PhishTank app key (never logged)",
    )
    parser.add_argument(
        "--phishtank-access-confirmed",
        action="store_true",
        help="operator statement that recurring PhishTank access is permitted",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="per-request timeout in seconds (default: 15)",
    )
    parser.add_argument(
        "--keep-generations",
        type=int,
        default=5,
        help="number of recent generations retained (default: 5)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    mode = args.mode
    if mode is None:
        mode = MODE_FIXTURE if args.fixture_dir else None
    if mode is None:
        return _emit_error(
            "mode_required",
            "use --mode operational with --source, or pass --fixture-dir",
            mode=None,
        )

    if mode == MODE_FIXTURE:
        if args.fixture_dir is None:
            return _emit_error(
                "fixture_dir_required",
                "fixture mode needs --fixture-dir",
                mode=MODE_FIXTURE,
            )
        if args.sources:
            return _emit_error(
                "source_not_allowed_in_fixture_mode",
                "--source is valid only with --mode operational",
                mode=MODE_FIXTURE,
            )
        if (
            args.allow_network
            or args.allow_phishtank
            or args.phishtank_key_file
            or args.phishtank_access_confirmed
        ):
            return _emit_error(
                "network_not_allowed_in_fixture_mode",
                "fixture mode is offline and accepts no network or PhishTank flags",
                mode=MODE_FIXTURE,
            )
        try:
            summary = sync_from_fixtures(
                args.fixture_dir,
                args.state_dir,
                keep_generations=args.keep_generations,
            )
        except FeedSyncError as exc:
            message = {
                "published": False,
                "error": "FeedSyncError",
                "category": exc.category,
            }
            if exc.detail:
                message["detail"] = exc.detail
            message.update(exc.summary)
            message["published"] = False
            print(json.dumps(message, indent=2, sort_keys=True), file=sys.stderr)
            return 2
        except (SnapshotError, feeds.FeedError, OSError, ValueError) as exc:
            message = {
                "published": False,
                "error": type(exc).__name__,
                "category": getattr(exc, "category", None),
            }
            print(json.dumps(message, indent=2, sort_keys=True), file=sys.stderr)
            return 2
        _emit_json(summary)
        return 0

    # Operational mode.
    if args.fixture_dir is not None:
        return _emit_error(
            "fixture_dir_not_allowed",
            "operational mode never accepts --fixture-dir",
        )
    if not args.sources:
        return _emit_error(
            "source_selection_required",
            "--source is required in operational mode",
        )
    if not args.allow_network:
        return _emit_error(
            "network_not_allowed",
            "operational retrieval requires --allow-network",
        )
    selected = set(args.sources)
    if "phishtank" not in selected:
        if args.allow_phishtank or args.phishtank_key_file or args.phishtank_access_confirmed:
            return _emit_error(
                "phishtank_flags_without_source",
                "PhishTank flags require --source phishtank",
            )

    try:
        key = None
        if args.phishtank_key_file:
            key = _read_phishtank_key(args.phishtank_key_file)
        else:
            environment_key = os.environ.get(PHISHTANK_KEY_ENV, "").strip()
            key = environment_key or None
        summary = sync_operational(
            args.state_dir,
            sources=args.sources,
            allow_network=True,
            allow_phishtank=args.allow_phishtank,
            phishtank_key=key,
            phishtank_access_confirmed=args.phishtank_access_confirmed,
            timeout=args.timeout,
            keep_generations=args.keep_generations,
        )
    except FeedSyncError as exc:
        return _emit_error(exc.category, exc.detail, summary=exc.summary)
    except (SnapshotError, feeds.FeedError, OSError, ValueError) as exc:
        return _emit_error(type(exc).__name__, getattr(exc, "category", "") or "")

    _emit_json(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
