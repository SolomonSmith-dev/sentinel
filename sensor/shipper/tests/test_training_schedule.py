"""Trainer policy: when to train, what it trains on, and what a skipped run leaves alone."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from sentinel_shipper import model as model_mod
from sentinel_shipper import training
from sentinel_shipper.mlcore import MIN_TRAIN_ROWS, Scorer
from sentinel_shipper.state import SEVEN_DAYS
from sentinel_shipper.training import BOOTSTRAP_RETRY_S, MIN_SPAN_S, Trainer, next_run

NOW = 1_761_370_740
ROW = (1000.0, 2000.0, 30.0, 2.0, 2.0, 0.1)


class FakeModel:
    """Stands in for AnomalyModel so no test here pays for a real fit."""

    trained_on: list = []
    trained_now: list = []

    @classmethod
    def train(cls, rows, now):
        cls.trained_on.append(len(rows))
        cls.trained_now.append(now)
        return cls()

    def save(self, path):
        path.write_text("fake-model")


@pytest.fixture(autouse=True)
def fake_model(monkeypatch):
    FakeModel.trained_on, FakeModel.trained_now = [], []
    monkeypatch.setattr(model_mod, "AnomalyModel", FakeModel)


def add_rows(state, count, start, step=1):
    state.add_features((start + i * step, "dev-aaaaaa", ROW) for i in range(count))


def trainer(state, tmp_path, **kw):
    return Trainer(state, Scorer(None), tmp_path / "model.joblib", **kw)


# --- next_run --------------------------------------------------------------------

def test_next_run_drops_seconds_and_microseconds():
    after = datetime(2026, 1, 1, 1, 0, 45, 123456)
    assert next_run(after, 3, 30) == datetime(2026, 1, 1, 3, 30)


def test_next_run_rolls_over_mid_year_months():
    assert next_run(datetime(2026, 1, 31, 4, 0), 3, 30) == datetime(2026, 2, 1, 3, 30)
    assert next_run(datetime(2028, 2, 28, 4, 0), 3, 30) == datetime(2028, 2, 29, 3, 30)  # leap day


def test_next_run_exactly_at_the_slot_is_tomorrow():
    assert next_run(datetime(2026, 1, 1, 3, 30, 0, 0), 3, 30) == datetime(2026, 1, 2, 3, 30)


def test_next_run_rolls_over_a_month_and_a_year():
    assert next_run(datetime(2026, 12, 31, 3, 31), 3, 30) == datetime(2027, 1, 1, 3, 30)
    assert next_run(datetime(2026, 12, 31, 23, 59), 0, 0) == datetime(2027, 1, 1, 0, 0)


def test_next_run_one_microsecond_before_is_the_same_day():
    just_before = datetime(2026, 5, 5, 3, 30) - timedelta(microseconds=1)
    assert next_run(just_before, 3, 30) == datetime(2026, 5, 5, 3, 30)


# --- train_now -------------------------------------------------------------------

def test_disabled_trainer_never_touches_state_or_model(state, tmp_path):
    add_rows(state, MIN_TRAIN_ROWS + 20, NOW - 3 * 3600, step=45)  # plenty to train on if it were enabled
    t = trainer(state, tmp_path, enabled=False)
    assert t.train_now(now=NOW) is False and t.maybe_train(now=NOW) is False
    assert t.scorer.model is None
    assert not (tmp_path / "model.joblib").exists() and FakeModel.trained_on == []


def test_disabled_trainer_does_not_even_query_state(tmp_path):
    class ExplodingState:
        def __getattr__(self, name):
            raise AssertionError(f"disabled trainer touched state.{name}")

    t = Trainer(ExplodingState(), Scorer(None), tmp_path / "model.joblib", enabled=False)
    assert t.train_now(now=NOW) is False and t.maybe_train(now=NOW) is False


def test_no_features_at_all_does_not_train(state, tmp_path):
    t = trainer(state, tmp_path)
    assert t.train_now(now=NOW) is False
    assert t.scorer.model is None


def add_spanning(state, rows, span_s, start=None):
    """`rows` feature rows whose first and last timestamps are exactly `span_s` apart."""
    start = NOW - 3 * 3600 if start is None else start
    state.add_features([(start, "dev-aaaaaa", ROW), (start + span_s, "dev-aaaaaa", ROW)])
    add_rows(state, rows - 2, start + 1, step=1)
    assert state.feature_span_s() == span_s


def test_span_one_second_under_two_hours_does_not_train(state, tmp_path):
    add_spanning(state, MIN_TRAIN_ROWS + 50, MIN_SPAN_S - 1)  # plenty of rows: only the span is short
    t = trainer(state, tmp_path)
    assert t.train_now(now=NOW) is False and FakeModel.trained_on == []
    assert t.scorer.model is None


def test_span_of_exactly_two_hours_trains(state, tmp_path):
    add_spanning(state, MIN_TRAIN_ROWS + 50, MIN_SPAN_S)
    t = trainer(state, tmp_path)
    assert t.train_now(now=NOW) is True
    assert FakeModel.trained_on == [MIN_TRAIN_ROWS + 50]


def test_enough_span_but_too_few_rows_does_not_train(state, tmp_path):
    add_spanning(state, MIN_TRAIN_ROWS - 1, MIN_SPAN_S + 10)  # one row short of the minimum
    t = trainer(state, tmp_path)
    assert t.train_now(now=NOW) is False
    assert t.scorer.model is None and not (tmp_path / "model.joblib").exists()


def test_exactly_the_minimum_rows_trains(state, tmp_path):
    add_spanning(state, MIN_TRAIN_ROWS, MIN_SPAN_S + 10)
    t = trainer(state, tmp_path)
    assert t.train_now(now=NOW) is True and FakeModel.trained_on == [MIN_TRAIN_ROWS]


def test_a_failed_fit_keeps_the_previous_model(state, tmp_path, monkeypatch):
    add_spanning(state, MIN_TRAIN_ROWS + 10, MIN_SPAN_S + 10)

    def broken(cls, rows, now):
        raise ValueError("fit failed")

    monkeypatch.setattr(FakeModel, "train", classmethod(broken))
    t = trainer(state, tmp_path)
    old = object()
    t.scorer.model = old
    with pytest.raises(ValueError):
        t.train_now(now=NOW)
    assert t.scorer.model is old and not (tmp_path / "model.joblib").exists()


def test_training_saves_sets_the_scorer_model_and_passes_now(state, tmp_path):
    add_rows(state, MIN_TRAIN_ROWS + 20, NOW - 3 * 3600, step=45)
    assert state.feature_span_s() >= MIN_SPAN_S
    t = trainer(state, tmp_path)
    assert t.train_now(now=NOW + 0.9) is True
    assert isinstance(t.scorer.model, FakeModel)
    assert (tmp_path / "model.joblib").read_text() == "fake-model"
    assert FakeModel.trained_now == [NOW]  # int() of the float clock
    assert FakeModel.trained_on == [MIN_TRAIN_ROWS + 20]


def test_training_ignores_rows_older_than_seven_days(state, tmp_path):
    add_rows(state, 60, NOW - SEVEN_DAYS - 100_000, step=10)  # stale, must not count
    add_rows(state, MIN_TRAIN_ROWS, NOW - 3 * 3600, step=50)
    t = trainer(state, tmp_path)
    assert t.train_now(now=NOW) is True
    assert FakeModel.trained_on == [MIN_TRAIN_ROWS]


def test_only_stale_rows_is_not_enough_to_train(state, tmp_path):
    add_rows(state, MIN_TRAIN_ROWS + 10, NOW - SEVEN_DAYS - 200_000, step=60)
    t = trainer(state, tmp_path)
    assert state.feature_span_s() >= MIN_SPAN_S
    assert t.train_now(now=NOW) is False and FakeModel.trained_on == []


def test_training_sample_is_capped(state, tmp_path, monkeypatch):
    monkeypatch.setattr(training, "TRAIN_SAMPLE", MIN_TRAIN_ROWS + 5)
    add_rows(state, MIN_TRAIN_ROWS + 100, NOW - 3 * 3600, step=30)
    t = trainer(state, tmp_path)
    assert t.train_now(now=NOW) is True
    assert FakeModel.trained_on == [MIN_TRAIN_ROWS + 5]


# --- maybe_train scheduling ---------------------------------------------------------

def counting(monkeypatch, result=True):
    calls = []

    def train_now(self, now=None):
        calls.append(now)
        return result

    monkeypatch.setattr(Trainer, "train_now", train_now)
    return calls


def local_ts(*args) -> float:
    return datetime(*args).timestamp()


def test_bootstrap_retries_at_most_hourly_while_no_model(state, tmp_path, monkeypatch):
    calls = counting(monkeypatch, result=False)
    t = trainer(state, tmp_path, hh=3, mm=30)
    start = local_ts(2026, 1, 10, 12, 0)
    assert t.maybe_train(now=start) is False and len(calls) == 1
    t.maybe_train(now=start + 60)
    t.maybe_train(now=start + BOOTSTRAP_RETRY_S - 1)
    assert len(calls) == 1  # throttled
    t.maybe_train(now=start + BOOTSTRAP_RETRY_S)
    assert len(calls) == 2


def test_bootstrap_stops_once_a_model_exists(state, tmp_path, monkeypatch):
    calls = counting(monkeypatch, result=True)
    t = trainer(state, tmp_path, hh=3, mm=30)
    start = local_ts(2026, 1, 10, 12, 0)
    assert t.maybe_train(now=start) is True
    t.scorer.model = object()  # what a successful train_now does
    t.maybe_train(now=start + 10 * BOOTSTRAP_RETRY_S)  # same day, before 03:30 next day
    assert len(calls) == 1


def test_nightly_run_fires_once_at_the_configured_time(state, tmp_path, monkeypatch):
    calls = counting(monkeypatch)
    t = trainer(state, tmp_path, hh=3, mm=30)
    t.scorer.model = object()
    assert t.maybe_train(now=local_ts(2026, 1, 10, 1, 0)) is False  # arms the schedule
    assert t.maybe_train(now=local_ts(2026, 1, 10, 3, 29)) is False
    assert calls == []
    assert t.maybe_train(now=local_ts(2026, 1, 10, 3, 30)) is True
    assert t.maybe_train(now=local_ts(2026, 1, 10, 3, 31)) is False  # not again the same night
    assert len(calls) == 1
    assert t.maybe_train(now=local_ts(2026, 1, 11, 3, 30)) is True
    assert len(calls) == 2


def test_missed_nightly_run_fires_late_but_only_once(state, tmp_path, monkeypatch):
    calls = counting(monkeypatch)
    t = trainer(state, tmp_path, hh=3, mm=30)
    t.scorer.model = object()
    t.maybe_train(now=local_ts(2026, 1, 10, 1, 0))
    # the process slept through 03:30 (host suspended, long tick)
    assert t.maybe_train(now=local_ts(2026, 1, 10, 9, 0)) is True
    assert t.maybe_train(now=local_ts(2026, 1, 10, 9, 1)) is False
    assert len(calls) == 1


def test_start_after_the_nightly_time_waits_for_tomorrow(state, tmp_path, monkeypatch):
    calls = counting(monkeypatch)
    t = trainer(state, tmp_path, hh=3, mm=30)
    t.scorer.model = object()
    assert t.maybe_train(now=local_ts(2026, 1, 10, 4, 0)) is False  # today's slot already passed
    assert calls == []
    assert t.maybe_train(now=local_ts(2026, 1, 11, 3, 30)) is True


def test_nightly_result_is_what_train_now_returns(state, tmp_path, monkeypatch):
    counting(monkeypatch, result=False)  # not enough data tonight
    t = trainer(state, tmp_path, hh=3, mm=30)
    t.scorer.model = object()
    calls = counting(monkeypatch, result=False)
    t.maybe_train(now=local_ts(2026, 1, 10, 1, 0))
    assert t.maybe_train(now=local_ts(2026, 1, 10, 3, 30)) is False
    assert len(calls) == 1
    assert t.maybe_train(now=local_ts(2026, 1, 10, 3, 31)) is False  # a failed night still moves on to tomorrow
    assert len(calls) == 1
