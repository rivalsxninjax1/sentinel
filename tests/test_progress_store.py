from app.dashboard import progress_store


def setup_function():
    # progress_store is a module-level dict — reset between tests so they don't
    # bleed into each other via shared scan IDs.
    progress_store._store.clear()


def test_set_and_get_progress():
    progress_store.set_progress("scan-1", "crawl", "running")
    p = progress_store.get_progress("scan-1")
    assert p is not None
    assert p.stage == "crawl"
    assert p.stage_status == "running"


def test_get_progress_returns_none_when_unset():
    assert progress_store.get_progress("nonexistent") is None


def test_set_progress_overwrites_previous():
    progress_store.set_progress("scan-1", "crawl", "running")
    progress_store.set_progress("scan-1", "crawl", "done")
    assert progress_store.get_progress("scan-1").stage_status == "done"


def test_clear_progress():
    progress_store.set_progress("scan-1", "crawl", "running")
    progress_store.clear_progress("scan-1")
    assert progress_store.get_progress("scan-1") is None


def test_clear_progress_is_safe_when_unset():
    progress_store.clear_progress("nonexistent")  # must not raise


def test_percent_complete_unknown_stage_returns_zero():
    assert progress_store.percent_complete("bogus-stage", "running") == 0


def test_percent_complete_increases_through_pipeline():
    percents = [
        progress_store.percent_complete(stage, "done")
        for stage in progress_store.PIPELINE_STAGES
    ]
    assert percents == sorted(percents)  # monotonically non-decreasing
    assert percents[-1] == 100


def test_percent_complete_last_stage_done_is_100():
    assert progress_store.percent_complete("report", "done") == 100


def test_percent_complete_running_is_less_than_done_for_same_stage():
    running = progress_store.percent_complete("test", "running")
    done = progress_store.percent_complete("test", "done")
    assert running < done


def test_percent_complete_failed_does_not_exceed_running():
    failed = progress_store.percent_complete("test", "failed")
    running = progress_store.percent_complete("test", "running")
    assert failed <= running


def test_stage_labels_cover_every_pipeline_stage():
    for stage in progress_store.PIPELINE_STAGES:
        assert stage in progress_store.STAGE_LABELS
        assert progress_store.STAGE_LABELS[stage]  # non-empty
