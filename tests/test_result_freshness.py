import io
import json

import pytest

from glass_clerk import terminal


@pytest.fixture
def app():
    return terminal.GlassClerkTerminal(stdout=io.StringIO())


@pytest.mark.parametrize("change", ["set-form changed-form", "set-required company_name",
                                    "set-allowed company_name,tax_id,country_code,billing_email", "strict off",
                                    "use-pack vendor_onboarding_a_v1"])
def test_policy_changes_mark_retained_result_stale(app, change):
    app.onecmd("clear-pack")
    app.onecmd("validate")
    original = app.last_result
    assert app.last_result_status == "current"
    app.onecmd(change)
    assert app.last_result_status == "stale"
    assert app.last_result is original
    assert "last_result_status: stale" in terminal._state_lines(app)
    app.onecmd("validate")
    assert app.last_result_status == "current"


def test_clear_pack_and_field_edits_invalidate_result_and_save_is_explicitly_historical(app, tmp_path):
    app.onecmd("validate")
    app.onecmd("clear-pack")
    assert app.last_result_status == "stale"
    app.onecmd("validate")
    previous = app.last_result
    fields = tmp_path / "fields.json"
    fields.write_text('{"company_name":"changed"}')
    app.onecmd(f"load-fields {fields}")
    assert app.last_result_status == "stale"
    dest = tmp_path / "historical.json"
    app.onecmd(f"save-last {dest}")
    assert json.loads(dest.read_text()) == previous
    assert "saving a historical result" in app.stdout.getvalue()
    app.stdout = io.StringIO()
    app.onecmd("show")
    assert json.loads(app.stdout.getvalue())["last_result_status"] == "stale"


def test_in_place_fields_and_failed_validation_cannot_leave_old_success_current(app, monkeypatch):
    app.onecmd("validate")
    original = app.last_result
    app.fields["company_name"] = "edited in place"
    assert app.last_result_status == "stale"
    app.onecmd("validate")
    assert app.last_result_status == "current"
    def fail(**kwargs):
        raise ValueError("validation unavailable")
    monkeypatch.setattr(terminal, "validate_with_pack", fail)
    app.onecmd("validate")
    assert app.last_result_status == "stale"
    assert app.last_result["result"]["decision"] == original["result"]["decision"] == "allow"
    app.onecmd("reset")
    assert app.last_result_status == "none"
