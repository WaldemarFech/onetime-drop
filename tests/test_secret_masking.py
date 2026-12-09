"""Owner 09.10.: secret fields must be masked by default (shoulder surfing), eye toggle to show."""
from types import SimpleNamespace

from onetime_drop import pages

S = pages.T["de"]


def item(fields):
    return SimpleNamespace(label="X", expires=0, fields=fields)


def test_secret_field_names_detected():
    for n in ("password", "Passwort", "pw", "api_key", "token", "pin", "totp", "secret"):
        assert pages.is_secret_field(n), n
    for n in ("user", "account", "value", "name", "host"):
        assert not pages.is_secret_field(n), n


def test_input_form_masks_password_but_not_user():
    html = pages.input_form(S, item(["user", "password"]), "c", "de", "N").decode()
    assert "<input id=f1 type=password name='f_password'" in html
    assert "<textarea id=f0 name='f_user'" in html
    assert "data-ju-eye=f1" in html and "class=ju-eye" in html and "<script type=module nonce='N'>" in html
    assert "data-ju-eye=f0" not in html


def test_input_form_without_nonce_has_no_script():
    html = pages.input_form(S, item(["password"]), "c", "de").decode()
    assert "type=password" in html and "<script" not in html


def test_revealed_secret_starts_masked_with_eye():
    html = pages.revealed(S, "L", "geheim123", "N", "de").decode()
    assert "class=ju-masked" in html and "data-ju-eye=s" in html and "data-copy=s" in html


def test_eye_button_is_localised_and_names_the_field():
    html = pages.input_form(S, item(["fritz_password"]), "c", "de", "N").decode()
    assert "data-label-show='fritz_password Anzeigen'" in html and "data-label-hide='fritz_password Verbergen'" in html
    en = pages.input_form(pages.T["en"], item(["password"]), "c", "en", "N").decode()
    assert "data-label-show='password Show'" in en


def test_eye_icon_switches_by_kit_module():
    # the kit module is inlined and contains both icons and the toggle logic (executed in the browser)
    html = pages.revealed(S, "L", "x", "N", "de").decode()
    assert "eye-off" in html and "eyeState" in html and "visibilitychange" in html
