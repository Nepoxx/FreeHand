from freehand import ui
from freehand.runtime import claude_auth


def test_code_with_state_is_split():
    p = claude_auth._Paste(use_stdin=False)
    p.feed("abc123-_.x#st4te\n")
    assert p.take() == {"code": "abc123-_.x", "state": "st4te"}


def test_bare_code_has_no_state():
    p = claude_auth._Paste(use_stdin=False)
    p.feed("abc123")
    assert p.take() == {"code": "abc123"}


def test_pending_sign_in_takes_the_pasted_code_not_the_model():
    class Stub:
        _claude_paste = claude_auth._Paste(use_stdin=False)
        said = []

        def say(self, text, style=""):
            self.said.append(text)

    stub = Stub()
    assert ui.Interactive.handle(stub, "abc123#st4te") is None
    assert stub._claude_paste.text == "abc123#st4te"
    stub2 = Stub()
    stub2._claude_paste = claude_auth._Paste(use_stdin=False)
    assert ui.Interactive.handle(stub2, "Cancel") is None
    assert stub2._claude_paste.cancelled
