import pytest

from cfn_review.model import ABSENT, Unknown, all_of, any_of, negate

U = Unknown("why")


def test_a_certain_answer_beats_an_unknown_one() -> None:
    assert all_of([U, False]) is False
    assert any_of([U, True]) is True
    assert all_of([True, U]) == U
    assert any_of([False, U]) == U
    assert (all_of([True, True]), any_of([False, False])) == (True, False)
    assert (negate(U), negate(True)) == (U, False)


def test_an_unknown_can_not_pass_as_yes_or_no() -> None:
    with pytest.raises(TypeError, match="why"):
        bool(U)
    assert not ABSENT
