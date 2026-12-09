import pytest

from wfuzz.exception import FuzzExceptBadOptions


# The example_full_fuzzres fixture's body is "Some line\n and words\nasdsdas"


@pytest.mark.parametrize(
    "filter_string",
    [
        # gre/gregex without a capturing group used to die with IndexError
        # (the regex has to match, or the operator returns "" before reaching it)
        "content|gre('Some')='Some'",
        "content|gregex('.*')='x'",
        # replace with one (or no) parameter used to die with TypeError
        "content|replace('Some')='x'",
        "content|r()='x'",
        # int comparisons against non-numeric values used to die with ValueError
        "c>='a'",
        "nres<'abc'",
        "l<='1.5'",
    ],
)
def test_filter_invalid_operators_raise_clean_option_error(
    filter_obj, example_full_fuzzres, filter_string
):
    with pytest.raises(FuzzExceptBadOptions):
        filter_obj.is_visible(example_full_fuzzres, filter_string)


@pytest.mark.parametrize(
    "filter_string, expected_result",
    [
        # valid gre / replace keep working
        ("content|gre('(Some)')='Some'", True),
        ("content|gre('(line)')='line'", True),
        ("content|replace('Some','Any')~'Any line'", True),
    ],
)
def test_filter_valid_operators_unchanged(
    filter_obj, example_full_fuzzres, filter_string, expected_result
):
    assert filter_obj.is_visible(example_full_fuzzres, filter_string) == expected_result
