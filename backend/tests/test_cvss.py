import pytest

import cvss


@pytest.mark.parametrize("vector,expected", [
    # Reference scores from the FIRST CVSS 3.1 calculator.
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N", 8.7),
    ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
])
def test_base_scores_match_reference(vector, expected):
    assert cvss.base_score(cvss.parse_vector(vector)) == expected


def test_score_round_trips_vector_and_rates_it():
    result = cvss.score(cvss.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
    assert result == {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "score": 9.8, "rating": "critical"}
    assert [cvss.rating(s) for s in (0, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0)] == \
        ["none", "low", "medium", "medium", "high", "high", "critical"]


def test_roundup_avoids_float_error():
    assert cvss.roundup(4.000000001) == 4.0
    assert cvss.roundup(4.02) == 4.1


def test_rejects_bad_vectors():
    with pytest.raises(ValueError):
        cvss.parse_vector("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    with pytest.raises(ValueError):
        cvss.parse_vector("CVSS:3.1/AV:N/AC:L")
