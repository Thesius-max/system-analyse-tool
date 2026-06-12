"""
Tests für port_scan._parse_port_spec().

Stdlib-unittest. Deckt die Portspezifikations-Syntax und die Randfälle ab, die
sonst leicht still kaputtgehen (typografische Striche, Dedup, Grenzen 1..65535,
ungültige Teile werden ignoriert statt zu crashen).
"""

import unittest

from port_scan import _parse_port_spec


class SingleAndListTests(unittest.TestCase):
    def test_single_port(self):
        self.assertEqual(_parse_port_spec("80"), [80])

    def test_comma_list(self):
        self.assertEqual(_parse_port_spec("22,80,443"), [22, 80, 443])

    def test_output_is_sorted(self):
        self.assertEqual(_parse_port_spec("443,22,80"), [22, 80, 443])

    def test_duplicates_are_collapsed(self):
        self.assertEqual(_parse_port_spec("80,80,80"), [80])

    def test_whitespace_around_parts_is_stripped(self):
        self.assertEqual(_parse_port_spec(" 22 , 80 "), [22, 80])


class RangeTests(unittest.TestCase):
    def test_simple_range(self):
        self.assertEqual(_parse_port_spec("1-5"), [1, 2, 3, 4, 5])

    def test_reversed_range_is_swapped(self):
        self.assertEqual(_parse_port_spec("5-1"), [1, 2, 3, 4, 5])

    def test_combination_of_list_and_range(self):
        self.assertEqual(_parse_port_spec("22,80,1000-1002"), [22, 80, 1000, 1001, 1002])

    def test_overlapping_ranges_are_merged(self):
        self.assertEqual(_parse_port_spec("1-3,2-4"), [1, 2, 3, 4])

    def test_default_full_range_count(self):
        result = _parse_port_spec("1-1024")
        self.assertEqual(len(result), 1024)
        self.assertEqual(result[0], 1)
        self.assertEqual(result[-1], 1024)


class TypographicDashTests(unittest.TestCase):
    def test_en_dash(self):
        self.assertEqual(_parse_port_spec("1–3"), [1, 2, 3])

    def test_em_dash(self):
        self.assertEqual(_parse_port_spec("1—3"), [1, 2, 3])

    def test_minus_sign(self):
        self.assertEqual(_parse_port_spec("1−3"), [1, 2, 3])


class BoundaryTests(unittest.TestCase):
    def test_zero_is_excluded(self):
        self.assertEqual(_parse_port_spec("0"), [])

    def test_max_port_included(self):
        self.assertEqual(_parse_port_spec("65535"), [65535])

    def test_above_max_excluded(self):
        self.assertEqual(_parse_port_spec("65536"), [])

    def test_range_clips_lower_bound(self):
        self.assertEqual(_parse_port_spec("0-2"), [1, 2])

    def test_range_clips_upper_bound(self):
        self.assertEqual(_parse_port_spec("65534-65540"), [65534, 65535])


class InvalidInputTests(unittest.TestCase):
    def test_empty_string(self):
        self.assertEqual(_parse_port_spec(""), [])

    def test_whitespace_only(self):
        self.assertEqual(_parse_port_spec("   "), [])

    def test_empty_parts_from_extra_commas(self):
        self.assertEqual(_parse_port_spec("22,,80,"), [22, 80])

    def test_non_numeric_token_is_ignored(self):
        self.assertEqual(_parse_port_spec("abc"), [])

    def test_non_numeric_token_in_list_is_skipped(self):
        self.assertEqual(_parse_port_spec("22,abc,80"), [22, 80])

    def test_invalid_range_bounds_are_skipped(self):
        self.assertEqual(_parse_port_spec("a-b"), [])
        self.assertEqual(_parse_port_spec("22-abc"), [])

    def test_leading_dash_is_skipped(self):
        # "-5" -> split ergibt ("", "5") -> int("") schlägt fehl -> Teil verworfen
        self.assertEqual(_parse_port_spec("-5"), [])

    def test_triple_dash_part_is_skipped(self):
        # "1-2-3" -> split("-", 1) -> ("1", "2-3") -> int("2-3") schlägt fehl
        self.assertEqual(_parse_port_spec("1-2-3"), [])

    def test_invalid_parts_do_not_break_valid_ones(self):
        self.assertEqual(_parse_port_spec("abc,22,x-y,80-82"), [22, 80, 81, 82])


if __name__ == "__main__":
    unittest.main()
