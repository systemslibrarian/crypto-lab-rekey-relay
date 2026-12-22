"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit.bls12_381 import G1, G2, R  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "rekey-collusion.json").read_text(encoding="utf-8"))
BBS, AFGH, BAD = FIXTURE["bbs98"], FIXTURE["afgh"], FIXTURE["g2_invalid"]
FILES = {"bbs98-collusion": "bbs98_collusion.py", "afgh-collusion": "afgh_collusion.py"}


def number(hex_text):
    return int(hex_text, 16)


def fixture_bbs98():
    return oracle.Bbs98Cast(number(BBS["alice_key"]), number(BBS["bob_key"]))


def fixture_afgh():
    return oracle.AfghCast(*(number(AFGH[name]) for name in ("alice_a1", "alice_a2", "bob_b1", "bob_b2")))


def program(folder, exercise, replace=None):
    """Load a starter or solution, optionally with one line changed (the control)."""
    path = ROOT / folder / FILES[exercise]
    source = path.read_text(encoding="utf-8")
    if replace:
        assert replace[0] in source, replace[0]
        source = source.replace(*replace)
    namespace = {"__name__": "__student__"}
    namespace.update({name: getattr(run_game.helpers, name) for name in run_game.helpers.__all__})
    exec(compile(source, str(path), "exec"), namespace)
    return namespace["recover"]


class CurveTests(unittest.TestCase):
    def test_published_encodings_are_reproduced(self):
        for curve, vectors in ((G1, FIXTURE["published"]["g1"]), (G2, FIXTURE["published"]["g2"])):
            for index, encoded in vectors.items():
                point = curve.multiply(curve.generator, int(index))
                self.assertEqual(curve.encode(point).hex(), encoded, (curve.name, index))
                self.assertTrue(curve.equal(curve.decode(bytes.fromhex(encoded)), point), (curve.name, index))
        self.assertEqual(G1.encode(G1.generator).hex(), FIXTURE["g1_generator"])
        self.assertEqual(G2.encode(G2.add(G2.generator, G2.generator)).hex(), FIXTURE["g2_double"])
        self.assertEqual(R, number(FIXTURE["order_hex"]))

    def test_py_ecc_values_are_reproduced_and_bad_points_refused(self):
        self.assertEqual(G1.encode(G1.multiply(G1.generator, number(BBS["alice_key"]))).hex(), BBS["alice_public_key"])
        self.assertEqual(oracle.afgh_info(fixture_afgh())["rekey"].hex(), AFGH["rekey"])
        self.assertEqual(G2.encode(G2.multiply(G2.generator, number(AFGH["bob_b2"]))).hex(), AFGH["bob_acceptance_point"])
        for name in ("off_subgroup", "not_on_curve", "x_not_below_p"):
            with self.assertRaises(ValueError, msg=name):
                G2.decode(bytes.fromhex(BAD[name]))
        self.assertTrue(G2.is_infinity(G2.decode(bytes.fromhex(BAD["identity"]))))


class GameTests(unittest.TestCase):
    def test_info_gives_public_values_only_and_every_game_is_new(self):
        one = oracle.create_game("bbs98-collusion", fixture_bbs98()).info()
        self.assertEqual({key: value.hex() for key, value in one.items()},
                         {"rekey": BBS["rekey"], "bob_key": BBS["bob_key"], "order": FIXTURE["order_hex"]})
        two = oracle.create_game("afgh-collusion", fixture_afgh()).info()
        self.assertEqual({key: value.hex() for key, value in two.items()},
                         {"rekey": AFGH["rekey"], "bob_key": AFGH["bob_b2"], "order": FIXTURE["order_hex"]})
        self.assertNotIn("scale_g2", dir(oracle.create_game("bbs98-collusion")))
        self.assertIn("scale_g2", dir(oracle.create_game("afgh-collusion")))
        for exercise in oracle.EXERCISES:
            self.assertNotEqual(oracle.create_game(exercise).info(), oracle.create_game(exercise).info())
        first, second = oracle.new_bbs98_cast(), oracle.new_bbs98_cast()
        self.assertNotEqual(first, second)
        self.assertFalse(oracle.evaluate_bbs98(first.a.to_bytes(32, "big"), second)["won"])
        one, two = oracle.new_afgh_cast(), oracle.new_afgh_cast()
        self.assertTrue(all(left != right for left, right in zip(one, two)))
        self.assertFalse(oracle.evaluate_afgh(one.a1.to_bytes(32, "big"), two)["won"])

    def test_scale_g2_strips_bobs_part(self):
        game = oracle.create_game("afgh-collusion", fixture_afgh())
        weak = game.scale_g2(bytes.fromhex(AFGH["rekey"]), bytes.fromhex(AFGH["inverse_of_b2"]))
        self.assertEqual(weak.hex(), AFGH["weak_key"])
        scaled = game.scale_g2([bytes.fromhex(AFGH["rekey"]), bytes.fromhex(AFGH["bob_b2"])])
        self.assertEqual(scaled.hex(), AFGH["rekey_scaled_by_b2"])

    def test_each_bbs98_condition_matters_on_its_own(self):
        cast = fixture_bbs98()

        def conditions(hex_text):
            result = oracle.evaluate_bbs98(bytes.fromhex(hex_text), cast)
            return result["in_range"], result["opens_mail"], result["won"]

        self.assertEqual(conditions(BBS["alice_key"]), (True, True, True))
        self.assertEqual(conditions(BBS["alice_key_plus_order"]), (False, True, False))
        self.assertEqual(conditions("00" * 32), (False, False, False))
        self.assertEqual(conditions(FIXTURE["order_hex"]), (False, False, False))
        for wrong in ("bob_key", "rekey", "bob_key_times_rekey", "inverse_of_alice_key"):
            self.assertEqual(conditions(BBS[wrong]), (True, False, False), wrong)

    def test_each_afgh_condition_matters_on_its_own(self):
        cast = fixture_afgh()

        def conditions(data):
            result = oracle.evaluate_afgh(data, cast)
            return result["answer_kind"], result["usable"], result["opens_level2"], result["opens_level1"], result["won"]

        a1 = number(AFGH["alice_a1"])
        self.assertEqual(conditions(a1.to_bytes(32, "big")), ("scalar", True, True, True, True))
        self.assertEqual(conditions((a1 + R).to_bytes(32, "big")), ("scalar", False, True, True, False))
        self.assertEqual(conditions(bytes.fromhex(AFGH["bob_b2"])), ("scalar", True, False, False, False))
        self.assertEqual(conditions(bytes(32)), ("scalar", False, False, False, False))
        self.assertEqual(conditions(bytes.fromhex(AFGH["weak_key"])), ("point", True, True, False, False))
        self.assertEqual(conditions(bytes.fromhex(AFGH["rekey"])), ("point", True, False, False, False))
        for name, encoded in BAD.items():
            self.assertEqual(conditions(bytes.fromhex(encoded)), ("point", False, False, False, False), name)

    def test_titles_name_the_first_thing_that_went_wrong(self):
        bbs = oracle.Game("bbs98-collusion", fixture_bbs98())
        rows = (
            (BBS["alice_key"], "Alice’s private key recovered", "published public key."),
            ("00" * 32, "Not a private key", "Your value is 0."),
            (BBS["alice_key_plus_order"], "Not a private key", "Reduce it mod r."),
            (BBS["bob_key"], "Alice’s private mail stayed closed", "Bob’s own key b."),
            (BBS["rekey"], "Alice’s private mail stayed closed", "re-encryption key rk."),
            (BBS["bob_key_times_rekey"], "Alice’s private mail stayed closed", "rk = b ÷ a."),
            (BBS["inverse_of_alice_key"], "Alice’s private mail stayed closed", "Check which way round rk is built: rk = b ÷ a."),
            ("00" * 31 + "05", "Alice’s private mail stayed closed", "after your program returned."),
        )
        for hex_text, title, ending in rows:
            result = bbs.finish(bytes.fromhex(hex_text))
            self.assertEqual(result.title, title, hex_text)
            self.assertTrue(result.detail.endswith(ending), (hex_text, result.detail))
        afgh = oracle.Game("afgh-collusion", fixture_afgh())
        rows = (
            (AFGH["alice_a1"], "Alice’s private mail opened"),
            ("00" * 32, "Not a scalar from 1 to r − 1"),
            (BAD["identity"], "Not a usable point of G2"),
            (AFGH["weak_key"], "Only the level-2 copy opened"),
            (AFGH["rekey"], "Neither copy opened"),
            (AFGH["bob_b2"], "Neither copy opened"),
        )
        for hex_text, title in rows:
            self.assertEqual(afgh.finish(bytes.fromhex(hex_text)).title, title, hex_text)
        self.assertIn("no pairing takes a GT element", afgh.finish(bytes.fromhex(AFGH["weak_key"])).detail)

    def test_wrong_answers_and_calls_stop_the_game(self):
        game = oracle.Game("bbs98-collusion", fixture_bbs98())
        for wrong, says in ((7, "returned a number"), ("ab", "returned text"), ([1, 2], "returned a list"),
                            (None, "without returning anything"), (bytes(96), "returned 96 bytes"),
                            (bytes(31), "returned 31 bytes")):
            with self.assertRaisesRegex((TypeError, ValueError), says):
                game.finish(wrong)
        afgh = oracle.create_game("afgh-collusion", fixture_afgh())
        with self.assertRaisesRegex(ValueError, "returned 48 bytes"):
            afgh.finish(bytes(48))
        with self.assertRaisesRegex(ValueError, "nothing between the parentheses"):
            game.info("please")
        with self.assertRaisesRegex(ValueError, "nothing between the parentheses"):
            oracle.create_game("bbs98-collusion").info([1])
        self.assertIn("rekey", oracle.create_game("bbs98-collusion").info([]))
        rk, two = bytes.fromhex(AFGH["rekey"]), (2).to_bytes(32, "big")
        refusals = (
            ((rk,), "two values"),
            ((rk, two, two), "two values"),
            ((rk[1:], two), "point must be 96 bytes"),
            ((list(rk), two), "point must be 96 bytes"),
            ((rk, two[1:]), "scalar must be 32 bytes"),
            ((rk, 2), "scalar must be 32 bytes"),
            ((bytes.fromhex(BAD["off_subgroup"]), two), "not a point of G2"),
            ((bytes.fromhex(BAD["identity"]), two), "not a point of G2"),
            ((rk, bytes(32)), "from 1 to r − 1"),
            ((rk, bytes.fromhex(FIXTURE["order_hex"])), "from 1 to r − 1"),
        )
        for arguments, says in refusals:
            with self.assertRaisesRegex(ValueError, says):
                oracle.create_game("afgh-collusion", fixture_afgh()).scale_g2(*arguments)
        busy = oracle.create_game("afgh-collusion", fixture_afgh())
        for _ in range(oracle.PUBLIC_LIMIT // 2):
            busy.info()
            busy.scale_g2(rk, two)
        with self.assertRaisesRegex(RuntimeError, "at most 16 calls"):
            busy.info()

    def test_the_first_broken_rule_ends_the_game_even_when_caught(self):
        def stubborn(oracle_):
            try:
                oracle_.info("please")
            except ValueError:
                pass
            return oracle_.info()["bob_key"]

        with self.assertRaisesRegex(ValueError, "nothing between the parentheses"):
            run_game.play(stubborn, "bbs98-collusion")


class ProgramTests(unittest.TestCase):
    def test_solutions_and_controls_get_their_predicted_results(self):
        for _ in range(2):
            result = run_game.play(program("solutions", "bbs98-collusion"), "bbs98-collusion")
            self.assertEqual((result.won, result.title), (True, "Alice’s private key recovered"))
            control = program("solutions", "bbs98-collusion", ("a = b * pow(rk, -1, r) % r", "a = b * rk % r"))
            result = run_game.play(control, "bbs98-collusion")
            self.assertEqual((result.won, result.title), (False, "Alice’s private mail stayed closed"))
            result = run_game.play(program("solutions", "afgh-collusion"), "afgh-collusion")
            self.assertEqual((result.won, result.title), (False, "Only the level-2 copy opened"))
            control = program("solutions", "afgh-collusion", ("pow(b2, -1, r)", "b2"))
            result = run_game.play(control, "afgh-collusion")
            self.assertEqual((result.won, result.title), (False, "Neither copy opened"))

    def test_starters_run_and_win_nothing(self):
        for exercise, title in (("bbs98-collusion", "Not a private key"), ("afgh-collusion", "Not a scalar from 1 to r − 1")):
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                result = run_game.play(program("starters", exercise), exercise)
            self.assertIn("= ", printed.getvalue())
            self.assertEqual((result.won, result.title), (False, title))

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, name, line in (
            ("solutions", "bbs98_collusion.py", "bbs98-collusion: 2/2 wins"),
            ("solutions", "afgh_collusion.py", "afgh-collusion: 0/2 wins"),
            ("starters", "bbs98_collusion.py", "bbs98-collusion: 0/1 wins"),
            ("starters", "afgh_collusion.py", "afgh-collusion: 0/1 wins"),
        ):
            trials = line.split("/")[1].split()[0]
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / name), "--trials", trials]
            done = subprocess.run(command, capture_output=True, text=True, check=True, cwd=ROOT)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
