"""
Tests for following a log file that is still being written (Step 14).

Every test is about the same promise: each complete line is returned exactly
once and in order, whatever happens to the file in between.
"""

import os

import pytest

from app.core.ingestion.tailer import MAX_LINE_BYTES, LogTailer, Position


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


@pytest.fixture
def log(tmp_path):
    return tmp_path / "access.log"


@pytest.fixture
def clock():
    return Clock()


def append(path, text):
    with path.open("a", encoding="utf-8") as f:
        f.write(text)


def texts(tailer, n=1000):
    return [line.text for line in tailer.read(n)]


def rotate(log):
    """What logrotate does by default: shift the numbers, then a new empty file."""
    for i in range(5, 0, -1):
        old = log.with_name(f"{log.name}.{i}")
        if old.exists():
            old.rename(log.with_name(f"{log.name}.{i + 1}"))
    log.rename(log.with_name(log.name + ".1"))
    log.touch()


# ---- plain following -------------------------------------------------------------

def test_starts_at_the_end_by_default(log):
    append(log, "old\n")
    tailer = LogTailer(log)
    assert texts(tailer) == []
    append(log, "new\n")
    assert texts(tailer) == ["new"]
    assert texts(tailer) == []


def test_can_start_at_the_beginning(log):
    append(log, "a\nb\n")
    assert texts(LogTailer(log, from_start=True)) == ["a", "b"]


def test_starting_in_the_middle_of_a_line_skips_the_rest_of_it(log):
    append(log, "half a li")
    tailer = LogTailer(log)
    append(log, "ne\nnext\n")
    assert texts(tailer) == ["next"]


def test_a_half_written_line_waits_for_its_end(log):
    append(log, "one\ntw")
    tailer = LogTailer(log, from_start=True)
    assert texts(tailer) == ["one"]
    append(log, "o\n")
    assert texts(tailer) == ["two"]


def test_a_character_split_between_two_writes_survives(log):
    log.write_bytes(b"caf" + b"\xc3")
    tailer = LogTailer(log, from_start=True)
    assert texts(tailer) == []
    with log.open("ab") as f:
        f.write(b"\xa9\n")
    assert texts(tailer) == ["café"]


def test_returns_at_most_the_lines_asked_for(log):
    append(log, "a\nb\nc\n")
    tailer = LogTailer(log, from_start=True)
    assert texts(tailer, 2) == ["a", "b"]
    assert not tailer.caught_up()
    assert texts(tailer, 2) == ["c"]
    assert tailer.caught_up()


def test_waits_for_a_file_that_does_not_exist_yet(log):
    tailer = LogTailer(log)
    assert texts(tailer) == []
    append(log, "first\n")
    assert texts(tailer) == ["first"]      # all of a file born after we started is new


def test_an_endless_line_cannot_fill_the_memory(log):
    append(log, "x" * (MAX_LINE_BYTES * 3) + "\nnormal\n")
    lines = texts(LogTailer(log, from_start=True))
    assert lines[-1] == "normal"
    assert max(map(len, lines)) <= MAX_LINE_BYTES


# ---- rotation --------------------------------------------------------------------

def test_rotation_reads_the_rest_of_the_old_file_first(log, clock):
    append(log, "a\n")
    tailer = LogTailer(log, from_start=True, rotate_wait=5, clock=clock)
    append(log, "b\n")
    rotate(log)
    append(log, "c\n")
    assert texts(tailer) == ["a", "b"]
    clock.now += 6
    assert texts(tailer) == ["c"]


def test_nginx_may_keep_writing_to_the_renamed_file_for_a_while(log, clock):
    append(log, "a\n")
    tailer = LogTailer(log, from_start=True, rotate_wait=5, clock=clock)
    assert texts(tailer) == ["a"]
    rotate(log)
    assert texts(tailer) == []
    clock.now += 4
    append(log.with_name("access.log.1"), "late\n")
    append(log, "new\n")
    assert texts(tailer) == ["late"]       # and the wait starts again
    clock.now += 4
    assert texts(tailer) == []
    clock.now += 2
    assert texts(tailer) == ["new"]


def test_last_line_of_a_rotated_file_counts_without_a_newline(log, clock):
    append(log, "a\ncut")
    tailer = LogTailer(log, from_start=True, rotate_wait=5, clock=clock)
    rotate(log)
    append(log, "b\n")
    assert texts(tailer) == ["a"]
    clock.now += 6
    assert texts(tailer) == ["cut", "b"]


def test_truncation_in_place(log):
    append(log, "a\nb\nc\n")
    tailer = LogTailer(log, from_start=True)
    assert texts(tailer) == ["a", "b", "c"]
    os.truncate(log, 0)                    # logrotate's copytruncate
    append(log, "d\n")
    assert texts(tailer) == ["d"]


def test_truncated_and_already_longer_than_before(log):
    append(log, "a\n")
    tailer = LogTailer(log, from_start=True)
    assert texts(tailer) == ["a"]
    os.truncate(log, 0)
    append(log, "much longer than before\n")
    assert texts(tailer) == ["much longer than before"]


# ---- restarts --------------------------------------------------------------------

def restart(log, line, **kwargs):
    return LogTailer(log, position=Position.from_dict(line.position().to_dict()), **kwargs)


def test_restart_continues_after_the_last_saved_line(log):
    append(log, "a\nb\nc\n")
    done = LogTailer(log, from_start=True).read(2)[-1]
    append(log, "d\n")
    tailer = restart(log, done)
    assert texts(tailer) == ["c", "d"]
    assert not tailer.lost_position


def test_position_is_known_before_the_first_line(log):
    append(log, "old\n")
    start = LogTailer(log).position()
    append(log, "written while we were down\n")
    assert texts(LogTailer(log, position=start)) == ["written while we were down"]


@pytest.mark.parametrize("rotations", [1, 2, 3])
def test_restart_after_rotations_while_we_were_down(log, clock, rotations):
    append(log, "a\nb\n")
    done = LogTailer(log, from_start=True).read(1)[-1]
    expected = ["b"]
    for i in range(rotations):
        os.utime(log, (1000 + i, 1000 + i))
        rotate(log)
        append(log, f"after {i}\n")
        expected.append(f"after {i}")
    tailer = restart(log, done, rotate_wait=0, clock=clock)
    got = []
    for _ in range(10):
        got += texts(tailer)
    assert got == expected
    assert not tailer.lost_position


def test_restart_when_the_old_file_is_gone_says_so(log):
    append(log, "a\nb\n")
    done = LogTailer(log, from_start=True).read(1)[-1]
    rotate(log)
    append(log, "c\n")
    log.with_name("access.log.1").unlink()
    tailer = restart(log, done)
    assert texts(tailer) == ["c"]
    assert tailer.lost_position


def test_restart_notices_a_different_file_with_the_same_inode(log):
    append(log, "a\nb\n")
    done = LogTailer(log, from_start=True).read(1)[-1]
    os.truncate(log, 0)
    append(log, "x\ny\nz\n")
    tailer = restart(log, done)
    assert texts(tailer) == ["x", "y", "z"]
    assert tailer.lost_position


def test_copies_next_to_the_log_are_not_read(log, clock):
    append(log, "a\n")
    done = LogTailer(log, from_start=True).read(1)[-1]
    rotate(log)
    append(log.with_name("access.log.bak"), "copy\n")
    append(log.with_name("access.log.2.gz"), "zip\n")
    append(log, "b\n")
    tailer = restart(log, done, rotate_wait=0, clock=clock)
    assert texts(tailer) + texts(tailer) == ["b"]


def test_line_ids_are_the_same_after_a_restart_and_differ_between_lines(log):
    append(log, "same\nsame\n")
    first = LogTailer(log, from_start=True).read(10)
    again = LogTailer(log, from_start=True).read(10)
    assert [x.id for x in first] == [x.id for x in again]
    assert first[0].id != first[1].id


def test_position_file_round_trip(tmp_path, log):
    append(log, "a\n")
    position = LogTailer(log, from_start=True).read(1)[0].position()
    position.save(tmp_path / "state.json")
    assert Position.load(tmp_path / "state.json") == position
    assert Position.load(tmp_path / "missing.json") is None
    (tmp_path / "bad.json").write_text('{"inode": 1}')
    with pytest.raises(ValueError):
        Position.load(tmp_path / "bad.json")
