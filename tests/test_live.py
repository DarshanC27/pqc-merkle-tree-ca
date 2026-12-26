"""What happened when the system ran in real containers. run.py plays the demo first and says where its record is."""
import json
import os
from pathlib import Path

import pytest

RECORD = Path(os.environ.get("LIVE_RECORD", "results/live.json"))
live = json.loads(RECORD.read_text()) if RECORD.exists() else None
pytestmark = pytest.mark.skipif(live is None, reason="the live demo hasn't been played")


@pytest.mark.parametrize("n", range(1, 11))
def test_each_step_of_the_data_flow_happened(n):
    step = next(s for s in live["steps"] if s["step"] == n)
    assert step["ok"], step


def test_clients_with_new_landmarks_get_the_small_form_and_others_the_large_one():
    got = {v["state"]: v["form"] for v in live["visits"]}
    assert got == {"up to date": "landmark", "never updated": "standalone", "an old landmark": "standalone", "after an update": "landmark"}
    small, large = live["visits"][0]["received"], live["visits"][1]["received"]
    assert small < 4500 and large - small > 3 * 2420 - 10 * 32  # three signatures, less a few hashes


def test_clients_can_reach_only_the_publisher_and_the_web_server():
    assert live["reach"] == {"client-1 to the authority": False, "client-1 to a co-signer": False, "client-1 to the publisher's other side": False,
                             "client-1 to the publisher": True, "client-1 to the web server": True}


@pytest.mark.parametrize("n", range(8))
def test_every_cheat_over_the_network_was_refused_or_noticed(n):
    cheat = live["cheats"][n]
    assert not cheat["accepted"] and cheat["reason"], cheat
    assert len(live["cheats"]) == 8
