# SPDX-License-Identifier: GPL-3.0-or-later
# T262 - what the root part of the door allows (ADR-0018). Run by `cargo test` (door/tests.rs), which passes the
# program as it is written to a server. Only the step that runs the core is replaced.
import base64
import importlib.machinery
import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest

PROGRAM = sys.argv.pop(1)


def key(n):
    return base64.b64encode(bytes([n]) * 32).decode()


OWNER, FRIEND, GUEST, STRANGER = key(1), key(2), key(3), key(9)


def code_id(n):
    return "%032x" % n


class Door(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        os.environ["DNET_DOOR_ROOT"] = self.root.name
        loader = importlib.machinery.SourceFileLoader("dnet_door", PROGRAM)
        self.door = importlib.util.module_from_spec(importlib.util.spec_from_loader("dnet_door", loader))
        loader.exec_module(self.door)
        os.makedirs(self.door.PRIMARY)
        os.makedirs(self.door.STATE)
        with open(self.door.PRIMARY + "/session.public", "w") as f:
            f.write(key(7))
        self.put_devices([{"public_key": OWNER, "name": "Owner"}])
        test = self

        class Keeper(self.door.Keeper):
            def change(self, args, always_restart):
                devices = test.devices()
                if args[0] == "add":
                    if not any(d["public_key"] == args[3] for d in devices):
                        devices.append({"public_key": args[3], "name": args[4]})
                    test.put_devices(devices)
                    return {"name": args[4], "address": "10.9.0.%d" % len(devices)}
                test.put_devices([d for d in devices if d["public_key"] != args[3]])
                return {}

        self.keeper = Keeper()
        self.sent = 0

    def tearDown(self):
        self.root.cleanup()

    def devices(self):
        with open(self.door.REG) as f:
            return json.load(f)["devices"]

    def put_devices(self, devices):
        with open(self.door.REG, "w") as f:
            json.dump({"devices": devices}, f)

    def manage(self, actor, e=None, **request):
        self.sent += 1
        return self.keeper.command(
            {"cmd": "manage", "actor": actor, "e": e or "e%d" % self.sent, "request": request})

    def invite(self, actor, n, can_invite=False, template="owner's details"):
        return self.manage(actor, op="invite", id=code_id(n), psk=key(100 + n), template=template,
                           can_invite=can_invite)

    def join(self, n, who, name="Phone"):
        return self.keeper.command({"cmd": "join", "id": code_id(n), "public_key": who, "name": name})

    def refused(self, word, call, *args, **kwargs):
        with self.assertRaises(self.door.Refused) as raised:
            call(*args, **kwargs)
        self.assertEqual(str(raised.exception), word)

    def friend_who_may_invite(self):
        self.invite(OWNER, 1, can_invite=True)
        self.join(1, FRIEND, "Friend")

    def test_a_removed_device_cannot_use_its_code_again(self):
        self.invite(OWNER, 1, can_invite=True)
        self.join(1, FRIEND)
        self.manage(OWNER, op="remove", key=FRIEND)
        self.refused("bad_code", self.join, 1, FRIEND)

    def test_nor_when_the_setup_script_removed_it(self):
        self.invite(OWNER, 1)
        self.join(1, FRIEND)
        self.put_devices([d for d in self.devices() if d["public_key"] != FRIEND])
        self.refused("bad_code", self.join, 1, FRIEND)

    def test_somebody_not_on_the_server_leaves_no_trace(self):
        self.refused("not_a_member", self.manage, STRANGER, op="list")
        self.assertFalse(os.path.exists(self.door.SEEN))

    def test_a_request_is_taken_once_even_after_a_restart(self):
        self.manage(OWNER, e="same", op="list")
        self.refused("replayed", self.manage, OWNER, e="same", op="list")
        again = type(self.keeper)()
        self.refused("replayed", again.command,
                     {"cmd": "manage", "actor": OWNER, "e": "same", "request": {"op": "list"}})

    def test_one_member_cannot_use_up_everybody_elses_requests(self):
        self.friend_who_may_invite()
        for n in range(self.door.MAX_SEEN_EACH):
            self.manage(FRIEND, e="f%d" % n, op="list")
        self.refused("busy", self.manage, FRIEND, e="more", op="list")
        self.manage(OWNER, op="list")

    def test_somebody_let_on_by_a_friend_gets_the_owners_details(self):
        self.friend_who_may_invite()
        self.invite(FRIEND, 2, template="somewhere else entirely")
        self.assertEqual(self.join(2, GUEST)["template"], "owner's details")

    def test_allowing_a_friend_leaves_the_owners_details_for_their_codes(self):
        self.invite(OWNER, 1)
        self.join(1, FRIEND, "Friend")
        self.manage(OWNER, op="allow", key=FRIEND, allowed=True, template="newer details")
        self.invite(FRIEND, 2, template="somewhere else entirely")
        self.assertEqual(self.join(2, GUEST)["template"], "newer details")

    def test_a_friend_who_may_no_longer_invite_may_no_longer_remove(self):
        self.friend_who_may_invite()
        self.invite(FRIEND, 2)
        self.join(2, GUEST, "Guest")
        self.manage(OWNER, op="allow", key=FRIEND, allowed=False)
        self.refused("not_allowed", self.manage, FRIEND, op="remove", key=GUEST)

    def test_a_right_does_not_come_back_with_a_device_the_setup_script_removed(self):
        self.friend_who_may_invite()
        friend = [d for d in self.devices() if d["public_key"] == FRIEND]
        self.put_devices([d for d in self.devices() if d["public_key"] != FRIEND])
        self.manage(OWNER, op="list")
        self.put_devices(self.devices() + friend)
        self.refused("not_allowed", self.invite, FRIEND, 2)


class Places(unittest.TestCase):
    """How many requests may be open at once, and for whom."""

    def test_strangers_cannot_take_every_place(self):
        os.environ["DNET_DOOR_ROOT"] = ""
        loader = importlib.machinery.SourceFileLoader("dnet_door", PROGRAM)
        door = importlib.util.module_from_spec(importlib.util.spec_from_loader("dnet_door", loader))
        loader.exec_module(door)
        places = door.Places()
        self.assertEqual(sum(places.take("198.51.100.1") for _ in range(50)), door.PLACES_EACH)
        for n in range(2, 100):
            places.take("198.51.100.%d" % n)
        self.assertFalse(places.take("203.0.113.1"))
        self.assertTrue(places.take("127.0.0.1"), "members coming through the tunnel keep places of their own")
        places.give_back("198.51.100.1")
        self.assertTrue(places.take("203.0.113.1"))


if __name__ == "__main__":
    unittest.main()
