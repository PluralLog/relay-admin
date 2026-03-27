"""
Tests for the PluralLog Admin API and additional protocol coverage.

Tests the admin dashboard endpoints, version negotiation,
rate limiting, maintenance, and edge cases around the sharing flow.

TODO - Note that these tests don't all run when I do Pytest, is there a reason for that?'
"""
import json
import base64
import os
import sys
import tempfile
import time
import unittest

import nacl.signing
import nacl.public
from nacl.encoding import RawEncoder

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from plurallog_relay.app import create_app
from plurallog_relay import config


# ─── Shared helpers ─────────────────────────────────────────────────

def _b64(raw_bytes: bytes) -> str:
    return base64.b64encode(raw_bytes).decode()


def _make_keypair():
    signing = nacl.signing.SigningKey.generate()
    exchange = nacl.public.PrivateKey.generate()
    return signing, exchange


def _headers(token=None):
    h = {
        "Content-Type": "application/json",
        "X-Protocol-Version": "1",
        "X-Feature-Set": "members:1,fronts:1,journal:1,chat:1,polls:1,analytics:1,meta:1",
    }
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def _admin_headers(admin_token="test-admin-token"):
    return {
        "Content-Type": "application/json",
        "X-Admin-Token": admin_token,
    }


def _register(client, signing_key, exchange_key, client_type="system", handle=None):
    r = client.post("/api/v1/register", headers=_headers(), json={
        "public_signing_key": _b64(bytes(signing_key.verify_key)),
        "public_exchange_key": _b64(bytes(exchange_key.public_key)),
        "handle": handle,
        "client_type": client_type,
        "protocol_version": 1,
        "feature_set": ["members:1", "fronts:1", "journal:1",
                        "chat:1", "polls:1", "analytics:1", "meta:1"],
    })
    assert r.status_code == 201, f"Registration failed: {r.get_json()}"
    return r.get_json()["user_id"]


def _authenticate(client, user_id, signing_key):
    r = client.post("/api/v1/auth/challenge",
                    headers=_headers(), json={"user_id": user_id})
    assert r.status_code == 200
    nonce = r.get_json()["nonce"]

    signed = signing_key.sign(nonce.encode("utf-8"), encoder=RawEncoder)
    signature_bytes = signed[:64]

    r = client.post("/api/v1/auth/token", headers=_headers(), json={
        "user_id": user_id,
        "nonce": nonce,
        "signature": _b64(signature_bytes),
    })
    assert r.status_code == 200, f"Auth failed: {r.get_json()}"
    return r.get_json()["token"]


def _upload_volume(client, token, signing_key, volume_name, version, payload):
    pad_size = ((len(payload) + 4095) // 4096) * 4096
    padded = payload + b'\x00' * (pad_size - len(payload))

    now = int(time.time())
    rounded = (now // 3600) * 3600

    header = {
        "volume_name": volume_name,
        "version": version,
        "modified_at": rounded,
        "size_bytes": len(padded),
        "event_tags": ["test"],
    }

    header_json = json.dumps(header, separators=(",", ":"))
    sign_input = header_json.encode("utf-8") + padded
    signed = signing_key.sign(sign_input, encoder=RawEncoder)
    signature_bytes = signed[:64]

    r = client.put(f"/api/v1/volumes/{volume_name}", headers=_headers(token), json={
        "control_header": header,
        "encrypted_payload": _b64(padded),
        "signature": _b64(signature_bytes),
    })
    assert r.status_code == 200, f"Upload failed: {r.get_json()}"



# ADMIN API TESTS


class TestAdminAPI(unittest.TestCase):
    """Tests for /api/v1/admin/* endpoints."""

    ADMIN_TOKEN = "test-admin-token"

    def setUp(self):
        # Set env BEFORE importing/creating app so admin.py picks it up
        os.environ["PLURALLOG_ADMIN_TOKEN"] = self.ADMIN_TOKEN

        # Force-reload admin module to pick up new env
        import importlib
        from plurallog_relay import admin
        importlib.reload(admin)

        self.tmpdir = tempfile.mkdtemp()
        self.app = create_app(
            db_path=os.path.join(self.tmpdir, "test.db"),
            vol_path=os.path.join(self.tmpdir, "volumes"),
        )
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

        # Create keypairs for test users
        self.sys_signing, self.sys_exchange = _make_keypair()
        self.friend_signing, self.friend_exchange = _make_keypair()

    def tearDown(self):
        os.environ.pop("PLURALLOG_ADMIN_TOKEN", None)

    # ─── Auth ──────────────────────────────────────────────────

    def test_admin_requires_token(self):
        """Requests without X-Admin-Token get 401."""
        r = self.client.get("/api/v1/admin/users")
        self.assertEqual(r.status_code, 401)

    def test_admin_rejects_wrong_token(self):
        """Wrong admin token gets 401."""
        r = self.client.get("/api/v1/admin/users",
                            headers=_admin_headers("wrong-token"))
        self.assertEqual(r.status_code, 401)

    def test_admin_accepts_correct_token(self):
        """Correct admin token succeeds."""
        r = self.client.get("/api/v1/admin/users",
                            headers=_admin_headers(self.ADMIN_TOKEN))
        self.assertEqual(r.status_code, 200)

    def test_admin_disabled_when_no_env_token(self):
        """If PLURALLOG_ADMIN_TOKEN is unset, admin returns 403 disabled."""
        os.environ.pop("PLURALLOG_ADMIN_TOKEN", None)

        import importlib
        from plurallog_relay import admin
        importlib.reload(admin)

        app = create_app(
            db_path=os.path.join(self.tmpdir, "disabled.db"),
            vol_path=os.path.join(self.tmpdir, "disabled_vols"),
        )
        app.config["TESTING"] = True
        c = app.test_client()

        r = c.get("/api/v1/admin/users",
                  headers=_admin_headers("anything"))
        self.assertEqual(r.status_code, 403)
        self.assertIn("admin_disabled", r.get_json()["error"])

        # Restore for tearDown
        os.environ["PLURALLOG_ADMIN_TOKEN"] = self.ADMIN_TOKEN
        importlib.reload(admin)

    # ─── Admin: List Users ─────────────────────────────────────

    def test_admin_list_users_empty(self):
        r = self.client.get("/api/v1/admin/users",
                            headers=_admin_headers(self.ADMIN_TOKEN))
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertEqual(data["total"], 0)
        self.assertEqual(data["users"], [])

    def test_admin_list_users_with_data(self):
        _register(self.client, self.sys_signing, self.sys_exchange,
                  "system", "admin_test_sys")
        _register(self.client, self.friend_signing, self.friend_exchange,
                  "friend", "admin_test_friend")

        r = self.client.get("/api/v1/admin/users",
                            headers=_admin_headers(self.ADMIN_TOKEN))
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertEqual(data["total"], 2)

        handles = {u["handle"] for u in data["users"]}
        self.assertIn("admin_test_sys", handles)
        self.assertIn("admin_test_friend", handles)

        # Verify no sensitive fields leaked
        for u in data["users"]:
            self.assertNotIn("public_signing_key", u)
            self.assertNotIn("public_exchange_key", u)

    # ─── Admin: User Detail ────────────────────────────────────

    def test_admin_get_user_detail(self):
        uid = _register(self.client, self.sys_signing, self.sys_exchange,
                        "system", "detail_user")
        token = _authenticate(self.client, uid, self.sys_signing)
        _upload_volume(self.client, token, self.sys_signing, "meta", 1, b"enc_meta")

        r = self.client.get(f"/api/v1/admin/users/{uid}",
                            headers=_admin_headers(self.ADMIN_TOKEN))
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertEqual(data["id"], uid)
        self.assertEqual(data["handle"], "detail_user")
        self.assertEqual(data["client_type"], "system")
        self.assertEqual(len(data["volumes"]), 1)
        self.assertEqual(data["volumes"][0]["volume_name"], "meta")

    def test_admin_get_user_not_found(self):
        r = self.client.get("/api/v1/admin/users/nonexistent-id",
                            headers=_admin_headers(self.ADMIN_TOKEN))
        self.assertEqual(r.status_code, 404)

    # ─── Admin: Delete User ────────────────────────────────────

    def test_admin_delete_user(self):
        uid = _register(self.client, self.sys_signing, self.sys_exchange,
                        "system", "delete_me")
        token = _authenticate(self.client, uid, self.sys_signing)
        _upload_volume(self.client, token, self.sys_signing, "meta", 1, b"data")

        r = self.client.delete(f"/api/v1/admin/users/{uid}",
                               headers=_admin_headers(self.ADMIN_TOKEN))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["status"], "deleted")

        # Confirm user is gone
        r = self.client.get(f"/api/v1/admin/users/{uid}",
                            headers=_admin_headers(self.ADMIN_TOKEN))
        self.assertEqual(r.status_code, 404)

    def test_admin_delete_user_not_found(self):
        r = self.client.delete("/api/v1/admin/users/nonexistent-id",
                               headers=_admin_headers(self.ADMIN_TOKEN))
        self.assertEqual(r.status_code, 404)

    # ─── Admin: Volumes ────────────────────────────────────────

    def test_admin_list_volumes_empty(self):
        r = self.client.get("/api/v1/admin/volumes",
                            headers=_admin_headers(self.ADMIN_TOKEN))
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertEqual(data["total"], 0)
        self.assertEqual(data["total_bytes"], 0)

    def test_admin_list_volumes_with_data(self):
        uid = _register(self.client, self.sys_signing, self.sys_exchange, "system")
        token = _authenticate(self.client, uid, self.sys_signing)
        _upload_volume(self.client, token, self.sys_signing, "meta", 1, b"meta_enc")
        _upload_volume(self.client, token, self.sys_signing, "members", 1, b"members_enc")

        r = self.client.get("/api/v1/admin/volumes",
                            headers=_admin_headers(self.ADMIN_TOKEN))
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertEqual(data["total"], 2)
        self.assertGreater(data["total_bytes"], 0)

        # Verify no encrypted payloads exposed
        for v in data["volumes"]:
            self.assertNotIn("encrypted_payload", v)
            self.assertNotIn("payload_path", v)
            self.assertNotIn("signature", v)

    # ─── Admin: Sharing ────────────────────────────────────────

    def test_admin_list_sharing(self):
        sys_id = _register(self.client, self.sys_signing, self.sys_exchange,
                           "system", "share_sys")
        friend_id = _register(self.client, self.friend_signing, self.friend_exchange,
                              "friend", "share_friend")
        friend_token = _authenticate(self.client, friend_id, self.friend_signing)

        # Create a sharing request
        self.client.post("/api/v1/sharing/request",
                         headers=_headers(friend_token),
                         json={"from_user_id": friend_id, "to_user_id": sys_id})

        r = self.client.get("/api/v1/admin/sharing",
                            headers=_admin_headers(self.ADMIN_TOKEN))
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertEqual(data["total"], 1)

        share = data["sharing"][0]
        self.assertEqual(share["system_user_id"], sys_id)
        self.assertEqual(share["friend_user_id"], friend_id)
        self.assertEqual(share["status"], "pending")
        # Must NOT include key material
        self.assertNotIn("encrypted_vek_blob", share)

    # ─── Admin: Sessions ───────────────────────────────────────

    def test_admin_session_stats(self):
        uid = _register(self.client, self.sys_signing, self.sys_exchange, "system")
        _authenticate(self.client, uid, self.sys_signing)

        r = self.client.get("/api/v1/admin/sessions",
                            headers=_admin_headers(self.ADMIN_TOKEN))
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertIn("active_sessions", data)
        self.assertGreaterEqual(data["active_sessions"], 1)

    # ─── Admin: Stats ──────────────────────────────────────────

    def test_admin_stats(self):
        _register(self.client, self.sys_signing, self.sys_exchange, "system")
        _register(self.client, self.friend_signing, self.friend_exchange, "friend")

        r = self.client.get("/api/v1/admin/stats",
                            headers=_admin_headers(self.ADMIN_TOKEN))
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertEqual(data["system_users"], 1)
        self.assertEqual(data["friend_users"], 1)
        self.assertIn("total_volumes", data)
        self.assertIn("active_shares", data)
        self.assertIn("volume_breakdown", data)

    # ─── Admin: Maintenance ────────────────────────────────────

    def test_admin_maintenance(self):
        r = self.client.post("/api/v1/admin/maintenance",
                             headers=_admin_headers(self.ADMIN_TOKEN))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["status"], "ok")

    # ─── Admin: Expire Sessions ────────────────────────────────

    def test_admin_expire_all_sessions(self):
        uid = _register(self.client, self.sys_signing, self.sys_exchange, "system")
        token = _authenticate(self.client, uid, self.sys_signing)

        # Verify session works
        r = self.client.get("/api/v1/volumes", headers=_headers(token))
        self.assertEqual(r.status_code, 200)

        # Expire all sessions via admin
        r = self.client.post("/api/v1/admin/sessions/expire-all",
                             headers=_admin_headers(self.ADMIN_TOKEN))
        self.assertEqual(r.status_code, 200)
        self.assertGreaterEqual(r.get_json()["sessions_expired"], 1)

        # Old token should now be invalid
        r = self.client.get("/api/v1/volumes", headers=_headers(token))
        self.assertEqual(r.status_code, 401)

    # ─── Admin: Protocol version not enforced on admin routes ──

    def test_admin_not_blocked_by_protocol_version(self):
        """Admin endpoints must not be blocked by min protocol version checks."""
        old_min = config.MIN_PROTOCOL_VERSION
        config.MIN_PROTOCOL_VERSION = 999  # Artificially high
        try:
            r = self.client.get("/api/v1/admin/users",
                                headers=_admin_headers(self.ADMIN_TOKEN))
            self.assertEqual(r.status_code, 200)

            r = self.client.get("/api/v1/admin/stats",
                                headers=_admin_headers(self.ADMIN_TOKEN))
            self.assertEqual(r.status_code, 200)
        finally:
            config.MIN_PROTOCOL_VERSION = old_min

    def test_admin_with_old_protocol_header_still_works(self):
        """Even if admin request has an old protocol version header, it should pass."""
        old_min = config.MIN_PROTOCOL_VERSION
        config.MIN_PROTOCOL_VERSION = 99
        try:
            headers = _admin_headers(self.ADMIN_TOKEN)
            headers["X-Protocol-Version"] = "1"
            r = self.client.get("/api/v1/admin/users", headers=headers)
            self.assertEqual(r.status_code, 200)
        finally:
            config.MIN_PROTOCOL_VERSION = old_min



# ADDITIONAL PROTOCOL TESTS


class TestProtocolEdgeCases(unittest.TestCase):
    """Additional tests for protocol edge cases."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.app = create_app(
            db_path=os.path.join(self.tmpdir, "test.db"),
            vol_path=os.path.join(self.tmpdir, "volumes"),
        )
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

        self.sys_signing, self.sys_exchange = _make_keypair()
        self.friend_signing, self.friend_exchange = _make_keypair()

    # ─── Registration edge cases ──────────────────────────

    def test_register_missing_fields(self):
        r = self.client.post("/api/v1/register",
                             headers=_headers(),
                             json={"client_type": "system"})
        self.assertEqual(r.status_code, 400)

    def test_register_invalid_client_type(self):
        r = self.client.post("/api/v1/register",
                             headers=_headers(),
                             json={
                                 "public_signing_key": _b64(bytes(self.sys_signing.verify_key)),
                                 "public_exchange_key": _b64(bytes(self.sys_exchange.public_key)),
                                 "client_type": "admin",
                                 "protocol_version": 1,
                                 "feature_set": [],
                             })
        self.assertEqual(r.status_code, 400)

    def test_register_invalid_base64_keys(self):
        r = self.client.post("/api/v1/register",
                             headers=_headers(),
                             json={
                                 "public_signing_key": "not-valid-base64!!!",
                                 "public_exchange_key": _b64(bytes(self.sys_exchange.public_key)),
                                 "client_type": "system",
                                 "protocol_version": 1,
                                 "feature_set": [],
                             })
        self.assertEqual(r.status_code, 400)

    def test_register_no_handle_is_ok(self):
        """Handle is optional."""
        r = self.client.post("/api/v1/register",
                             headers=_headers(),
                             json={
                                 "public_signing_key": _b64(bytes(self.sys_signing.verify_key)),
                                 "public_exchange_key": _b64(bytes(self.sys_exchange.public_key)),
                                 "client_type": "system",
                                 "protocol_version": 1,
                                 "feature_set": [],
                             })
        self.assertEqual(r.status_code, 201)

    # ─── Auth edge cases ──────────────────────────────────────

    def test_auth_challenge_unknown_user(self):
        r = self.client.post("/api/v1/auth/challenge",
                             headers=_headers(),
                             json={"user_id": "nonexistent"})
        self.assertEqual(r.status_code, 404)

    def test_auth_token_without_challenge(self):
        uid = _register(self.client, self.sys_signing, self.sys_exchange, "system")
        r = self.client.post("/api/v1/auth/token",
                             headers=_headers(),
                             json={
                                 "user_id": uid,
                                 "nonce": "fake-nonce",
                                 "signature": _b64(b"fake"),
                             })
        self.assertEqual(r.status_code, 403)

    def test_expired_token_rejected(self):
        """Expired session tokens should be rejected."""
        uid = _register(self.client, self.sys_signing, self.sys_exchange, "system")

        # Get a valid token
        r = self.client.post("/api/v1/auth/challenge",
                             headers=_headers(), json={"user_id": uid})
        nonce = r.get_json()["nonce"]
        signed = self.sys_signing.sign(nonce.encode("utf-8"), encoder=RawEncoder)
        r = self.client.post("/api/v1/auth/token", headers=_headers(), json={
            "user_id": uid, "nonce": nonce, "signature": _b64(signed[:64]),
        })
        token = r.get_json()["token"]

        # Manually expire it in the database
        from plurallog_relay.database import Database
        db = Database(os.path.join(self.tmpdir, "test.db"))
        db.execute("UPDATE auth_sessions SET expires_at = '2000-01-01T00:00:00' WHERE token = ?",
                   (token,))

        r = self.client.get("/api/v1/volumes", headers=_headers(token))
        self.assertEqual(r.status_code, 401)

    # ─── Volume edge cases ─────────────────────────────────────

    def test_upload_invalid_volume_name(self):
        uid = _register(self.client, self.sys_signing, self.sys_exchange, "system")
        token = _authenticate(self.client, uid, self.sys_signing)

        r = self.client.put("/api/v1/volumes/nonexistent_volume",
                            headers=_headers(token),
                            json={
                                "control_header": {"volume_name": "nonexistent_volume", "version": 1,
                                                    "modified_at": 0, "size_bytes": 0, "event_tags": []},
                                "encrypted_payload": _b64(b"x"),
                                "signature": _b64(b"x"),
                            })
        self.assertEqual(r.status_code, 400)

    def test_upload_vault_volume(self):
        """Vault volume type (added with sharing feature) should be accepted."""
        uid = _register(self.client, self.sys_signing, self.sys_exchange, "system")
        token = _authenticate(self.client, uid, self.sys_signing)
        _upload_volume(self.client, token, self.sys_signing, "vault", 1, b"vault_data")

        r = self.client.get("/api/v1/volumes", headers=_headers(token))
        self.assertEqual(r.status_code, 200)
        names = [v["volume_name"] for v in r.get_json()["volumes"]]
        self.assertIn("vault", names)

    def test_upload_missing_signature(self):
        uid = _register(self.client, self.sys_signing, self.sys_exchange, "system")
        token = _authenticate(self.client, uid, self.sys_signing)

        r = self.client.put("/api/v1/volumes/meta",
                            headers=_headers(token),
                            json={
                                "control_header": {"volume_name": "meta", "version": 1,
                                                    "modified_at": 0, "size_bytes": 0},
                                "encrypted_payload": _b64(b"data"),
                            })
        self.assertEqual(r.status_code, 400)

    def test_volume_version_gap_accepted(self):
        """Non-sequential versions (gaps) should be accepted per addendum."""
        uid = _register(self.client, self.sys_signing, self.sys_exchange, "system")
        token = _authenticate(self.client, uid, self.sys_signing)
        _upload_volume(self.client, token, self.sys_signing, "meta", 1, b"v1")
        _upload_volume(self.client, token, self.sys_signing, "meta", 5, b"v5")
        _upload_volume(self.client, token, self.sys_signing, "meta", 100, b"v100")

    def test_download_own_volume(self):
        uid = _register(self.client, self.sys_signing, self.sys_exchange, "system")
        token = _authenticate(self.client, uid, self.sys_signing)
        _upload_volume(self.client, token, self.sys_signing, "meta", 1, b"my_data")

        r = self.client.get("/api/v1/volumes/meta/download", headers=_headers(token))
        self.assertEqual(r.status_code, 200)
        self.assertIn("encrypted_payload", r.get_json())
        self.assertIn("signature", r.get_json())

    def test_download_own_volume_conditional_304(self):
        uid = _register(self.client, self.sys_signing, self.sys_exchange, "system")
        token = _authenticate(self.client, uid, self.sys_signing)
        _upload_volume(self.client, token, self.sys_signing, "meta", 1, b"data")

        r = self.client.get("/api/v1/volumes/meta/download",
                            headers={**_headers(token), "If-None-Match": "1"})
        self.assertEqual(r.status_code, 304)

    # ─── User management edge cases ────────────────────────────

    def test_update_handle(self):
        uid = _register(self.client, self.sys_signing, self.sys_exchange, "system", "old_handle")
        token = _authenticate(self.client, uid, self.sys_signing)

        r = self.client.patch("/api/v1/users/me",
                              headers=_headers(token),
                              json={"handle": "new_handle"})
        self.assertEqual(r.status_code, 200)

    def test_update_handle_conflict(self):
        _register(self.client, self.sys_signing, self.sys_exchange, "system", "taken_handle")
        sk2, ek2 = _make_keypair()
        uid2 = _register(self.client, sk2, ek2, "system", "other_handle")
        token2 = _authenticate(self.client, uid2, sk2)

        r = self.client.patch("/api/v1/users/me",
                              headers=_headers(token2),
                              json={"handle": "taken_handle"})
        self.assertEqual(r.status_code, 409)

    # Sharing edge cases

    def test_sharing_reject_flow(self):
        """System user rejecting a sharing request deletes it."""
        sys_id = _register(self.client, self.sys_signing, self.sys_exchange,
                           "system", "sys_reject")
        friend_id = _register(self.client, self.friend_signing, self.friend_exchange,
                              "friend", "friend_reject")
        sys_token = _authenticate(self.client, sys_id, self.sys_signing)
        friend_token = _authenticate(self.client, friend_id, self.friend_signing)

        r = self.client.post("/api/v1/sharing/request",
                             headers=_headers(friend_token),
                             json={"from_user_id": friend_id, "to_user_id": sys_id})
        sharing_id = r.get_json()["id"]

        r = self.client.post("/api/v1/sharing/respond",
                             headers=_headers(sys_token),
                             json={"request_id": sharing_id, "accepted": False})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["status"], "rejected")

        # No pending requests left
        r = self.client.get("/api/v1/sharing/requests",
                            headers=_headers(sys_token))
        self.assertEqual(len(r.get_json()["requests"]), 0)

    def test_friend_side_revocation(self):
        """Friend can also revoke a sharing relationship."""
        sys_id = _register(self.client, self.sys_signing, self.sys_exchange,
                           "system", "sys_frevoke")
        friend_id = _register(self.client, self.friend_signing, self.friend_exchange,
                              "friend", "friend_frevoke")
        sys_token = _authenticate(self.client, sys_id, self.sys_signing)
        friend_token = _authenticate(self.client, friend_id, self.friend_signing)

        r = self.client.post("/api/v1/sharing/request",
                             headers=_headers(friend_token),
                             json={"from_user_id": friend_id, "to_user_id": sys_id})
        sharing_id = r.get_json()["id"]

        self.client.post("/api/v1/sharing/respond",
                         headers=_headers(sys_token),
                         json={
                             "request_id": sharing_id,
                             "accepted": True,
                             "encrypted_vek_blob": _b64(b"vek"),
                             "permissions": {"share_front_status": True},
                         })

        # Friend revokes
        r = self.client.delete(f"/api/v1/sharing/{sharing_id}",
                               headers=_headers(friend_token))
        self.assertEqual(r.status_code, 204)

    def test_sharing_duplicate_request(self):
        """Sending a duplicate sharing request returns 409."""
        sys_id = _register(self.client, self.sys_signing, self.sys_exchange,
                           "system", "sys_dup")
        friend_id = _register(self.client, self.friend_signing, self.friend_exchange,
                              "friend", "friend_dup")
        friend_token = _authenticate(self.client, friend_id, self.friend_signing)

        r = self.client.post("/api/v1/sharing/request",
                             headers=_headers(friend_token),
                             json={"from_user_id": friend_id, "to_user_id": sys_id})
        self.assertEqual(r.status_code, 201)

        r = self.client.post("/api/v1/sharing/request",
                             headers=_headers(friend_token),
                             json={"from_user_id": friend_id, "to_user_id": sys_id})
        self.assertEqual(r.status_code, 409)

    def test_vault_sharing_permission(self):
        """The vault volume should be shareable via share_vault permission."""
        sys_id = _register(self.client, self.sys_signing, self.sys_exchange,
                           "system", "sys_vault")

        # Register friend with vault support in feature_set
        r = self.client.post("/api/v1/register", headers=_headers(), json={
            "public_signing_key": _b64(bytes(self.friend_signing.verify_key)),
            "public_exchange_key": _b64(bytes(self.friend_exchange.public_key)),
            "handle": "friend_vault",
            "client_type": "friend",
            "protocol_version": 1,
            "feature_set": ["members:1", "fronts:1", "journal:1",
                            "chat:1", "polls:1", "analytics:1", "meta:1", "vault:1"],
        })
        friend_id = r.get_json()["user_id"]

        sys_token = _authenticate(self.client, sys_id, self.sys_signing)
        friend_token = _authenticate(self.client, friend_id, self.friend_signing)

        # Upload vault and fronts volumes
        _upload_volume(self.client, sys_token, self.sys_signing, "vault", 1, b"vault_data")
        _upload_volume(self.client, sys_token, self.sys_signing, "fronts", 1, b"fronts_data")

        # Create sharing with vault permission
        r = self.client.post("/api/v1/sharing/request",
                             headers=_headers(friend_token),
                             json={"from_user_id": friend_id, "to_user_id": sys_id})
        sharing_id = r.get_json()["id"]

        self.client.post("/api/v1/sharing/respond",
                         headers=_headers(sys_token),
                         json={
                             "request_id": sharing_id,
                             "accepted": True,
                             "encrypted_vek_blob": _b64(b"vek_for_vault"),
                             "permissions": {
                                 "share_front_status": True,
                                 "share_vault": True,
                             },
                         })

        # Friend should see vault in shared volumes
        r = self.client.get(f"/api/v1/shared/{sys_id}/volumes",
                            headers=_headers(friend_token))
        self.assertEqual(r.status_code, 200)
        names = [v["volume_name"] for v in r.get_json()["volumes"]]
        self.assertIn("vault", names)
        self.assertIn("fronts", names)

    def test_vault_not_shared_without_permission(self):
        """Without share_vault permission, vault volume is inaccessible."""
        sys_id = _register(self.client, self.sys_signing, self.sys_exchange,
                           "system", "sys_novault")
        friend_id = _register(self.client, self.friend_signing, self.friend_exchange,
                              "friend", "friend_novault")
        sys_token = _authenticate(self.client, sys_id, self.sys_signing)
        friend_token = _authenticate(self.client, friend_id, self.friend_signing)

        _upload_volume(self.client, sys_token, self.sys_signing, "vault", 1, b"vault_data")

        r = self.client.post("/api/v1/sharing/request",
                             headers=_headers(friend_token),
                             json={"from_user_id": friend_id, "to_user_id": sys_id})
        sharing_id = r.get_json()["id"]

        self.client.post("/api/v1/sharing/respond",
                         headers=_headers(sys_token),
                         json={
                             "request_id": sharing_id,
                             "accepted": True,
                             "encrypted_vek_blob": _b64(b"vek"),
                             "permissions": {"share_front_status": True},
                         })

        # Vault should NOT be in the list
        r = self.client.get(f"/api/v1/shared/{sys_id}/volumes",
                            headers=_headers(friend_token))
        names = [v["volume_name"] for v in r.get_json()["volumes"]]
        self.assertNotIn("vault", names)

        # Direct access to vault volume should 403
        r = self.client.get(f"/api/v1/shared/{sys_id}/volumes/vault",
                            headers=_headers(friend_token))
        self.assertEqual(r.status_code, 403)

    # ─── Maintenance endpoint ──────────────────────────────────

    def test_public_maintenance_endpoint(self):
        """The non-admin maintenance endpoint should also work."""
        r = self.client.post("/api/v1/_maintenance",
                             headers={"Content-Type": "application/json"})
        self.assertEqual(r.status_code, 200)

    # ─── CORS ──────────────────────────────────────────────────

    def test_cors_preflight(self):
        r = self.client.options("/api/v1/health")
        self.assertEqual(r.status_code, 204)
        self.assertIn("Access-Control-Allow-Origin", r.headers)

    # ─── Upgrade hint header ───────────────────────────────────

    def test_upgrade_available_header(self):
        old_val = config.LATEST_CLIENT_VERSION
        config.LATEST_CLIENT_VERSION = "2.0.0"
        try:
            r = self.client.get("/api/v1/health")
            self.assertIn("X-Upgrade-Available", r.headers)
            self.assertIn("2.0.0", r.headers["X-Upgrade-Available"])
        finally:
            config.LATEST_CLIENT_VERSION = old_val



# PERMISSIONS TESTS (extended)


class TestPermissionsExtended(unittest.TestCase):
    """Extended permission mapping tests including vault."""

    def test_vault_permission_maps_to_vault_volume(self):
        from plurallog_relay.permissions import permissions_to_volumes
        vols = permissions_to_volumes({"share_vault": True})
        self.assertIn("vault", vols)
        self.assertIn("meta", vols)

    def test_vault_not_included_by_default(self):
        from plurallog_relay.permissions import permissions_to_volumes
        vols = permissions_to_volumes({})
        self.assertNotIn("vault", vols)

    def test_is_volume_allowed_invalid_json(self):
        from plurallog_relay.permissions import is_volume_allowed
        # Should gracefully handle invalid JSON
        self.assertTrue(is_volume_allowed("invalid-json", "meta"))
        self.assertFalse(is_volume_allowed("invalid-json", "vault"))

    def test_is_volume_allowed_none(self):
        from plurallog_relay.permissions import is_volume_allowed
        self.assertTrue(is_volume_allowed(None, "meta"))
        self.assertFalse(is_volume_allowed(None, "journal"))

    def test_vault_in_valid_volume_names(self):
        from plurallog_relay.permissions import VALID_VOLUME_NAMES
        self.assertIn("vault", VALID_VOLUME_NAMES)



# VOLUME STORE TESTS


class TestVolumeStore(unittest.TestCase):
    """Unit tests for the filesystem volume store."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        from plurallog_relay.volume_store import VolumeStore
        self.store = VolumeStore(self.tmpdir)

    def test_store_and_load(self):
        data = b"encrypted_blob_content"
        self.store.store("user1", "meta", data)
        loaded = self.store.load("user1", "meta")
        self.assertEqual(loaded, data)

    def test_load_nonexistent(self):
        self.assertIsNone(self.store.load("nouser", "meta"))

    def test_delete_volume(self):
        self.store.store("user1", "meta", b"data")
        self.store.delete_volume("user1", "meta")
        self.assertIsNone(self.store.load("user1", "meta"))

    def test_delete_user(self):
        self.store.store("user1", "meta", b"data1")
        self.store.store("user1", "members", b"data2")
        self.store.delete_user("user1")
        self.assertIsNone(self.store.load("user1", "meta"))
        self.assertIsNone(self.store.load("user1", "members"))

    def test_get_size(self):
        data = b"some_data_12345"
        self.store.store("user1", "meta", data)
        self.assertEqual(self.store.get_size("user1", "meta"), len(data))

    def test_get_size_nonexistent(self):
        self.assertEqual(self.store.get_size("nouser", "meta"), 0)



# CRYPTO UTILITY TESTS


class TestCryptoUtils(unittest.TestCase):
    """Unit tests for crypto helper functions."""

    def test_generate_nonce_is_unique(self):
        from plurallog_relay.crypto import generate_nonce
        n1 = generate_nonce()
        n2 = generate_nonce()
        self.assertNotEqual(n1, n2)
        # Should be valid base64
        base64.b64decode(n1)

    def test_generate_session_token_is_unique(self):
        from plurallog_relay.crypto import generate_session_token
        t1 = generate_session_token()
        t2 = generate_session_token()
        self.assertNotEqual(t1, t2)

    def test_generate_invite_code_format(self):
        from plurallog_relay.crypto import generate_invite_code
        code = generate_invite_code(12)
        self.assertEqual(len(code), 12)
        # Should contain only the defined alphabet chars
        allowed = set("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")
        for c in code:
            self.assertIn(c, allowed)

    def test_verify_signature_valid(self):
        from plurallog_relay.crypto import verify_ed25519_signature
        key = nacl.signing.SigningKey.generate()
        message = b"test message"
        signed = key.sign(message, encoder=RawEncoder)
        sig = signed[:64]

        self.assertTrue(verify_ed25519_signature(
            _b64(bytes(key.verify_key)), message, _b64(sig)))

    def test_verify_signature_invalid(self):
        from plurallog_relay.crypto import verify_ed25519_signature
        key = nacl.signing.SigningKey.generate()
        self.assertFalse(verify_ed25519_signature(
            _b64(bytes(key.verify_key)), b"message", _b64(b"bad_sig" * 10)))

    def test_proof_of_work_disabled(self):
        from plurallog_relay.crypto import verify_proof_of_work
        # With difficulty 0, always passes
        self.assertTrue(verify_proof_of_work("any", "any", difficulty=0))



# DATABASE UNIT TESTS


class TestDatabase(unittest.TestCase):
    """Unit tests for the database layer."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        from plurallog_relay.database import Database
        self.db = Database(os.path.join(self.tmpdir, "test.db"))

    def test_create_and_get_user(self):
        self.db.create_user("u1", "sign_key", "exch_key", "testuser",
                            "system", 1, '["meta:1"]')
        user = self.db.get_user("u1")
        self.assertIsNotNone(user)
        self.assertEqual(user["handle"], "testuser")
        self.assertEqual(user["client_type"], "system")

    def test_get_nonexistent_user(self):
        self.assertIsNone(self.db.get_user("nope"))

    def test_count_users(self):
        self.assertEqual(self.db.count_users(), 0)
        self.db.create_user("u1", "sk", "ek", None, "system", 1, "[]")
        self.assertEqual(self.db.count_users(), 1)

    def test_delete_user_cascades(self):
        self.db.create_user("u1", "sk", "ek", "h1", "system", 1, "[]")
        self.db.create_user("u2", "sk2", "ek2", "h2", "friend", 1, "[]")
        self.db.create_sharing("s1", "u1", "u2")
        self.db.store_session("tok1", "u1", "2099-01-01T00:00:00")

        self.db.delete_user("u1")
        self.assertIsNone(self.db.get_user("u1"))
        self.assertIsNone(self.db.get_sharing("s1"))

    def test_rate_limit_allows_within_limit(self):
        self.assertTrue(self.db.check_rate_limit("test:key", 5))
        self.assertTrue(self.db.check_rate_limit("test:key", 5))

    def test_rate_limit_blocks_over_limit(self):
        for _ in range(3):
            self.db.check_rate_limit("test:key2", 3)
        self.assertFalse(self.db.check_rate_limit("test:key2", 3))

    def test_upsert_volume(self):
        self.db.create_user("u1", "sk", "ek", None, "system", 1, "[]")
        self.db.upsert_volume("u1", "meta", 1, "{}", "/path", "sig", 100)
        vol = self.db.get_volume("u1", "meta")
        self.assertIsNotNone(vol)
        self.assertEqual(vol["version"], 1)

        # Update same volume
        self.db.upsert_volume("u1", "meta", 2, "{}", "/path2", "sig2", 200)
        vol = self.db.get_volume("u1", "meta")
        self.assertEqual(vol["version"], 2)

    def test_cleanup_expired(self):
        self.db.create_user("u1", "sk", "ek", None, "system", 1, "[]")
        self.db.store_session("old_token", "u1", "2000-01-01T00:00:00")
        self.db.store_session("valid_token", "u1", "2099-01-01T00:00:00")

        self.db.cleanup_expired()

        self.assertIsNone(self.db.get_session("old_token"))
        self.assertIsNotNone(self.db.get_session("valid_token"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
