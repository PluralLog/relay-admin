"""
Admin API endpoints for the PluralLog Relay Server.
  - All admin endpoints require the X-Admin-Token header to match
    the PLURALLOG_ADMIN_TOKEN environment variable.
  - If PLURALLOG_ADMIN_TOKEN is not set, all admin endpoints return 403.
  - Admin endpoints expose ONLY metadata that the server already stores
    in plaintext (UUIDs, handles, volume sizes, timestamps, etc).
  - Admin endpoints NEVER return encrypted payloads, VEK blobs, or key material.
  - The admin token should only be shared with the co-deployed admin dashboard
    over an internal network — never exposed to the public internet.

INTEGRATION:
  Add to your relay server by calling register_admin_routes(app) in create_app().
  Set PLURALLOG_ADMIN_TOKEN as an environment variable. If unset, admin API is disabled.
"""
import json
import os
import hashlib
import secrets
import time
import logging
from datetime import datetime, timezone
from functools import wraps

from flask import request, jsonify

logger = logging.getLogger(__name__)

ADMIN_TOKEN = os.environ.get("PLURALLOG_ADMIN_TOKEN", "")


def _require_admin(f):
    """Decorator: require valid admin token via X-Admin-Token header."""
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not ADMIN_TOKEN:
            return jsonify({
                "error": "admin_disabled",
                "message": "Admin API is disabled. Set PLURALLOG_ADMIN_TOKEN to enable.",
            }), 403

        provided = request.headers.get("X-Admin-Token", "")
        # Constant-time comparison to prevent timing attacks
        if not secrets.compare_digest(provided.encode(), ADMIN_TOKEN.encode()):
            return jsonify({"error": "unauthorized", "message": "Invalid admin token"}), 401

        return f(*args, **kwargs)
    return wrapper


def register_admin_routes(app, db, volumes_store):
    """
    Register admin-only routes on the Flask app.

    Args:
        app: Flask application instance
        db: Database instance (from database.py)
        volumes_store: VolumeStore instance (from volume_store.py)
    """


    # ADMIN: LIST USERS (metadata only — no keys, no encrypted data)


    @app.route("/api/v1/admin/users", methods=["GET"])
    @_require_admin
    def admin_list_users():
        """
        List all registered users with metadata.
        Returns: id, handle, client_type, protocol_version, feature_set,
                 storage_used_bytes, created_at.
        DOES NOT return: public keys, encrypted data, or volume contents.
        """
        rows = db.query(
            """SELECT id, handle, client_type, protocol_version,
                      feature_set, storage_used_bytes, created_at
               FROM users ORDER BY created_at DESC"""
        )
        users = []
        for row in rows:
            users.append({
                "id": row["id"],
                "handle": row["handle"],
                "client_type": row["client_type"],
                "protocol_version": row["protocol_version"],
                "feature_set": row["feature_set"],
                "storage_used_bytes": row["storage_used_bytes"],
                "created_at": row["created_at"],
            })
        return jsonify({"users": users, "total": len(users)})


    # ADMIN: USER DETAIL


    @app.route("/api/v1/admin/users/<user_id>", methods=["GET"])
    @_require_admin
    def admin_get_user(user_id):
        """Get a single user's metadata plus their volume summary."""
        user = db.get_user(user_id)
        if not user:
            return jsonify({"error": "User not found"}), 404

        vols = db.list_volumes(user_id)
        vol_list = []
        for v in vols:
            vol_list.append({
                "volume_name": v["volume_name"],
                "version": v["version"],
                "size_bytes": v["size_bytes"],
                "updated_at": v["updated_at"],
            })

        # Count sharing relationships
        sharing_as_system = db.query(
            "SELECT COUNT(*) as cnt FROM sharing WHERE system_user_id = ? AND status = 'active'",
            (user_id,)
        )
        sharing_as_friend = db.query(
            "SELECT COUNT(*) as cnt FROM sharing WHERE friend_user_id = ? AND status = 'active'",
            (user_id,)
        )

        return jsonify({
            "id": user["id"],
            "handle": user["handle"],
            "client_type": user["client_type"],
            "protocol_version": user["protocol_version"],
            "feature_set": user["feature_set"],
            "storage_used_bytes": user["storage_used_bytes"],
            "created_at": user["created_at"],
            "volumes": vol_list,
            "active_shares_as_system": sharing_as_system[0]["cnt"] if sharing_as_system else 0,
            "active_shares_as_friend": sharing_as_friend[0]["cnt"] if sharing_as_friend else 0,
        })


    # ADMIN: DELETE USER (removes all data — encrypted blobs included)


    @app.route("/api/v1/admin/users/<user_id>", methods=["DELETE"])
    @_require_admin
    def admin_delete_user(user_id):
        """
        Delete a user and all their data.
        This removes the user record, all volumes (encrypted blobs),
        all sharing relationships, sessions, and invite codes.
        No encrypted data is exposed — it is simply deleted.
        """
        user = db.get_user(user_id)
        if not user:
            return jsonify({"error": "User not found"}), 404

        volumes_store.delete_user(user_id)
        db.delete_user(user_id)

        logger.info(f"Admin deleted user {user_id}")
        return jsonify({"status": "deleted", "user_id": user_id})


    # ADMIN: LIST ALL VOLUMES (metadata only — no payloads)


    @app.route("/api/v1/admin/volumes", methods=["GET"])
    @_require_admin
    def admin_list_volumes():
        """
        List all volume metadata across all users.
        Returns: user_id, volume_name, version, size_bytes, updated_at.
        DOES NOT return: encrypted payloads, signatures, or control header internals.
        """
        rows = db.query(
            """SELECT user_id, volume_name, version, size_bytes, updated_at
               FROM volumes ORDER BY updated_at DESC"""
        )
        vols = []
        for row in rows:
            vols.append({
                "user_id": row["user_id"],
                "volume_name": row["volume_name"],
                "version": row["version"],
                "size_bytes": row["size_bytes"],
                "updated_at": row["updated_at"],
            })

        total_bytes = sum(v["size_bytes"] for v in vols)
        return jsonify({
            "volumes": vols,
            "total": len(vols),
            "total_bytes": total_bytes,
        })


    # ADMIN: LIST SHARING RELATIONSHIPS


    @app.route("/api/v1/admin/sharing", methods=["GET"])
    @_require_admin
    def admin_list_sharing():
        """
        List all sharing relationships.
        Returns: id, system_user_id, friend_user_id, status, permissions,
                 created_at, updated_at.
        DOES NOT return: encrypted_vek_blob or any key material.
        """
        rows = db.query(
            """SELECT id, system_user_id, friend_user_id, status,
                      permissions, created_at, updated_at
               FROM sharing ORDER BY created_at DESC"""
        )
        shares = []
        for row in rows:
            shares.append({
                "id": row["id"],
                "system_user_id": row["system_user_id"],
                "friend_user_id": row["friend_user_id"],
                "status": row["status"],
                "permissions": row["permissions"],
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            })
        return jsonify({"sharing": shares, "total": len(shares)})


    # ADMIN: SESSION STATS (counts only — no tokens)


    @app.route("/api/v1/admin/sessions", methods=["GET"])
    @_require_admin
    def admin_session_stats():
        """
        Return aggregate session statistics.
        DOES NOT return session tokens or user associations.
        """
        now = datetime.now(timezone.utc).isoformat()

        active = db.query_one(
            "SELECT COUNT(*) as cnt FROM auth_sessions WHERE expires_at >= ?", (now,)
        )
        expired = db.query_one(
            "SELECT COUNT(*) as cnt FROM auth_sessions WHERE expires_at < ?", (now,)
        )
        challenges = db.query_one(
            "SELECT COUNT(*) as cnt FROM auth_challenges WHERE expires_at >= ?", (now,)
        )
        invites_active = db.query_one(
            "SELECT COUNT(*) as cnt FROM invite_codes WHERE redeemed_by IS NULL AND expires_at >= ?",
            (now,),
        )
        invites_redeemed = db.query_one(
            "SELECT COUNT(*) as cnt FROM invite_codes WHERE redeemed_by IS NOT NULL", ()
        )

        return jsonify({
            "active_sessions": active["cnt"] if active else 0,
            "expired_sessions": expired["cnt"] if expired else 0,
            "pending_challenges": challenges["cnt"] if challenges else 0,
            "active_invites": invites_active["cnt"] if invites_active else 0,
            "redeemed_invites": invites_redeemed["cnt"] if invites_redeemed else 0,
        })


    # ADMIN: RUN MAINTENANCE (cleanup expired data)


    @app.route("/api/v1/admin/maintenance", methods=["POST"])
    @_require_admin
    def admin_maintenance():
        """Clean up expired sessions, challenges, and rate limit entries."""
        db.cleanup_expired()
        logger.info("Admin triggered maintenance cleanup")
        return jsonify({"status": "ok", "message": "Expired data cleaned up"})


    # ADMIN: EXPIRE ALL SESSIONS


    @app.route("/api/v1/admin/sessions/expire-all", methods=["POST"])
    @_require_admin
    def admin_expire_all_sessions():
        """
        Force-expire all active sessions.
        All clients will need to re-authenticate on their next sync.
        """
        count = db.query_one("SELECT COUNT(*) as cnt FROM auth_sessions")
        db.execute("DELETE FROM auth_sessions")
        db.execute("DELETE FROM auth_challenges")
        logger.info("Admin force-expired all sessions")
        return jsonify({
            "status": "ok",
            "sessions_expired": count["cnt"] if count else 0,
        })


    # ADMIN: SERVER STATS SUMMARY


    @app.route("/api/v1/admin/stats", methods=["GET"])
    @_require_admin
    def admin_stats():
        """Aggregate statistics for the dashboard overview."""
        system_users = db.query_one(
            "SELECT COUNT(*) as cnt FROM users WHERE client_type = 'system'"
        )
        friend_users = db.query_one(
            "SELECT COUNT(*) as cnt FROM users WHERE client_type = 'friend'"
        )
        total_volumes = db.query_one("SELECT COUNT(*) as cnt FROM volumes")
        total_storage = db.query_one(
            "SELECT COALESCE(SUM(size_bytes), 0) as total FROM volumes"
        )
        active_shares = db.query_one(
            "SELECT COUNT(*) as cnt FROM sharing WHERE status = 'active'"
        )
        pending_shares = db.query_one(
            "SELECT COUNT(*) as cnt FROM sharing WHERE status = 'pending'"
        )

        # Volume breakdown by type
        vol_breakdown = db.query(
            """SELECT volume_name, COUNT(*) as count,
                      COALESCE(SUM(size_bytes), 0) as total_bytes
               FROM volumes GROUP BY volume_name"""
        )

        # Recent registrations (last 30 days)
        thirty_days_ago = datetime(
            *(datetime.now(timezone.utc).timetuple()[:3]),
            tzinfo=timezone.utc
        )
        # Simplify: just get the count
        recent_users = db.query_one(
            """SELECT COUNT(*) as cnt FROM users
               WHERE created_at >= date('now', '-30 days')"""
        )

        return jsonify({
            "system_users": system_users["cnt"] if system_users else 0,
            "friend_users": friend_users["cnt"] if friend_users else 0,
            "total_volumes": total_volumes["cnt"] if total_volumes else 0,
            "total_storage_bytes": total_storage["total"] if total_storage else 0,
            "active_shares": active_shares["cnt"] if active_shares else 0,
            "pending_shares": pending_shares["cnt"] if pending_shares else 0,
            "recent_registrations_30d": recent_users["cnt"] if recent_users else 0,
            "volume_breakdown": [
                {
                    "volume_name": row["volume_name"],
                    "count": row["count"],
                    "total_bytes": row["total_bytes"],
                }
                for row in vol_breakdown
            ],
        })

    logger.info("Admin API routes registered (token %s)",
                "configured" if ADMIN_TOKEN else "NOT SET — admin API disabled")
