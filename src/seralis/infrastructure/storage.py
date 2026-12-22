"""PostgreSQL 16 persistence layer for Seralis adapter results (UUIDv7 + SHA-256 chain)."""

from __future__ import annotations

import json
import os

import psycopg
from psycopg.rows import TupleRow
from psycopg.types.json import Jsonb

from seralis.core.errors import MissingDatabaseUrlError, OrphanFindingError
from seralis.core.ids import new_uuid7
from seralis.domain import AdapterResult, compute_sha256

DB_URL_ENV = "SERALIS_DB_URL"


def resolve_db_url(explicit: str | None = None) -> str:
    """Return the connection URL from the argument or the SERALIS_DB_URL variable."""
    url = explicit or os.environ.get(DB_URL_ENV)
    if not url:
        raise MissingDatabaseUrlError(
            f"No database URL: pass --db-url or set {DB_URL_ENV} "
            "(see .env.example). There is no built-in default password."
        )
    return url


class PostgresStore:
    """Persists AdapterResult objects into Seralis PostgreSQL 16 canonical tables."""

    def __init__(self, dsn: str | None = None) -> None:
        self.dsn = resolve_db_url(dsn)

    @staticmethod
    def _asset_id(cur: psycopg.Cursor[TupleRow], cache: dict[str, str], ext_id: str) -> str:
        """Find an asset in this run, then in the database; never drop a finding silently."""
        if ext_id in cache:
            return cache[ext_id]
        cur.execute("SELECT id FROM assets WHERE external_id = %s", (ext_id,))
        row = cur.fetchone()
        if row is None:
            raise OrphanFindingError(
                f"Finding references unknown asset '{ext_id}': nothing was written "
                "for this run (transaction rolled back)."
            )
        cache[ext_id] = str(row[0])
        return cache[ext_id]

    def save_results(self, results: list[AdapterResult]) -> dict[str, int]:
        counts = {
            "assets_upserted": 0,
            "audit_findings_inserted": 0,
            "crypto_findings_inserted": 0,
            "ipoe_events_inserted": 0,
        }

        with psycopg.connect(self.dsn) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT entry_hash FROM audit_log ORDER BY event_time DESC, id DESC LIMIT 1"
                )
                last_row = cur.fetchone()
                prev_hash: str | None = str(last_row[0]) if last_row is not None else None

                for res in results:
                    asset_id_map: dict[str, str] = {}

                    for asset in res.assets:
                        asset_uuid = str(new_uuid7())
                        cur.execute(
                            """
                            INSERT INTO assets (
                                id, external_id, name, asset_type, vendor, model,
                                os_version, mgmt_ip, metadata_json
                            )
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                            ON CONFLICT (external_id) DO UPDATE SET
                                name = EXCLUDED.name,
                                vendor = COALESCE(EXCLUDED.vendor, assets.vendor),
                                model = COALESCE(EXCLUDED.model, assets.model),
                                os_version = COALESCE(EXCLUDED.os_version, assets.os_version),
                                mgmt_ip = COALESCE(EXCLUDED.mgmt_ip, assets.mgmt_ip),
                                metadata_json = EXCLUDED.metadata_json,
                                updated_at = NOW()
                            RETURNING id
                            """,
                            (
                                asset_uuid,
                                asset.external_id,
                                asset.name,
                                asset.asset_type,
                                asset.vendor,
                                asset.model,
                                asset.os_version,
                                asset.mgmt_ip,
                                Jsonb(asset.metadata),
                            ),
                        )
                        row = cur.fetchone()
                        if row is not None:
                            asset_id_map[asset.external_id] = str(row[0])
                            counts["assets_upserted"] += 1

                    for finding in res.audit_findings:
                        aid = self._asset_id(cur, asset_id_map, finding.asset_external_id)
                        cur.execute(
                            """
                            INSERT INTO audit_findings (
                                id, asset_id, rule_id, category, severity,
                                title, description, remediation, evidence_level, evidence_json
                            )
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                str(new_uuid7()),
                                aid,
                                finding.rule_id,
                                finding.category,
                                finding.severity,
                                finding.title,
                                finding.description,
                                finding.remediation,
                                finding.evidence_level,
                                Jsonb(finding.evidence),
                            ),
                        )
                        counts["audit_findings_inserted"] += 1

                    for cf in res.crypto_findings:
                        aid = self._asset_id(cur, asset_id_map, cf.asset_external_id)
                        cur.execute(
                            """
                            INSERT INTO crypto_findings (
                                id, asset_id, protocol, algorithm, key_size_bits,
                                pqc_status, severity, remediation, evidence_level,
                                pqc_deprecated_after, pqc_disallowed_after, pqc_reference,
                                raw_evidence_json
                            )
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                str(new_uuid7()),
                                aid,
                                cf.protocol,
                                cf.algorithm,
                                cf.key_size_bits,
                                cf.pqc_status,
                                cf.severity,
                                cf.remediation,
                                cf.evidence_level,
                                cf.pqc_deprecated_after,
                                cf.pqc_disallowed_after,
                                cf.pqc_reference,
                                Jsonb(cf.raw_evidence),
                            ),
                        )
                        counts["crypto_findings_inserted"] += 1

                    for ev in res.ipoe_events:
                        ev_id = str(new_uuid7())
                        canonical = json.dumps(
                            {
                                "id": ev_id,
                                "prev_hash": prev_hash,
                                "event_time": ev.event_time.isoformat(),
                                "actor_identity": ev.actor_identity,
                                "policy_ref": ev.policy_ref,
                                "action_type": ev.action_type,
                                "target_ref": ev.target_ref,
                                "outcome": ev.outcome,
                                "evidence_hash": ev.evidence_hash,
                            },
                            sort_keys=True,
                        )
                        entry_hash = compute_sha256(canonical)
                        cur.execute(
                            """
                            INSERT INTO audit_log (
                                id, event_time, actor_identity, policy_ref,
                                action_type, target_ref, outcome,
                                evidence_hash, prev_hash, entry_hash, details_json
                            )
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                ev_id,
                                ev.event_time,
                                ev.actor_identity,
                                ev.policy_ref,
                                ev.action_type,
                                ev.target_ref,
                                ev.outcome,
                                ev.evidence_hash,
                                prev_hash,
                                entry_hash,
                                Jsonb(ev.details),
                            ),
                        )
                        prev_hash = entry_hash
                        counts["ipoe_events_inserted"] += 1
            conn.commit()
        return counts
