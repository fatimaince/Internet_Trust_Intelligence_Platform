"""Supabase istemcisinin testler için minimal sahte (in-memory) karşılığı."""
import uuid
from datetime import datetime, timedelta, timezone
from threading import RLock


class FakeResult:
    def __init__(self, data):
        self.data = data


class FakeQuery:
    def __init__(self, store: dict, table: str):
        self.store, self.table = store, table
        self.op, self.payload = "select", None
        self.filters, self._order, self._limit, self.on_conflict = [], None, None, None
        self.in_filters = []

    def select(self, *_):
        self.op = "select"; return self
    def insert(self, row):
        self.op, self.payload = "insert", row; return self
    def update(self, fields):
        self.op, self.payload = "update", fields; return self
    def upsert(self, row, on_conflict=None):
        self.op, self.payload, self.on_conflict = "upsert", row, on_conflict; return self
    def eq(self, col, val):
        self.filters.append((col, val)); return self
    def in_(self, col, values):
        self.in_filters.append((col, set(values))); return self
    def order(self, col, desc=False):
        self._order = (col, desc); return self
    def limit(self, n):
        self._limit = n; return self

    def _match(self, row):
        return (all(row.get(c) == v for c, v in self.filters)
                and all(row.get(c) in values for c, values in self.in_filters))

    def execute(self):
        if self.table not in self.store:
            raise RuntimeError(f"Could not find the table 'public.{self.table}'")
        rows = self.store[self.table]
        if self.op == "insert":
            payloads = self.payload if isinstance(self.payload, list) else [self.payload]
            out = []
            for payload in payloads:
                row = {"id": str(uuid.uuid4()), "created_at": datetime.now(timezone.utc).isoformat(), **payload}
                rows.append(row); out.append(row)
            return FakeResult(out)
        if self.op == "upsert":
            key = self.on_conflict
            for row in rows:
                if row.get(key) == self.payload.get(key):
                    row.update(self.payload); return FakeResult([row])
            row = {"id": str(uuid.uuid4()), **self.payload}
            rows.append(row); return FakeResult([row])
        if self.op == "update":
            hit = [row for row in rows if self._match(row)]
            for row in hit: row.update(self.payload)
            return FakeResult(hit)
        out = [row for row in rows if self._match(row)]
        if self._order:
            col, desc = self._order
            out.sort(key=lambda row: row.get(col) or "", reverse=desc)
        if self._limit is not None:
            out = out[: self._limit]
        return FakeResult(out)


class FakeRPC:
    def __init__(self, client, name, params):
        self.client, self.name, self.params = client, name, params

    def _persist_bundle(self, assessment, modules):
        if "assessment_records" not in self.client.store or "assessment_module_runs" not in self.client.store:
            raise RuntimeError("Assessment history tables are missing")
        records = self.client.store["assessment_records"]
        runs = self.client.store["assessment_module_runs"]
        assessment_id = assessment["assessment_id"]
        if any(row["assessment_id"] == assessment_id for row in records):
            raise RuntimeError("Duplicate assessment")
        if not modules or len({row["module"] for row in modules}) != len(modules):
            raise RuntimeError("Invalid module runs")
        if any(row["assessment_id"] != assessment_id for row in modules):
            raise RuntimeError("Foreign module run")
        records.append(dict(assessment))
        runs.extend(dict(row) for row in modules)

    def execute(self):
        with self.client._lock:
            if self.name == "persist_assessment_bundle":
                self._persist_bundle(self.params["p_assessment"], self.params["p_modules"])
                return FakeResult([])

            if self.name == "reserve_assessment_admission":
                if "assessment_reservations" not in self.client.store:
                    raise RuntimeError("Assessment reservations table is missing")
                rows = self.client.store["assessment_reservations"]
                now = datetime.now(timezone.utc)
                for row in rows:
                    if row["state"] == "running" and row["lease_until"] <= now:
                        row.update(state="expired", lease_until=None, replay_until=now)
                rows[:] = [
                    row for row in rows
                    if row["state"] == "running" or row.get("replay_until") > now
                ]
                target = self.params["p_target_host"]
                key = self.params["p_idempotency_key"]
                fingerprint = self.params["p_fingerprint"]
                for row in rows:
                    if key is not None and row.get("idempotency_key") == key:
                        if row["fingerprint"] != fingerprint:
                            return FakeResult({"outcome": "conflict"})
                        if row["state"] == "running":
                            return FakeResult({"outcome": "active"})
                        if row["state"] == "completed":
                            return FakeResult({"outcome": "replay", "assessment_id": row["assessment_id"]})
                    if row["state"] == "running" and row["target_host"] == target:
                        return FakeResult({"outcome": "active"})
                if sum(row["state"] == "running" for row in rows) >= self.params["p_max_active"]:
                    return FakeResult({"outcome": "capacity"})
                reservation_id = str(uuid.uuid4())
                rows.append({
                    "reservation_id": reservation_id,
                    "target_host": target,
                    "idempotency_key": key,
                    "fingerprint": fingerprint,
                    "state": "running",
                    "assessment_id": None,
                    "lease_until": now + timedelta(seconds=self.params["p_lease_seconds"]),
                    "replay_until": None,
                })
                return FakeResult({"outcome": "reserved", "reservation_id": reservation_id})

            if self.name == "finalize_assessment_bundle":
                reservation = next((
                    row for row in self.client.store.get("assessment_reservations", [])
                    if row["reservation_id"] == self.params["p_reservation_id"]
                    and row["state"] == "running"
                ), None)
                if reservation is None:
                    raise RuntimeError("Assessment reservation is missing")
                self._persist_bundle(self.params["p_assessment"], self.params["p_modules"])
                now = datetime.now(timezone.utc)
                reservation.update(
                    state="completed",
                    assessment_id=self.params["p_assessment"]["assessment_id"],
                    lease_until=None,
                    replay_until=now + timedelta(minutes=5),
                )
                return FakeResult([])

            if self.name == "renew_assessment_admission":
                reservation = next((
                    row for row in self.client.store.get("assessment_reservations", [])
                    if row["reservation_id"] == self.params["p_reservation_id"]
                    and row["state"] == "running"
                ), None)
                now = datetime.now(timezone.utc)
                if reservation is None or reservation["lease_until"] <= now:
                    return FakeResult(False)
                reservation.update(
                    lease_until=now + timedelta(seconds=self.params["p_lease_seconds"]),
                    updated_at=now,
                )
                return FakeResult(True)

            if self.name == "release_assessment_admission":
                rows = self.client.store.get("assessment_reservations", [])
                rows[:] = [
                    row for row in rows
                    if not (
                        row["reservation_id"] == self.params["p_reservation_id"]
                        and row["state"] == "running"
                    )
                ]
                return FakeResult([])

        raise RuntimeError(f"Unknown RPC: {self.name}")


class FakeClient:
    def __init__(self, tables):
        self.store = {table: [] for table in tables}
        self._lock = RLock()

    def table(self, name):
        return FakeQuery(self.store, name)

    def rpc(self, name, params):
        return FakeRPC(self, name, params)
