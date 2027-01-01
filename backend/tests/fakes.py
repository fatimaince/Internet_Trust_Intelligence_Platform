"""Supabase istemcisinin testler için minimal thread-safe sahte karşılığı."""

import uuid
from datetime import datetime, timezone
from threading import RLock


class FakeResult:
    def __init__(self, data):
        self.data = data


class FakeQuery:
    def __init__(self, store: dict, table: str, lock: RLock):
        self.store = store
        self.table = table
        self.lock = lock
        self.op = "select"
        self.payload = None
        self.filters = []
        self._order = None
        self._limit = None
        self.on_conflict = None

    def select(self, *_):
        self.op = "select"
        return self

    def insert(self, row):
        self.op, self.payload = "insert", row
        return self

    def update(self, fields):
        self.op, self.payload = "update", fields
        return self

    def upsert(self, row, on_conflict=None):
        self.op, self.payload, self.on_conflict = "upsert", row, on_conflict
        return self

    def eq(self, col, val):
        self.filters.append((col, val))
        return self

    def order(self, col, desc=False):
        self._order = (col, desc)
        return self

    def limit(self, n):
        self._limit = n
        return self

    def _match(self, row):
        return all(row.get(col) == value for col, value in self.filters)

    def execute(self):
        with self.lock:
            if self.table not in self.store:
                raise RuntimeError(
                    f"Could not find the table 'public.{self.table}'"
                )

            rows = self.store[self.table]

            if self.op == "insert":
                payloads = (
                    self.payload
                    if isinstance(self.payload, list)
                    else [self.payload]
                )
                out = []

                for payload in payloads:
                    row = {
                        "id": str(uuid.uuid4()),
                        "created_at": datetime.now(timezone.utc).isoformat(),
                        **payload,
                    }
                    rows.append(row)
                    out.append(row)

                return FakeResult(out)

            if self.op == "upsert":
                key = self.on_conflict

                for row in rows:
                    if row.get(key) == self.payload.get(key):
                        row.update(self.payload)
                        return FakeResult([row])

                row = {"id": str(uuid.uuid4()), **self.payload}
                rows.append(row)
                return FakeResult([row])

            if self.op == "update":
                hit = [row for row in rows if self._match(row)]

                for row in hit:
                    row.update(self.payload)

                return FakeResult(hit)

            out = [row for row in rows if self._match(row)]

            if self._order:
                col, desc = self._order
                out.sort(
                    key=lambda row: row.get(col) or "",
                    reverse=desc,
                )

            if self._limit is not None:
                out = out[: self._limit]

            return FakeResult(out)


class FakeClient:
    def __init__(self, tables):
        self.store = {table: [] for table in tables}
        self.lock = RLock()

    def table(self, name):
        return FakeQuery(self.store, name, self.lock)
