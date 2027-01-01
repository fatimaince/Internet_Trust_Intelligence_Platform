"""Supabase istemcisinin testler için minimal sahte (in-memory) karşılığı."""
import uuid
from datetime import datetime, timezone


class FakeResult:
    def __init__(self, data):
        self.data = data


class FakeQuery:
    def __init__(self, store: dict, table: str):
        self.store, self.table = store, table
        self.op, self.payload = "select", None
        self.filters, self._order, self._limit, self.on_conflict = [], None, None, None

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
    def order(self, col, desc=False):
        self._order = (col, desc); return self
    def limit(self, n):
        self._limit = n; return self

    def _match(self, row):
        return all(row.get(c) == v for c, v in self.filters)

    def execute(self):
        if self.table not in self.store:
            raise RuntimeError(f"Could not find the table 'public.{self.table}'")
        rows = self.store[self.table]
        if self.op == "insert":
            payloads = self.payload if isinstance(self.payload, list) else [self.payload]
            out = []
            for p in payloads:
                row = {"id": str(uuid.uuid4()), "created_at": datetime.now(timezone.utc).isoformat(), **p}
                rows.append(row); out.append(row)
            return FakeResult(out)
        if self.op == "upsert":
            key = self.on_conflict
            for r in rows:
                if r.get(key) == self.payload.get(key):
                    r.update(self.payload); return FakeResult([r])
            row = {"id": str(uuid.uuid4()), **self.payload}
            rows.append(row); return FakeResult([row])
        if self.op == "update":
            hit = [r for r in rows if self._match(r)]
            for r in hit: r.update(self.payload)
            return FakeResult(hit)
        out = [r for r in rows if self._match(r)]
        if self._order:
            col, desc = self._order
            out.sort(key=lambda r: r.get(col) or "", reverse=desc)
        if self._limit is not None:
            out = out[: self._limit]
        return FakeResult(out)


class FakeRPC:
    def __init__(self, client, name, params):
        self.client, self.name, self.params = client, name, params

    def execute(self):
        if self.name != "persist_assessment_bundle":
            raise RuntimeError(f"Unknown RPC: {self.name}")
        if "assessment_records" not in self.client.store or "assessment_module_runs" not in self.client.store:
            raise RuntimeError("Assessment history tables are missing")
        assessment = self.params["p_assessment"]
        modules = self.params["p_modules"]
        records = self.client.store["assessment_records"]
        runs = self.client.store["assessment_module_runs"]
        if any(row["assessment_id"] == assessment["assessment_id"] for row in records):
            raise RuntimeError("Duplicate assessment")
        if len({row["module"] for row in modules}) != len(modules):
            raise RuntimeError("Duplicate module run")
        if any(row["assessment_id"] != assessment["assessment_id"] for row in modules):
            raise RuntimeError("Foreign module run")
        records.append(dict(assessment))
        runs.extend(dict(row) for row in modules)
        return FakeResult([])


class FakeClient:
    def __init__(self, tables):
        self.store = {t: [] for t in tables}

    def table(self, name):
        return FakeQuery(self.store, name)

    def rpc(self, name, params):
        return FakeRPC(self, name, params)
