export type Route = { name: "home" } | { name: "analysis"; id: string } | { name: "notfound" };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function parseRoute(hash: string): Route {
  const path = hash.replace(/^#/, "").replace(/^\/+/, "").replace(/\/+$/, "");
  if (path === "") return { name: "home" };
  const m = /^analysis\/([^/]+)$/.exec(path);
  if (m && m[1] !== undefined && UUID.test(m[1])) return { name: "analysis", id: m[1].toLowerCase() };
  return { name: "notfound" };
}

export function routeToHash(r: Route): string {
  return r.name === "analysis" ? `#/analysis/${r.id}` : "#/";
}
