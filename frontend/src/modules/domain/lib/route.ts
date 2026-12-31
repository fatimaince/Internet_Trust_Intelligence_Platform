
export type DomainRoute =
  | { name: "home" }
  | { name: "analysis"; id: string }
  | { name: "notfound" };

export function parseDomainRoute(hash: string): DomainRoute {
  const path = hash.replace(/^#/, "").replace(/\/+$/, "");

  if (path === "" || path === "/") {
    return { name: "home" };
  }

  const match = path.match(/^\/analysis\/([^/]+)$/);

  if (match) {
    return {
      name: "analysis",
      id: match[1],
    };
  }

  return { name: "notfound" };
}

export function domainRouteToHash(route: DomainRoute): string {
  if (route.name === "home") return "#/";
  if (route.name === "analysis") {
    return `#/analysis/${encodeURIComponent(route.id)}`;
  }
  return "#/not-found";
}
