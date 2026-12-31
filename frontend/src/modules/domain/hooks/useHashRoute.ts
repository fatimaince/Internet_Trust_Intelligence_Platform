
import { useEffect, useState } from "react";
import { parseDomainRoute, type DomainRoute } from "../lib/route";

export function useHashRoute(): DomainRoute {
  const [route, setRoute] = useState<DomainRoute>(() =>
    parseDomainRoute(window.location.hash),
  );

  useEffect(() => {
    const handleHashChange = () => {
      setRoute(parseDomainRoute(window.location.hash));
    };

    window.addEventListener("hashchange", handleHashChange);

    return () => {
      window.removeEventListener("hashchange", handleHashChange);
    };
  }, []);

  return route;
}
