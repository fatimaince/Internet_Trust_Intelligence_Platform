import { parseRoute, routeToHash } from "./route.ts";

const ID = "0f8fad5b-d9cb-469f-a165-70867728950e";

describe("route", () => {
  it("ana sayfa", () => {
    for (const h of ["", "#", "#/", "/"]) expect(parseRoute(h)).toEqual({ name: "home" });
  });
  it("analiz sayfası (UUID küçük harfe çevrilir)", () => {
    expect(parseRoute(`#/analysis/${ID}`)).toEqual({ name: "analysis", id: ID });
    expect(parseRoute(`#/analysis/${ID.toUpperCase()}/`)).toEqual({ name: "analysis", id: ID });
  });
  it("geçersiz yollar notfound", () => {
    for (const h of ["#/analysis/abc", "#/baska", `#/analysis/${ID}/ekstra`, "#/analysis/"]) expect(parseRoute(h)).toEqual({ name: "notfound" });
  });
  it("hash üretimi gidiş-dönüş", () => {
    expect(routeToHash({ name: "home" })).toBe("#/");
    expect(parseRoute(routeToHash({ name: "analysis", id: ID }))).toEqual({ name: "analysis", id: ID });
  });
});
