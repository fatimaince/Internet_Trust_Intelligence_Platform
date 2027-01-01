import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import CollectedData from "./CollectedData";

afterEach(cleanup);

test("toplanan DNS ve sertifika verisini gösterir", () => {
  render(
    <CollectedData
      data={{ dns: { A: ["93.184.216.34"] }, certificates: [{ common_name: "example.com" }] }}
    />,
  );
  expect(screen.getByText("93.184.216.34")).toBeTruthy();
  expect(screen.getByText("example.com")).toBeTruthy();
});

test("veri yoksa hiçbir şey göstermez", () => {
  const { container } = render(<CollectedData />);
  expect(container.innerHTML).toBe("");
});

test("CT verisi yoksa uyarı gösterir", () => {
  render(<CollectedData data={{ dns: {} }} />);
  expect(screen.getByRole("alert").textContent).toContain("could not be retrieved");
});
