import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import axe from "axe-core";
import { describe, expect, it, vi } from "vitest";
import { App } from "./App";

describe("EIS dashboard", () => {
  it("renders navigation, skip link and empty token state accessibly", async () => {
    const { container } = render(<App apiFactory={() => vi.fn(async () => ({}))} />);
    expect(screen.getByRole("link", { name: /skip to content/i })).toBeInTheDocument();
    expect(screen.getByRole("navigation", { name: /dashboard sections/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Overview" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByText(/enter your local api token/i)).toBeInTheDocument();
    const results = await axe.run(container);
    expect(results.violations.map((v) => v.id)).toEqual([]);
  });

  it("loads metadata with a bearer token and supports keyboard view switching", async () => {
    const request = vi.fn(async (path: string) =>
      path === "/api/v1/meta" ? { version: "0.1.0", project_roots: 1 } : {}
    );
    render(<App apiFactory={() => request} />);
    fireEvent.click(screen.getByRole("button", { name: "Settings" }));
    fireEvent.change(screen.getByLabelText(/local api token/i), { target: { value: "local-token" } });
    fireEvent.click(screen.getByRole("button", { name: "Connect" }));
    await waitFor(() => expect(screen.getByText("0.1.0")).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: "Runs" }));
    await waitFor(() => expect(request).toHaveBeenCalledWith("/api/v1/verifications"));
    expect(screen.getByRole("button", { name: "Runs" })).toHaveAttribute("aria-current", "page");
  });

  it("shows a bounded error state and refuses invalid run IDs", async () => {
    render(<App apiFactory={() => async () => { throw new Error("forbidden_token"); }} />);
    fireEvent.click(screen.getByRole("button", { name: "Settings" }));
    fireEvent.change(screen.getByLabelText(/local api token/i), { target: { value: "bad" } });
    fireEvent.click(screen.getByRole("button", { name: "Connect" }));
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("forbidden_token"));
    fireEvent.click(screen.getByRole("button", { name: "Findings" }));
    fireEvent.change(screen.getByLabelText(/verification run id/i), { target: { value: "../bad" } });
    fireEvent.click(screen.getByRole("button", { name: /load findings/i }));
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("invalid_run_id"));
  });
});
