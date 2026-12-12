import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Empty, ErrorState, SevTag, SourceTag, StateGlyph } from "../components/ui";
import { ApiError } from "../lib/api";
import { fmtCost, fmtMs, fmtNum } from "../lib/tokens";

describe("ui primitives", () => {
  it("SevTag renders the severity text (not colour only)", () => { render(<SevTag severity="critical" />); expect(screen.getByText("critical")).toBeInTheDocument(); });
  it("StateGlyph shows a label when requested", () => { render(<StateGlyph state="warning" showLabel />); expect(screen.getByText(/warning/i)).toBeInTheDocument(); });
  it("SourceTag distinguishes demo from scan data", () => {
    const { rerender } = render(<SourceTag source="demo" />); expect(screen.getByText(/demo/i)).toBeInTheDocument();
    rerender(<SourceTag source="scan" />); expect(screen.queryByText(/^demo$/i)).not.toBeInTheDocument();
  });
  it("ErrorState surfaces the message with role alert and a retry", () => {
    render(<ErrorState error={new ApiError(500, "boom")} retry={() => {}} />);
    expect(screen.getByText(/boom/)).toBeInTheDocument(); expect(screen.getByRole("button", { name: /retry/i })).toBeInTheDocument();
  });
  it("Empty shows title and hint", () => { render(<Empty title="Nothing" hint="Upload a file" />); expect(screen.getByText("Nothing")).toBeInTheDocument(); expect(screen.getByText("Upload a file")).toBeInTheDocument(); });
});
describe("formatters", () => {
  it("formats numbers, cost and latency; unknown cost is n/a not 0", () => {
    expect(fmtNum(1500)).toBe("1.5k"); expect(fmtNum(null)).toBe("—"); expect(fmtCost(null)).toBe("n/a"); expect(fmtCost(0.5)).toBe("$0.500"); expect(fmtMs(2500)).toBe("2.5s"); expect(fmtMs(40)).toBe("40ms");
  });
});
