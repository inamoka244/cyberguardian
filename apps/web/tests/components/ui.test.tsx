import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { Button, Pill, ScoreRing, SeverityBadge, Stat, ToastProvider, useToast } from "@/components/ui";
import { ConfirmDialog, Switch } from "@/components/ui/extras";

describe("Button", () => {
  it("renders as a disabled, busy button while loading", () => {
    render(<Button loading>Save</Button>);
    const button = screen.getByRole("button", { name: "Save" });
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute("aria-busy", "true");
  });

  it("defaults to type=button so it never submits a form by accident", () => {
    render(<Button>Cancel</Button>);
    expect(screen.getByRole("button", { name: "Cancel" })).toHaveAttribute("type", "button");
  });

  it("fires the click handler", async () => {
    const onClick = vi.fn();
    render(<Button onClick={onClick}>Go</Button>);
    await userEvent.setup().click(screen.getByRole("button", { name: "Go" }));
    expect(onClick).toHaveBeenCalledTimes(1);
  });
});

describe("Badges and stats", () => {
  it("labels severity badges for assistive technology", () => {
    render(<SeverityBadge severity="critical" />);
    expect(screen.getByText("Critical")).toBeInTheDocument();
  });

  it("shows pills with their content", () => {
    render(<Pill tone="success">Verified owner</Pill>);
    expect(screen.getByText("Verified owner")).toBeInTheDocument();
  });

  it("announces the score in the ring's accessible name", () => {
    const { rerender } = render(<ScoreRing score={82} grade="B" />);
    expect(screen.getByRole("img", { name: "Security score 82 out of 100" })).toBeInTheDocument();
    rerender(<ScoreRing score={null} />);
    expect(screen.getByRole("img", { name: /no scans yet/ })).toBeInTheDocument();
  });

  it("clamps the ring to the 0–100 range", () => {
    render(<ScoreRing score={140} />);
    expect(screen.getByRole("img", { name: "Security score 100 out of 100" })).toBeInTheDocument();
  });

  it("renders a statistic with a hint", () => {
    render(<Stat label="Open findings" value={4} hint="1 can be fixed automatically" />);
    expect(screen.getByText("Open findings")).toBeInTheDocument();
    expect(screen.getByText("4")).toBeInTheDocument();
  });
});

describe("ConfirmDialog", () => {
  it("does not run the action until the user confirms", async () => {
    const user = userEvent.setup();
    const onConfirm = vi.fn(async () => undefined);
    render(<ConfirmDialog title="Delete asset?" description="Permanent." confirmLabel="Delete" onConfirm={onConfirm} trigger={<Button>Delete</Button>} />);
    await user.click(screen.getByRole("button", { name: "Delete" }));
    expect(onConfirm).not.toHaveBeenCalled();
    expect(await screen.findByRole("heading", { name: "Delete asset?" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Delete" }));
    await waitForConfirm(onConfirm);
  });

  it("shows the error and keeps the dialog open when the action fails", async () => {
    const user = userEvent.setup();
    render(<ConfirmDialog title="Revoke?" description="x" confirmLabel="Revoke device" onConfirm={async () => { throw new Error("Policy denied"); }} trigger={<Button>Open</Button>} />);
    await user.click(screen.getByRole("button", { name: "Open" }));
    await user.click(screen.getByRole("button", { name: "Revoke device" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Policy denied");
  });
});

async function waitForConfirm(fn: ReturnType<typeof vi.fn>) {
  for (let i = 0; i < 20 && fn.mock.calls.length === 0; i += 1) await new Promise((r) => setTimeout(r, 10));
  expect(fn).toHaveBeenCalledTimes(1);
}

describe("Switch", () => {
  it("toggles and announces its state", async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();
    render(<Switch checked={false} onChange={onChange} label="Allow remediation" />);
    const control = screen.getByRole("switch", { name: "Allow remediation" });
    expect(control).toHaveAttribute("aria-checked", "false");
    await user.click(control);
    expect(onChange).toHaveBeenCalledWith(true);
  });
});

describe("ToastProvider", () => {
  it("shows a toast message", async () => {
    function Trigger() {
      const { toast } = useToast();
      return <Button onClick={() => toast({ title: "Saved", tone: "success" })}>Save</Button>;
    }
    render(<ToastProvider><Trigger /></ToastProvider>);
    await userEvent.setup().click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText("Saved")).toBeInTheDocument();
  });
});
