import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { rosette } from "../note-art";
import { PasskeyCancelled } from "./passkeys";

export const when = (ms: number) =>
  new Date(ms).toLocaleString(undefined, { day: "numeric", month: "short", hour: "numeric", minute: "2-digit" });
export const day = (ms: number) => new Date(ms).toLocaleDateString(undefined, { day: "numeric", month: "long" });
export const money = (minor: number) =>
  (minor / 100).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 });

/** Runs one action at a time and keeps its error message for display. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [cancelled, setCancelled] = useState(false);
  const run = async (work: () => Promise<unknown>) => {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      await work();
    } catch (e) {
      setCancelled(e instanceof PasskeyCancelled);
      setError(e instanceof Error ? e.message : "Something went wrong. Try again.");
    } finally {
      setBusy(false);
    }
  };
  return { busy, error, cancelled, run, clear: () => setError("") };
}
export type Action = ReturnType<typeof useAction>;

export const Problem = ({ action }: { action: Action }) => (
  <div role="alert">{action.error && <p class={`notice ${action.cancelled ? "" : "bad"}`}>{action.error}</p>}</div>
);

export function Button({
  action,
  busy = "Working",
  kind = "",
  onClick,
  children,
}: {
  action?: Action;
  busy?: string;
  kind?: "" | "quiet" | "danger";
  onClick?: () => void;
  children: ComponentChildren;
}) {
  return (
    <button type={onClick ? "button" : "submit"} class={`button ${kind}`} disabled={action?.busy} onClick={onClick}>
      {action?.busy ? busy : children}
    </button>
  );
}

export function NoteCard({ number, art, children }: { number: number; art: string; children?: ComponentChildren }) {
  return (
    <div class="note">
      <svg class="rosette" viewBox="-104 -104 208 208" aria-hidden="true">
        {rosette(art).map((d) => (
          <path d={d} />
        ))}
      </svg>
      <div class="note-text">
        <strong>No. {number}</strong>
        {children}
      </div>
    </div>
  );
}

/** A native dialog, so focus and Escape behave as people expect. */
export function Dialog({ title, onClose, children }: { title: string; onClose: () => void; children: ComponentChildren }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    ref.current?.showModal();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-label={title}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
    >
      <h2>{title}</h2>
      {children}
    </dialog>
  );
}

export interface Question {
  title: string;
  body: string;
  yes: string;
  danger?: boolean;
  run: () => Promise<unknown>;
}

export function Confirm({ question, onClose }: { question: Question; onClose: () => void }) {
  const action = useAction();
  return (
    <Dialog title={question.title} onClose={onClose}>
      <p>{question.body}</p>
      <Problem action={action} />
      <div class="row">
        <Button
          action={action}
          kind={question.danger ? "danger" : ""}
          onClick={() =>
            action.run(async () => {
              await question.run();
              onClose();
            })
          }
        >
          {question.yes}
        </Button>
        <Button kind="quiet" onClick={onClose}>
          Cancel
        </Button>
      </div>
    </Dialog>
  );
}
