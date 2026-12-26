/** Account creation and the guided steps after it. Settings reuse the same steps. */

import { useEffect, useState } from "preact/hooks";
import * as client from "./client";
import { passkeysSupported } from "./passkeys";
import { Button, money, NoteCard, Problem, useAction } from "./ui";

export type Step = "device" | "recovery" | "totp" | "try";
const ORDER: Step[] = ["device", "recovery", "totp", "try"];
const LABELS: Record<Step, string> = {
  device: "Trust this device",
  recovery: "Save recovery codes",
  totp: "Add an authenticator app",
  try: "Approve something",
};

export function Welcome({ onDone, onNew }: { onDone: () => Promise<void>; onNew: () => void }) {
  const [view, setView] = useState<"start" | "new" | "backup">("start");
  const action = useAction();
  const [name, setName] = useState("");
  const blocked = !client.isPreview && !passkeysSupported();

  if (view === "backup") return <Backup onDone={onDone} onBack={() => setView("start")} />;
  if (view === "new")
    return (
      <form
        class="panel"
        onSubmit={(e) => {
          e.preventDefault();
          action.run(async () => {
            await client.register(name);
            onNew();
            await onDone();
          });
        }}
      >
        <h1>Create your account</h1>
        <p>Pick a username. Your device will then ask for your fingerprint, face or screen lock to make a passkey.</p>
        <label>
          Username
          <input
            value={name}
            onInput={(e) => setName(e.currentTarget.value)}
            autocomplete="username"
            autocapitalize="none"
            spellcheck={false}
            required
            minLength={3}
            maxLength={32}
            autofocus
          />
        </label>
        <Problem action={action} />
        <Button action={action} busy="Waiting for your device">
          Create passkey
        </Button>
        <Button kind="quiet" onClick={() => setView("start")}>
          Back
        </Button>
      </form>
    );
  return (
    <div class="panel">
      <h1>Sign in without a password</h1>
      <p>Use your fingerprint, face or screen lock.</p>
      {blocked && (
        <p class="notice bad">This browser can't use passkeys here. Open this page in Chrome, Safari, Edge or Firefox over HTTPS.</p>
      )}
      <Problem action={action} />
      <Button
        action={action}
        busy="Waiting for your device"
        onClick={() =>
          action.run(async () => {
            await client.signIn();
            await onDone();
          })
        }
      >
        Sign in with a passkey
      </Button>
      <Button kind="quiet" onClick={() => setView("new")}>
        Create an account
      </Button>
      <button type="button" class="link" onClick={() => setView("backup")}>
        I can't use my passkey
      </button>
    </div>
  );
}

/** A device with the right passkey that no trusted device has let in yet. */
export function Waiting({ me, refresh, onIn }: { me: client.Me; refresh: () => Promise<void>; onIn: () => Promise<void> }) {
  const [number, setNumber] = useState("");
  const [typing, setTyping] = useState(false);
  const [code, setCode] = useState("");
  const action = useAction();
  useEffect(() => {
    action.run(async () => setNumber(await client.waitToJoin()));
    const timer = setInterval(async () => {
      const now = await client.me().catch(() => me);
      if (now?.method === "passkey") await onIn();
      else if (!now) await refresh();
    }, 2000);
    return () => clearInterval(timer);
  }, []);
  if (typing)
    return (
      <form
        class="panel"
        onSubmit={(e) => {
          e.preventDefault();
          action.run(async () => {
            await client.joinWithRecoveryCode(code);
            await onIn();
          });
        }}
      >
        <h1>Use a recovery code</h1>
        <p>Type one of the codes you saved when you set up your account. It works once.</p>
        <label>
          Recovery code
          <input class="code" value={code} onInput={(e) => setCode(e.currentTarget.value)} autocomplete="off" autocapitalize="characters" spellcheck={false} required />
        </label>
        <Problem action={action} />
        <Button action={action}>Let this device in</Button>
        <Button kind="quiet" onClick={() => setTyping(false)}>
          Back
        </Button>
      </form>
    );
  return (
    <div class="panel">
      <h1>Approve this device</h1>
      <p>
        Your passkey is right, {me.username}. This device is new, so open Torn Note on one you already use and type this number there.
      </p>
      <p class="join-number" aria-label={number && `Number ${[...number].join(" ")}`}>
        {number || "\u00a0"}
      </p>
      <p role="status">Waiting for your other device</p>
      <Problem action={action} />
      <Button kind="quiet" onClick={() => setTyping(true)}>
        Use a recovery code instead
      </Button>
      <button
        type="button"
        class="link"
        onClick={() =>
          action.run(async () => {
            await client.signOut();
            await refresh();
          })
        }
      >
        Cancel
      </button>
    </div>
  );
}

function Backup({ onDone, onBack }: { onDone: () => Promise<void>; onBack: () => void }) {
  const [kind, setKind] = useState<"totp" | "recovery">("totp");
  const [name, setName] = useState("");
  const [code, setCode] = useState("");
  const action = useAction();
  const totp = kind === "totp";
  return (
    <form
      class="panel"
      onSubmit={(e) => {
        e.preventDefault();
        action.run(async () => {
          await client.signInWithCode(kind, name, code);
          await onDone();
        });
      }}
    >
      <h1>Use a backup code</h1>
      <fieldset class="choice">
        <legend>Which code do you have?</legend>
        <label>
          <input type="radio" name="kind" checked={totp} onChange={() => setKind("totp")} />
          <span>
            <strong>Authenticator app</strong>
            Look at your account. You can't change or approve anything.
          </span>
        </label>
        <label>
          <input type="radio" name="kind" checked={!totp} onChange={() => setKind("recovery")} />
          <span>
            <strong>Recovery code</strong>
            Lost your passkey? Add a new one. Each code works once.
          </span>
        </label>
      </fieldset>
      <label>
        Username
        <input value={name} onInput={(e) => setName(e.currentTarget.value)} autocomplete="username" autocapitalize="none" spellcheck={false} required />
      </label>
      <label>
        {totp ? "Six-digit code" : "Recovery code"}
        <input
          class="code"
          value={code}
          onInput={(e) => setCode(e.currentTarget.value)}
          autocomplete="one-time-code"
          inputMode={totp ? "numeric" : "text"}
          autocapitalize="characters"
          spellcheck={false}
          required
        />
      </label>
      <Problem action={action} />
      <Button action={action}>Continue</Button>
      <Button kind="quiet" onClick={onBack}>
        Back
      </Button>
    </form>
  );
}

/** Walks a new account through every step. Closing the page is safe: Home lists what is left. */
export function Onboarding({ me, refresh, onExit }: { me: client.Me; refresh: () => Promise<void>; onExit: () => void }) {
  const [step, setStep] = useState<Step>("device");
  const at = ORDER.indexOf(step);
  const next = async () => {
    await refresh();
    if (at + 1 < ORDER.length) setStep(ORDER[at + 1]);
    else onExit();
  };
  return (
    <div class="panel">
      <ol class="steps" aria-label="Setup progress">
        {ORDER.map((s, i) => (
          <li key={s} class={i < at ? "done" : ""} aria-current={s === step ? "step" : undefined}>
            {LABELS[s]}
          </li>
        ))}
      </ol>
      <SetupStep key={step} step={step} me={me} onDone={next} />
      {step !== "device" && (
        <button type="button" class="link" onClick={next}>
          {step === "try" ? "Skip and finish" : "Skip for now"}
        </button>
      )}
    </div>
  );
}

export function SetupStep({ step, me, onDone }: { step: Step; me: client.Me; onDone: () => Promise<void> }) {
  if (step === "device") return <DeviceStep me={me} onDone={onDone} />;
  if (step === "recovery") return <RecoveryStep me={me} onDone={onDone} />;
  if (step === "totp") return <TotpStep onDone={onDone} />;
  return <TryStep onDone={onDone} />;
}

function DeviceStep({ me, onDone }: { me: client.Me; onDone: () => Promise<void> }) {
  const action = useAction();
  const [note, setNote] = useState<{ number: number; art: string }>();
  const make = () =>
    action.run(async () => {
      if (!(await client.nextNote())) await client.trustDevice(me.username);
      setNote(await client.nextNote());
    });
  return (
    <>
      <h1>Trust this device</h1>
      {note ? (
        <>
          <p>
            Every note is torn in two. This device holds one half and the server holds the other, and it takes both to approve
            anything. You get 32 notes a day, and each works once.
          </p>
          <NoteCard {...note}>Your half of the next note</NoteCard>
          <Button action={action} onClick={() => action.run(onDone)}>
            Continue
          </Button>
        </>
      ) : (
        <>
          <p>This device and the server will each make one half of your notes. Your half never leaves this device.</p>
          <Problem action={action} />
          <Button action={action} busy="Making your notes" onClick={make}>
            Make my notes
          </Button>
        </>
      )}
    </>
  );
}

function RecoveryStep({ me, onDone }: { me: client.Me; onDone: () => Promise<void> }) {
  const action = useAction();
  const [codes, setCodes] = useState<string[]>();
  const [saved, setSaved] = useState(false);
  const [copied, setCopied] = useState(false);
  const file = `Torn Note recovery codes for ${me.username}\n\n${codes?.join("\n")}\n\nEach code works once.\n`;
  if (!codes)
    return (
      <>
        <h1>Save recovery codes</h1>
        <p>If you lose every device with your passkey, a recovery code is the only way back in. You get ten, and each works once.</p>
        {me.recovery_left > 0 && <p class="notice">Making new codes cancels the {me.recovery_left} you have now.</p>}
        <Problem action={action} />
        <Button action={action} onClick={() => action.run(async () => setCodes((await client.makeRecoveryCodes()).codes))}>
          Show my codes
        </Button>
      </>
    );
  return (
    <>
      <h1>Save these now</h1>
      <p>They won't be shown again. Keep them somewhere other than this device.</p>
      <ul class="codes">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
      <div class="row">
        <Button
          kind="quiet"
          onClick={() =>
            navigator.clipboard.writeText(codes.join("\n")).then(
              () => setCopied(true),
              () => setCopied(false),
            )
          }
        >
          {copied ? "Copied" : "Copy"}
        </Button>
        {!client.isPreview && (
          <a class="button quiet" download="torn-note-recovery-codes.txt" href={`data:text/plain;charset=utf-8,${encodeURIComponent(file)}`}>
            Download
          </a>
        )}
      </div>
      <label class="check">
        <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.currentTarget.checked)} />I saved them somewhere safe
      </label>
      <button type="button" class="button" disabled={!saved} onClick={onDone}>
        Continue
      </button>
    </>
  );
}

function TotpStep({ onDone }: { onDone: () => Promise<void> }) {
  const action = useAction();
  const [secret, setSecret] = useState<{ secret: string; uri: string; qr_svg: string }>();
  const [code, setCode] = useState("");
  if (!secret)
    return (
      <>
        <h1>Add an authenticator app</h1>
        <p>
          Optional. An app like Google Authenticator gives you a six-digit code for looking at your account when your passkey isn't
          with you. Codes can be phished, so they never approve or change anything.
        </p>
        <Problem action={action} />
        <Button action={action} onClick={() => action.run(async () => setSecret(await client.startTotp()))}>
          Set up codes
        </Button>
      </>
    );
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        action.run(async () => {
          await client.confirmTotp(code);
          await onDone();
        });
      }}
    >
      <h1>Scan this code</h1>
      {secret.qr_svg && (
        <img class="qr" alt="QR code for your authenticator app" src={`data:image/svg+xml,${encodeURIComponent(secret.qr_svg)}`} />
      )}
      {secret.uri && (
        <p>
          <a href={secret.uri}>Open in an authenticator app</a> on this device, or type the key in yourself:
        </p>
      )}
      <p class="secret">{secret.secret.match(/.{1,4}/g)?.join(" ")}</p>
      <label>
        Six-digit code from the app
        <input class="code" value={code} onInput={(e) => setCode(e.currentTarget.value)} inputMode="numeric" autocomplete="one-time-code" required />
      </label>
      <Problem action={action} />
      <Button action={action}>Turn on codes</Button>
    </form>
  );
}

function TryStep({ onDone }: { onDone: () => Promise<void> }) {
  return (
    <>
      <h1>Approve something</h1>
      <p>Try a sample payment. No money moves. You'll check the details and confirm with your passkey, and both halves of one note will sign.</p>
      <ApprovalForm onDone={onDone} payee="Corner Bakery" amount="12.50" />
    </>
  );
}

export function ApprovalForm({ onDone, payee = "", amount = "" }: { onDone: () => Promise<void>; payee?: string; amount?: string }) {
  const action = useAction();
  const [form, setForm] = useState({ payee, amount, memo: "" });
  const [draft, setDraft] = useState<client.Draft>();
  const [note, setNote] = useState<{ number: number; art: string }>();
  const [done, setDone] = useState(false);
  useEffect(() => {
    client.nextNote().then(setNote, () => {});
  }, []);
  const field = (name: keyof typeof form) => ({
    value: form[name],
    onInput: (e: { currentTarget: HTMLInputElement }) => setForm({ ...form, [name]: e.currentTarget.value }),
  });

  if (done && draft && note)
    return (
      <div class="stamped">
        <NoteCard {...note}>Spent on this approval</NoteCard>
        <p role="status">
          Approved: {money(draft.amount_minor)} to {draft.payee}. The server destroyed its half, so that note is dead.
        </p>
        <Button action={action} onClick={() => action.run(onDone)}>
          Done
        </Button>
      </div>
    );
  if (draft)
    return (
      <>
        <dl class="review">
          <dt>Pay</dt>
          <dd>{draft.payee}</dd>
          <dt>Amount</dt>
          <dd class="amount">{money(draft.amount_minor)}</dd>
          {draft.memo && <dt>For</dt>}
          {draft.memo && <dd>{draft.memo}</dd>}
        </dl>
        <Problem action={action} />
        <Button
          action={action}
          busy="Approving"
          onClick={() =>
            action.run(async () => {
              try {
                await client.approve(draft);
              } catch (e) {
                setDraft(undefined); // each attempt needs a new challenge
                throw e;
              }
              setDone(true);
            })
          }
        >
          Approve with passkey
        </Button>
        <Button kind="quiet" onClick={() => setDraft(undefined)}>
          Change details
        </Button>
      </>
    );
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        const minor = Math.round(Number(form.amount.replace(",", ".")) * 100);
        action.run(async () => setDraft(await client.startApproval(form.payee, Number.isFinite(minor) ? minor : 0, form.memo)));
      }}
    >
      <label>
        Pay
        <input {...field("payee")} required maxLength={60} />
      </label>
      <label>
        Amount
        <input {...field("amount")} inputMode="decimal" required />
      </label>
      <label>
        For (optional)
        <input {...field("memo")} maxLength={120} />
      </label>
      <Problem action={action} />
      <Button action={action}>Review</Button>
    </form>
  );
}
