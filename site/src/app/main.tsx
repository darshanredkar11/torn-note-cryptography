import { render } from "preact";
import { useCallback, useEffect, useState } from "preact/hooks";
import { registerWorker } from "../offline";
import * as client from "./client";
import { Install } from "./install";
import * as preview from "./preview";
import { ApprovalForm, Onboarding, SetupStep, type Step, Waiting, Welcome } from "./setup";
import { Button, Confirm, day, Dialog, money, NoteCard, Problem, type Question, useAction, when } from "./ui";

type Tab = "home" | "approvals" | "security" | "activity";
const TABS: [Tab, string][] = [
  ["home", "Home"],
  ["approvals", "Approvals"],
  ["security", "Security"],
  ["activity", "Activity"],
];

function App() {
  const [me, setMe] = useState<client.Me | null>();
  const [onboarding, setOnboarding] = useState(false);
  const [failure, setFailure] = useState("");

  const refresh = useCallback(async () => {
    setMe((await client.me()) ?? null);
  }, []);
  const load = useCallback(() => {
    setFailure("");
    refresh().catch((e: Error) => setFailure(e.message));
  }, [refresh]);

  useEffect(load, [load]);

  // Stay signed in while the page is open, and catch up when it comes back into view.
  useEffect(() => {
    if (!me) return;
    const tick = () => {
      if (document.visibilityState !== "visible") return;
      client
        .keepAlive(me)
        .catch(() => {})
        .then(refresh)
        .catch(() => {});
    };
    const timer = setInterval(tick, 60_000);
    document.addEventListener("visibilitychange", tick);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", tick);
    };
  }, [me, refresh]);

  const signedIn = async () => {
    history.replaceState(null, "", "#home");
    const now = await client.me();
    setMe(now ?? null);
    // A returning device gets its notes back without another question.
    if (now && now.passkeys.length && now.devices.length + now.recovery_left > 0 && (await client.settleDevice(now))) await refresh();
  };

  return (
    <>
      <PasskeyPreview />
      {client.isPreview && (
        <p class="ribbon">
          Demo. There is no server here: your account stays in this browser, and passkey prompts are pretend.
        </p>
      )}
      <main class="app">
        {failure ? (
          <div class="panel">
            <h1>Can't open your account</h1>
            <p>{failure}</p>
            <Button onClick={load}>Try again</Button>
          </div>
        ) : me === undefined ? (
          <p class="loading" role="status">
            Opening your account
          </p>
        ) : !me ? (
          <>
            <Welcome onDone={signedIn} onNew={() => setOnboarding(true)} />
            <Install />
          </>
        ) : me.method === "new" ? (
          <Waiting me={me} refresh={refresh} onIn={signedIn} />
        ) : me.method === "recovery" ? (
          <Recover me={me} refresh={refresh} onDone={signedIn} onQuit={refresh} />
        ) : onboarding ? (
          <Onboarding me={me} refresh={refresh} onExit={() => setOnboarding(false)} />
        ) : (
          <Account me={me} refresh={refresh} />
        )}
      </main>
    </>
  );
}

interface RecoverProps {
  me: client.Me;
  refresh: () => Promise<void>;
  onDone: () => Promise<void>;
  onQuit: () => Promise<void>;
}

/** A recovery code leads here and nowhere else. */
function Recover({ me, refresh, onDone, onQuit }: RecoverProps) {
  const action = useAction();
  const [ask, setAsk] = useState<Question>();
  return (
    <div class="panel">
      <h1>Add a new passkey</h1>
      <p>Your recovery code worked and is now used up. Make a passkey on this device to get back into your account.</p>
      {me.devices.length > 0 && (
        <section class="lost">
          <h2>Was a device stolen?</h2>
          <p>Report it first. The server then destroys its half of every note on that device.</p>
          <ul class="list">
            {me.devices.map((d) => (
              <li key={d.id}>
                <div>
                  <strong>{d.name}</strong>
                  <span>{d.last_used_at ? `Last used ${when(d.last_used_at)}` : `Trusted ${when(d.created_at)}`}</span>
                </div>
                <Button
                  kind="danger"
                  onClick={() =>
                    setAsk(
                      stolen(d, async () => {
                        await client.reportStolen(d.id);
                        await refresh();
                      }),
                    )
                  }
                >
                  Report stolen
                </Button>
              </li>
            ))}
          </ul>
        </section>
      )}
      {ask && <Confirm question={ask} onClose={() => setAsk(undefined)} />}
      <Problem action={action} />
      <Button
        action={action}
        busy="Waiting for your device"
        onClick={() =>
          action.run(async () => {
            await client.addPasskey();
            await onDone();
          })
        }
      >
        Create passkey
      </Button>
      <Button
        kind="quiet"
        onClick={() =>
          action.run(async () => {
            await client.signOut();
            await onQuit();
          })
        }
      >
        Cancel
      </Button>
    </div>
  );
}

/** New devices waiting to be let in, shown above whatever this device is doing. */
function Joins({ refresh }: { refresh: () => Promise<void> }) {
  const [list, setList] = useState<client.Join[]>([]);
  const [join, setJoin] = useState<client.Join>();
  const [refused, setRefused] = useState(false);
  const [number, setNumber] = useState("");
  const action = useAction();
  const load = () => client.joins().then(setList, () => {});
  useEffect(() => {
    load();
    const timer = setInterval(() => document.visibilityState === "visible" && load(), 4000);
    return () => clearInterval(timer);
  }, []);
  const close = () => {
    setJoin(undefined);
    setNumber("");
    action.clear();
  };
  return (
    <>
      {refused && (
        <p class="notice bad" role="status">
          That device was turned away. It had your passkey, so if it wasn't yours, add a new passkey in Security and remove the old one.
        </p>
      )}
      {list.map((j) => (
        <section class="inset join" key={j.id}>
          <h2>A new device wants in</h2>
          <p>
            {j.device}, {when(j.created_at)}. Approve it only if you're holding it now.
          </p>
          <div class="row">
            <Button onClick={() => setJoin(j)}>Approve</Button>
            <Button
              kind="danger"
              action={action}
              onClick={() =>
                action.run(async () => {
                  await client.refuseJoin(j.id);
                  setRefused(true);
                  await load();
                })
              }
            >
              It isn't me
            </Button>
          </div>
        </section>
      ))}
      {join && (
        <Dialog title="Let this device in?" onClose={close}>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              action.run(async () => {
                try {
                  await client.approveJoin(join, number.trim());
                } finally {
                  setNumber("");
                  await load();
                }
                close();
                await refresh();
              });
            }}
          >
            <p>Type the number shown on {join.device}. If someone sent you a number or read it to you, stop: they are trying to get in.</p>
            <label>
              Number on the new device
              <input class="code" value={number} onInput={(e) => setNumber(e.currentTarget.value)} inputMode="numeric" pattern="\s*[0-9]{4}\s*" title="Four digits" autocomplete="off" required />
            </label>
            <Problem action={action} />
            <div class="row">
              <Button action={action} busy="Waiting for your device">
                Approve with passkey
              </Button>
              <Button kind="quiet" onClick={close}>
                Cancel
              </Button>
            </div>
          </form>
        </Dialog>
      )}
    </>
  );
}

function Account({ me, refresh }: { me: client.Me; refresh: () => Promise<void> }) {
  const read = () => (TABS.find(([t]) => `#${t}` === location.hash)?.[0] ?? "home") as Tab;
  const [tab, setTab] = useState<Tab>(read);
  useEffect(() => {
    const change = () => setTab(read());
    addEventListener("hashchange", change);
    return () => removeEventListener("hashchange", change);
  }, []);
  return (
    <>
      <nav class="tabs" aria-label="Account">
        {TABS.map(([id, label]) => (
          <a key={id} href={`#${id}`} aria-current={tab === id ? "page" : undefined}>
            {label}
          </a>
        ))}
      </nav>
      {me.method === "totp" && (
        <p class="notice">You signed in with an authenticator code, so you can look but not change anything. Sign in with a passkey to do more.</p>
      )}
      {me.method === "passkey" && <Joins refresh={refresh} />}
      {tab === "home" && <Home me={me} refresh={refresh} />}
      {tab === "approvals" && <Approvals me={me} />}
      {tab === "security" && <Security me={me} refresh={refresh} />}
      {tab === "activity" && <Activity />}
    </>
  );
}

function StepDialog({ step, me, onClose }: { step: Step; me: client.Me; onClose: () => Promise<void> }) {
  return (
    <Dialog title="" onClose={onClose}>
      <SetupStep step={step} me={me} onDone={onClose} />
      <button type="button" class="link" onClick={onClose}>
        Close
      </button>
    </Dialog>
  );
}

function Home({ me, refresh }: { me: client.Me; refresh: () => Promise<void> }) {
  const [step, setStep] = useState<Step>();
  const [note, setNote] = useState<{ number: number; art: string }>();
  const device = me.devices.find((d) => d.current);
  useEffect(() => {
    if (device) client.nextNote().then(setNote, () => {});
  }, [device?.id, device?.notes_left]);
  const todo: [Step, string, string][] = [];
  if (me.method === "passkey") {
    if (!device) todo.push(["device", "Trust this device", "Stay signed in here and approve things."]);
    if (!me.recovery_left) todo.push(["recovery", "Save recovery codes", "You need one to get back in if you lose this phone."]);
    if (!me.totp) todo.push(["totp", "Add an authenticator app", "Optional. Look at your account without your passkey."]);
  }
  const close = async () => {
    setStep(undefined);
    await refresh();
  };
  return (
    <>
      <h1>Hello, {me.username}</h1>
      {device && note && (
        <NoteCard {...note}>
          Your half of the next note. {device.notes_left} left today, more tomorrow.
        </NoteCard>
      )}
      {todo.length > 0 ? (
        <section>
          <h2>Finish setting up</h2>
          <ul class="list">
            {todo.map(([id, title, why]) => (
              <li key={id}>
                <div>
                  <strong>{title}</strong>
                  <span>{why}</span>
                </div>
                <Button kind="quiet" onClick={() => setStep(id)}>
                  Set up
                </Button>
              </li>
            ))}
          </ul>
        </section>
      ) : (
        me.method === "passkey" && <p>Your account is fully set up.</p>
      )}
      <Install />
      {step && <StepDialog step={step} me={me} onClose={close} />}
    </>
  );
}

const STATUS = { waiting: "Waiting", approved: "Approved", refused: "Refused", expired: "Ran out of time", blocked: "Blocked, stolen device" };

function Approvals({ me }: { me: client.Me }) {
  const [list, setList] = useState<client.Approval[]>();
  const [open, setOpen] = useState(false);
  const action = useAction();
  const load = () => action.run(async () => setList(await client.approvals()));
  useEffect(() => {
    load();
  }, []);
  const ready = me.method === "passkey" && me.devices.some((d) => d.current);
  return (
    <>
      <h1>Approvals</h1>
      <p>Sample payments, to show how approving works. No money moves.</p>
      {ready ? (
        !open && <Button onClick={() => setOpen(true)}>New sample payment</Button>
      ) : (
        <p class="notice">Sign in with a passkey and trust this device to approve things.</p>
      )}
      {open && (
        <section class="inset">
          <ApprovalForm
            onDone={async () => {
              setOpen(false);
              setList(await client.approvals());
            }}
          />
          <button type="button" class="link" onClick={() => setOpen(false)}>
            Close
          </button>
        </section>
      )}
      <Problem action={action} />
      {list && list.length === 0 && <p class="empty">Nothing here yet. Payments you review will be listed with their outcome.</p>}
      <ul class="list">
        {list?.map((a) => (
          <li key={a.id}>
            <div>
              <strong>
                {money(a.amount_minor)} to {a.payee}
              </strong>
              <span>
                {when(a.created_at)}
                {a.memo && `, ${a.memo}`}
              </span>
            </div>
            <span class={`status ${a.status}`}>{STATUS[a.status]}</span>
          </li>
        ))}
      </ul>
    </>
  );
}

const stolen = (device: client.Device, run: () => Promise<unknown>): Question => ({
  title: "Report this device stolen?",
  body: `The server destroys its half of every note on "${device.name}". This can't be undone, and whoever has the device isn't told. If they could know its screen lock, remove its passkey too.`,
  yes: "Report stolen",
  danger: true,
  run,
});

function Security({ me, refresh }: { me: client.Me; refresh: () => Promise<void> }) {
  const [ask, setAsk] = useState<Question>();
  const [step, setStep] = useState<Step>();
  const action = useAction();
  const full = me.method === "passkey";
  const then = (work: () => Promise<unknown>) => async () => {
    await work();
    await refresh();
  };
  const closeStep = async () => {
    setStep(undefined);
    await refresh();
  };
  return (
    <>
      <h1>Security</h1>
      <Problem action={action} />
      <section>
        <h2>Passkeys</h2>
        <ul class="list">
          {me.passkeys.map((p) => (
            <li key={p.id}>
              <div>
                <strong>{p.name}</strong>
                <span>{p.last_used_at ? `Last used ${when(p.last_used_at)}` : `Added ${when(p.created_at)}`}</span>
              </div>
              {full && me.passkeys.length > 1 && (
                <Button
                  kind="quiet"
                  onClick={() =>
                    setAsk({
                      title: "Remove this passkey?",
                      body: `"${p.name}" will no longer sign in. You may also want to delete it from your device's password manager.`,
                      yes: "Remove passkey",
                      danger: true,
                      run: then(() => client.removePasskey(p.id)),
                    })
                  }
                >
                  Remove
                </Button>
              )}
            </li>
          ))}
        </ul>
        {full && (
          <Button kind="quiet" action={action} onClick={() => action.run(then(client.addPasskey))}>
            Add a passkey
          </Button>
        )}
      </section>
      <section>
        <h2>Trusted devices</h2>
        {me.devices.length === 0 && <p class="empty">No device holds notes for this account.</p>}
        <ul class="list">
          {me.devices.map((d) => (
            <li key={d.id}>
              <div>
                <strong>
                  {d.name}
                  {d.current && " (this one)"}
                </strong>
                <span>
                  {d.notes_left} notes left today, trusted until {day(d.expires_at)}
                </span>
              </div>
              {full && (
                <div class="row">
                  {!d.current && (
                    <Button kind="danger" onClick={() => setAsk(stolen(d, then(() => client.reportStolen(d.id))))}>
                      Report stolen
                    </Button>
                  )}
                  <Button
                    kind="quiet"
                    onClick={() =>
                      setAsk({
                        title: "Stop trusting this device?",
                        body: d.current
                          ? "This device will stay signed in for up to 15 minutes. Its notes stop working now."
                          : `"${d.name}" will be signed out and its notes stop working.`,
                        yes: "Stop trusting",
                        danger: true,
                        run: then(() => client.removeDevice(d.id)),
                      })
                    }
                  >
                    Remove
                  </Button>
                </div>
              )}
            </li>
          ))}
        </ul>
      </section>
      <section>
        <h2>Backups</h2>
        <ul class="list">
          <li>
            <div>
              <strong>Recovery codes</strong>
              <span>{me.recovery_left ? `${me.recovery_left} unused` : "None. Make some now."}</span>
            </div>
            {full && (
              <Button kind="quiet" onClick={() => setStep("recovery")}>
                {me.recovery_left ? "Replace" : "Make codes"}
              </Button>
            )}
          </li>
          <li>
            <div>
              <strong>Authenticator app</strong>
              <span>{me.totp ? "On. Codes can view, not approve." : "Off"}</span>
            </div>
            {full && (
              <Button
                kind="quiet"
                onClick={() =>
                  me.totp
                    ? setAsk({
                        title: "Turn off authenticator codes?",
                        body: "Codes from your app will stop working here. You can set up a new one at any time.",
                        yes: "Turn off codes",
                        danger: true,
                        run: then(client.removeTotp),
                      })
                    : setStep("totp")
                }
              >
                {me.totp ? "Turn off" : "Set up"}
              </Button>
            )}
          </li>
        </ul>
      </section>
      <section>
        <h2>Leave</h2>
        <div class="row">
          <Button action={action} kind="quiet" onClick={() => action.run(then(() => client.signOut()))}>
            Sign out
          </Button>
          <Button
            kind="quiet"
            onClick={() =>
              setAsk({
                title: "Forget this device?",
                body: "It is signed out and its notes are erased. To use it here again, you'll need another trusted device or a recovery code.",
                yes: "Forget this device",
                danger: true,
                run: then(() => client.signOut({ forget: true })),
              })
            }
          >
            Forget this device
          </Button>
          {full && (
            <Button
              kind="quiet"
              onClick={() =>
                setAsk({
                  title: "Sign out everywhere?",
                  body: "Every other device stops being trusted, and all devices are signed out. This one can sign in again with your passkey.",
                  yes: "Sign out everywhere",
                  run: then(() => client.signOut({ everywhere: true })),
                })
              }
            >
              Sign out everywhere
            </Button>
          )}
          {full && (
            <Button
              kind="danger"
              onClick={() =>
                setAsk({
                  title: "Delete your account?",
                  body: "Your passkeys, notes, codes and history are erased from the server. This can't be undone.",
                  yes: "Delete account",
                  danger: true,
                  run: then(client.removeAccount),
                })
              }
            >
              Delete account
            </Button>
          )}
        </div>
      </section>
      {ask && <Confirm question={ask} onClose={() => setAsk(undefined)} />}
      {step && <StepDialog step={step} me={me} onClose={closeStep} />}
    </>
  );
}

const EVENTS: Record<string, string> = {
  account_created: "Account created",
  signed_in: "Signed in",
  signed_out_everywhere: "Signed out everywhere",
  passkey_added: "Passkey added",
  passkey_removed: "Passkey removed",
  device_trusted: "Device trusted",
  device_waiting: "Your passkey was used on a new device",
  device_approved: "New device approved",
  device_refused: "New device turned away",
  device_removed: "Device no longer trusted",
  device_stolen: "Device reported stolen",
  stolen_blocked: "Blocked an approval from a stolen device",
  recovery_codes_made: "New recovery codes made",
  recovery_code_used: "Recovery code used",
  totp_on: "Authenticator codes turned on",
  totp_off: "Authenticator codes turned off",
  approved: "Payment approved",
  approval_refused: "Approval refused",
};

function Activity() {
  const [list, setList] = useState<client.ActivityEntry[]>();
  const action = useAction();
  useEffect(() => {
    action.run(async () => setList(await client.activity()));
  }, []);
  return (
    <>
      <h1>Activity</h1>
      <p>If you see something you didn't do, sign out everywhere from Security.</p>
      <Problem action={action} />
      <ul class="list">
        {list?.map((e) => (
          <li key={`${e.at}${e.kind}`}>
            <div>
              <strong>{EVENTS[e.kind] ?? e.kind}</strong>
              {e.detail && <span>{e.detail}</span>}
            </div>
            <time dateTime={new Date(e.at).toISOString()}>{when(e.at)}</time>
          </li>
        ))}
      </ul>
    </>
  );
}

/** Stand-in for the device's own passkey sheet, used only in the preview. */
function PasskeyPreview() {
  const [ask, setAsk] = useState<{ kind: "create" | "get"; answer: (ok: boolean) => void }>();
  useEffect(() => {
    preview.onPasskeyPrompt((kind) => new Promise((answer) => setAsk({ kind, answer })));
  }, []);
  if (!ask) return null;
  const close = (ok: boolean) => {
    setAsk(undefined);
    ask.answer(ok);
  };
  return (
    <Dialog title={ask.kind === "create" ? "Pretend to create a passkey" : "Pretend to use your passkey"} onClose={() => close(false)}>
      <p>On a real setup, your phone asks for your fingerprint, face or screen lock here.</p>
      <div class="row">
        <Button onClick={() => close(true)}>Continue</Button>
        <Button kind="quiet" onClick={() => close(false)}>
          Cancel
        </Button>
      </div>
    </Dialog>
  );
}

registerWorker();
render(<App />, document.getElementById("app")!);
