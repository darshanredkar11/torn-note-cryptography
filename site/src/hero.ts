/** The torn note on the home page. Both halves are real, and here both live in the visitor's browser. */

import { acceptBook, type DeviceBook, offerBook, randomHex, type ServerBook, serverAccept, serverDestroy, serverSpend, tear } from "./engine";
import { rosette } from "./note-art";
import { registerWorker } from "./offline";
import { startStory } from "./story";

const NOTES = 6;
const $ = <T extends Element>(selector: string) => document.querySelector<T>(selector)!;

const note = $<HTMLElement>("#note");
const main = $<HTMLButtonElement>("#use");
const steal = $<HTMLButtonElement>("#stolen");
const status = $<HTMLElement>("#note-status");

let device: DeviceBook | undefined;
let server: ServerBook;
let last: { note_hex: string; anchors: Parameters<typeof tear>[2] };
let next: () => Promise<void> = use;

function draw(fingerprint: string) {
  const lines = rosette(fingerprint);
  for (const svg of note.querySelectorAll("svg")) {
    svg.replaceChildren(
      ...lines.map((d) => {
        const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
        path.setAttribute("d", d);
        return path;
      }),
    );
  }
}

type Look = "apart" | "approved" | "spent" | "refused" | "destroyed";
function show(look: Look, text: string, label: string, then: () => Promise<void>) {
  note.dataset.look = look;
  $("#server-half").textContent = look === "apart" || look === "approved" ? "Other half" : "Destroyed";
  status.textContent = text;
  main.textContent = label;
  next = then;
}

async function open() {
  if (device) return;
  status.textContent = "Loading the note engine, about 130 KB.";
  const { book, offer } = await offerBook({ epochs: 1, notes_per_epoch: NOTES });
  const opened = await serverAccept(offer);
  server = opened.book;
  device = await acceptBook(book, opened.answer);
}

/** Tear the device's half and hand it to the server's. */
async function spend(torn = last) {
  const result = await serverSpend(server, 1, torn.note_hex, torn.anchors);
  server = result.book;
  return result.accepted;
}

async function tearOne() {
  const anchors = { audience: "home-page", nonce: randomHex(16), channel_binding: randomHex(32), action: randomHex(32) };
  const torn = await tear(device!, 1, anchors);
  device = torn.book;
  last = { note_hex: torn.note_hex, anchors };
}

async function use() {
  await open();
  await tearOne();
  if (!(await spend())) throw new Error("refused");
  show("approved", "Accepted. Both halves signed, then the server destroyed its half.", "Use it again", again);
}

async function again() {
  if (await spend()) throw new Error("accepted twice");
  const finished = device!.next_number > NOTES;
  show(
    "refused",
    "Refused. The server's half is gone, so yours is worth nothing.",
    finished ? "Start a new book" : "Take the next note",
    finished ? restart : fresh,
  );
}

async function fresh() {
  draw(randomHex(32));
  show("apart", "A new note. It needs both halves to work.", "Use this note", use);
}

async function report() {
  await open();
  server = await serverDestroy(server);
  steal.disabled = true;
  draw(randomHex(32));
  show("destroyed", "Reported. The server destroyed its half of every note on that phone.", "Try one as the thief", thief);
}

async function thief() {
  await tearOne().catch(() => {}); // The book may be finished; its last note will do.
  if (last && (await spend())) throw new Error("the thief got in");
  show("refused", "Refused. The thief holds half a note, and half a note is worth nothing.", "Start again", restart);
}

async function restart() {
  device = undefined;
  steal.disabled = false;
  await fresh();
}

async function press(step: () => Promise<void>) {
  main.disabled = true;
  try {
    await step();
  } catch {
    status.textContent = "Your browser could not run the note engine. The rest of the site works without it.";
    return;
  }
  main.disabled = false;
}

draw("5f1c93a7e20b44d8916e3c7af2580b6dc4193e8a70f5d2b6418c9e07a35bd1f2");
main.addEventListener("click", () => press(next));
steal.addEventListener("click", () => press(report));
main.disabled = steal.disabled = false;

startStory();
registerWorker();
