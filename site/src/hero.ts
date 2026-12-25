/** The tear-off book on the home page. Notes here are real proofs, made in the visitor's browser. */

import { type EngineState, enroll, mint, type Note, toHex } from "./engine";
import { registerWorker } from "./offline";
import { rosette, serial } from "./note-art";

const BOOK = 12;
const $ = <T extends Element>(selector: string) => document.querySelector<T>(selector)!;

const book = $<HTMLElement>("#book");
const tear = $<HTMLButtonElement>("#tear");
const spend = $<HTMLButtonElement>("#spend");
const status = $<HTMLElement>("#book-status");
const count = $<HTMLElement>("#book-count");
const slot = $<HTMLElement>("#torn");

let state: EngineState | undefined;
let current: Note | undefined;
let used = false;

function draw(target: Element, fingerprint: string) {
  const svg = target.querySelector("svg")!;
  svg.replaceChildren(
    ...rosette(fingerprint).map((d) => {
      const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
      path.setAttribute("d", d);
      return path;
    }),
  );
}

async function tearOff() {
  tear.disabled = spend.disabled = true;
  status.textContent = state ? "Making a proof on your device." : "Loading the note engine, about 500 KB.";
  try {
    if (!state) ({ state } = await enroll(BOOK));
    const random = () => toHex(crypto.getRandomValues(new Uint8Array(32)));
    current = await mint({
      state,
      credentials: { batch_id: "home-page", delegation_vc_hex: "", batch_manifest_vc_hex: "" },
      audience: "home-page",
      nonce: random(),
      bindingHex: random(),
    });
    state = current.state;
    used = false;
    const left = BOOK - current.number;
    draw(slot, current.fingerprint);
    $("#torn-number").textContent = `No. ${current.number}`;
    $("#torn-serial").textContent = serial(current.fingerprint);
    slot.removeAttribute("data-used");
    slot.hidden = false;
    slot.classList.remove("tearing");
    void slot.offsetWidth; // restart the tear animation
    slot.classList.add("tearing");
    count.textContent = `${left} left`;
    status.textContent = `Your device made this proof in ${Math.round(current.milliseconds)} ms, without revealing the secret behind it.`;
    spend.textContent = "Use this note";
    spend.disabled = false;
    tear.disabled = left === 0;
    tear.textContent = left === 0 ? "Book finished" : "Tear off another";
  } catch {
    status.textContent = "Your browser could not run the note engine. The rest of the site works without it.";
  }
}

function useNote() {
  if (!current) return;
  if (!used) {
    used = true;
    slot.dataset.used = "once";
    spend.textContent = "Use it again";
    status.textContent = "Accepted. Now try the same note a second time.";
  } else {
    slot.dataset.used = "refused";
    spend.disabled = true;
    status.textContent =
      "Refused. A note works once. Here the page keeps the list of used notes; in the app, the server does.";
  }
}

draw(book, "5f1c93a7e20b44d8916e3c7af2580b6dc4193e8a70f5d2b6418c9e07a35bd1f2");
tear.addEventListener("click", tearOff);
spend.addEventListener("click", useNote);
tear.disabled = false;

registerWorker();
