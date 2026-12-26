/**
 * The protocol as a scroll story. The picture stays in place and is drawn from one number: how far
 * the reader has scrolled, counted in chapters. Scrolling back plays it backwards.
 */

import { rosette } from "./note-art";

interface Pose {
  x: number;
  y: number;
  /** Size, turn in degrees, and opacity. */
  s: number;
  r: number;
  o: number;
}
/** From chapter `from` to chapter `to`, move to `pose`. Later moves win. */
type Move = [from: number, to: number, pose: Partial<Pose>];

const actors: { el: SVGElement; start: Pose; moves: Move[] }[] = [];
const NS = "http://www.w3.org/2000/svg";

function el(parent: Element, tag: string, attributes: Record<string, string | number> = {}, text?: string) {
  const node = document.createElementNS(NS, tag) as SVGElement;
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, String(value));
  if (text) node.textContent = text;
  parent.append(node);
  return node;
}

function actor(parent: Element, start: Partial<Pose>, moves: Move[], className = "") {
  const group = el(parent, "g", { class: className });
  actors.push({ el: group, start: { x: 0, y: 0, s: 1, r: 0, o: 1, ...start }, moves });
  return group;
}

const ease = (t: number) => (t <= 0 ? 0 : t >= 1 ? 1 : t * t * (3 - 2 * t));

function draw(at: number) {
  for (const { el, start, moves } of actors) {
    const now = { ...start };
    for (const [from, to, pose] of moves) {
      const t = ease((at - from) / (to - from));
      if (t > 0) for (const key of Object.keys(pose) as (keyof Pose)[]) now[key] += (pose[key]! - now[key]) * t;
    }
    el.setAttribute("transform", `translate(${now.x.toFixed(1)} ${now.y.toFixed(1)}) rotate(${now.r.toFixed(1)}) scale(${now.s.toFixed(3)})`);
    el.setAttribute("opacity", now.o.toFixed(2));
  }
}

// Pieces

const W = 58;
const H = 92;
const STRIPS = 5;
/** The torn edge, from top to bottom, as [how far it sticks out, height]. Both halves share it. */
const EDGE = Array.from({ length: 13 }, (_, i) => [i % 2 ? -4 : 4, -H / 2 + (i * H) / 12]);
const outline = (side: "a" | "b") => {
  const outer = side === "a" ? -W : W;
  return `M${outer} ${-H / 2}${EDGE.map(([x, y]) => `L${x} ${y}`).join("")}L${outer} ${H / 2}Z`;
};

/** Half a note, its torn edge at x = 0. */
function half(parent: Element, side: "a" | "b") {
  el(parent, "path", { d: outline(side), class: "sheet" });
  el(parent, "use", { href: "#story-rosette", class: "line", "clip-path": `url(#story-${side})` });
}

/** A server half that can be destroyed: strips that fall apart between two moments. */
function shreddable(parent: Element, from: number, to: number) {
  for (let i = 0; i < STRIPS; i++) {
    const lean = i - (STRIPS - 1) / 2;
    const delay = (i % 3) * 0.03;
    const strip = actor(parent, {}, [
      [from + delay, to, { x: lean * 13, y: 100 + ((i * 37) % 40), r: lean * 24 }],
      [from + (to - from) * 0.55, to, { o: 0 }],
    ]);
    half(el(strip, "g", { "clip-path": `url(#story-strip-${i})` }), "b");
  }
}

function card(parent: Element, text: string, className: string, width: number) {
  el(parent, "rect", { x: -width / 2, y: -17, width, height: 34, rx: 3, class: "sheet edge" });
  el(parent, "text", { y: 6, class: `words ${className}` }, text);
}

function person(parent: Element) {
  el(parent, "path", { d: "M-74 118C-74 48-40 34 0 34S74 48 74 118Z", class: "thief" });
  el(parent, "circle", { cy: -4, r: 31, class: "thief" });
  el(parent, "path", { d: "M-32 -14H32V4H-32Z", class: "mask" });
  el(parent, "circle", { cx: -11, cy: -5, r: 4, class: "eye" });
  el(parent, "circle", { cx: 11, cy: -5, r: 4, class: "eye" });
}

const LEFT = 88;
const RIGHT = 312;
const FLOOR = 262;
const SLOTS = [-62, -20, 22, 64];
const SMALL = 0.38;
const MEET = 112;

function build(svg: SVGSVGElement) {
  const defs = el(svg, "defs");
  const art = el(defs, "g", { id: "story-rosette", transform: "scale(0.4)" });
  const lines = rosette("5f1c93a7e20b44d8916e3c7af2580b6dc4193e8a70f5d2b6418c9e07a35bd1f2");
  for (const d of lines.filter((_, i) => i % 2 === 0)) el(art, "path", { d });
  for (const side of ["a", "b"] as const) el(el(defs, "clipPath", { id: `story-${side}` }), "path", { d: outline(side) });
  for (let i = 0; i < STRIPS; i++) {
    const width = (W + 6) / STRIPS;
    el(el(defs, "clipPath", { id: `story-strip-${i}` }), "rect", { x: -5 + i * width, y: -H, width: width + 0.3, height: H * 2 });
  }

  // 5 to 7: someone takes the phone.
  person(actor(svg, { x: 200, y: 318, s: 0.8, o: 0 }, [
    [0.12, 0.25, { o: 1 }],
    [0.85, 1, { o: 0 }],
    [1, 1.1, { x: LEFT, y: 156, s: 1 }],
    [5, 5.22, { o: 1 }],
  ]));

  // The server, and its halves.
  const server = actor(svg, { x: RIGHT, y: FLOOR }, []);
  el(server, "rect", { x: -48, y: -92, width: 96, height: 184, rx: 4, class: "box" });
  for (const y of SLOTS) el(server, "path", { d: `M-34 ${y + 19}H34`, class: "slot" });
  el(server, "text", { y: 116, class: "words" }, "The server");

  // The phone, and its halves.
  const phone = actor(svg, { x: LEFT, y: FLOOR }, [[5.08, 5.35, { y: FLOOR + 26, r: -5 }]]);
  el(phone, "rect", { x: -48, y: -92, width: 96, height: 184, rx: 15, class: "box" });
  el(phone, "path", { d: "M-12 -82H12", class: "slot" });
  el(actor(phone, {}, [[5.1, 5.25, { o: 0 }]]), "text", { y: 116, class: "words" }, "Your phone");

  // 1: each side makes its own halves. 4: a new day replaces them. 6: the server's are destroyed.
  for (const [i, y] of SLOTS.entries()) {
    const arrive = 1.02 + i * 0.03;
    const fresh = 4.22 + i * 0.05;
    const old: Move[] = [
      [arrive, arrive + 0.12, { o: 1 }],
      // The first one is the note this story follows; it is drawn on its own from here on.
      ...(i === 0 ? ([[1.18, 1.19, { o: 0 }]] as Move[]) : []),
      [4.05, 4.25, { o: 0, y: y + 14 }],
    ];
    half(actor(phone, { x: 11, y, s: SMALL, o: 0 }, old), "a");
    half(actor(server, { x: -11, y, s: SMALL, o: 0 }, old), "b");
    // 7: the thief spends the first one.
    const used: Move[] = i === 0 ? [[7.03, 7.04, { o: 0 }]] : [];
    half(actor(phone, { x: 11, y: y - 16, s: SMALL, o: 0 }, [[fresh, fresh + 0.15, { o: 1, y }], ...used]), "a");
    shreddable(actor(server, { x: -11, y: y - 16, s: SMALL, o: 0 }, [[fresh, fresh + 0.15, { o: 1, y }]]), 6.25 + i * 0.07, 6.53 + i * 0.07);
  }

  // The note this story follows.
  const home = { y: FLOOR + SLOTS[0]!, s: SMALL };
  const atPhone = { x: LEFT + 11, ...home };
  const atServer = { x: RIGHT - 11, ...home };
  const together = { x: 200, y: MEET, s: 1.15 };
  const travel = (back: typeof atPhone): Move[] => [
    [1.18, 1.19, { o: 1 }],
    [1.2, 1.45, together],
    [1.68, 1.92, back],
    [2.12, 2.35, together],
  ];
  half(actor(svg, { ...atPhone, o: 0 }, [...travel(atPhone), [3.8, 3.98, { y: MEET + 60, r: -14, o: 0 }]]), "a");
  shreddable(actor(svg, { ...atServer, o: 0 }, travel(atServer)), 3.2, 3.48);

  // 2: the passkey is the third key.
  const key = actor(svg, { x: LEFT, y: FLOOR, s: 0.5, o: 0 }, [
    [2.05, 2.12, { o: 1 }],
    [2.12, 2.35, { x: 200, y: 212, s: 1 }],
    [2.85, 3, { o: 0 }],
  ]);
  el(key, "circle", { r: 27, class: "sheet edge" });
  for (const r of [6, 12, 18]) el(key, "path", { d: `M${-r} 9V0A${r} ${r} 0 0 1 ${r} 0V9`, class: "print" });
  el(key, "text", { y: 47, class: "words" }, "Your passkey");
  card(actor(svg, { x: 200, y: 26, o: 0 }, [[2.02, 2.15, { o: 1 }], [2.85, 3, { o: 0 }]]), "25.00 to Corner Cafe", "", 178);

  const stamp = (text: string, className: string, from: number, to: number) => {
    const group = actor(svg, { x: 200, y: MEET, s: 1.7, r: -7, o: 0 }, [[from, from + 0.07, { s: 1, o: 1 }], [to, to + 0.1, { o: 0 }]]);
    el(group, "rect", { x: -78, y: -20, width: 156, height: 40, class: `stamp ${className}` });
    el(group, "text", { y: 9, class: `stamped ${className}` }, text);
  };
  stamp("Approved", "good", 2.42, 2.95);
  stamp("Refused", "bad", 3.6, 3.84);

  // 0: a password, copied.
  const secret = (moves: Move[]) => {
    const chip = actor(svg, { x: LEFT, y: FLOOR, o: 0 }, moves);
    card(chip, "password", "", 92);
  };
  secret([[0, 0.05, { o: 1 }], [0.1, 0.28, { x: RIGHT }], [0.85, 1, { o: 0 }]]);
  secret([[0.16, 0.18, { x: 200, o: 1 }], [0.18, 0.32, { y: 398 }], [0.36, 0.55, { x: RIGHT, y: FLOOR + 40 }], [0.85, 1, { o: 0 }]]);

  // 4: one day to the next.
  const day = (text: string, moves: Move[]) => card(actor(svg, { x: 200, y: MEET - 20, o: 0 }, moves), text, "", 84);
  day("Day 1", [[3.95, 4.03, { o: 1 }], [4.1, 4.18, { y: MEET - 45, o: 0 }]]);
  day("Day 2", [[4.2, 4.3, { o: 1 }], [4.88, 5, { o: 0 }]]);

  // 5 on: you, at another computer.
  const laptop = actor(svg, { x: 206, y: 62, o: 0 }, [[5.3, 5.42, { o: 1 }]]);
  el(laptop, "rect", { x: -70, y: -42, width: 140, height: 80, rx: 5, class: "box" });
  el(laptop, "path", { d: "M-86 44H86", class: "base" });
  const screen = (text: string, className: string, moves: Move[]) =>
    el(actor(laptop, { o: 0 }, moves), "text", { y: 4, class: `words ${className}` }, text);
  screen("You", "", [[5.3, 5.4, { o: 1 }], [5.92, 6, { o: 0 }]]);
  screen("Report stolen", "bad", [[5.95, 6.03, { o: 1 }], [7.35, 7.42, { o: 0 }]]);
  screen("Blocked: 900.00", "bad", [[7.42, 7.5, { o: 1 }]]);
  const report = actor(svg, { x: 226, y: 76, s: 0.6, o: 0 }, [
    [6.08, 6.1, { o: 1 }],
    [6.1, 6.25, { x: RIGHT, y: FLOOR - 70 }],
    [6.25, 6.28, { o: 0 }],
  ]);
  el(report, "circle", { r: 11, class: "signal" });

  // 7: half a note goes to the server, and there is nothing to join it to.
  half(actor(svg, { x: LEFT + 11, y: FLOOR - 36, s: SMALL, o: 0 }, [
    [7.03, 7.04, { o: 1 }],
    [7.05, 7.25, { x: 206, y: 222, s: 0.8 }],
    [7.3, 7.42, { o: 0, y: 250 }],
  ]), "a");
  card(actor(svg, { x: LEFT + 6, y: 424, s: 0.8, o: 0 }, [[7.35, 7.45, { o: 1, s: 1 }]]), "Approved: 900.00", "good", 156);
}

const story = document.querySelector<HTMLElement>("#story");
const stage = story?.querySelector<SVGSVGElement>("svg");
const still = matchMedia("(prefers-reduced-motion: reduce)");

export function startStory() {
  if (!story || !stage) return;
  build(stage);
  story.classList.add("live");
  const chapters = [...story.querySelectorAll<HTMLElement>("li")];
  let shown = -1;
  let running = false;

  /** How many chapters have passed the reading line, which sits in the text area. */
  const position = () => {
    const picture = stage.parentElement!.getBoundingClientRect();
    const beside = picture.width < story.clientWidth * 0.8;
    const line = beside ? innerHeight / 2 : picture.bottom + (innerHeight - picture.bottom) * 0.45;
    return chapters.reduce((sum, chapter) => {
      const box = chapter.getBoundingClientRect();
      return sum + Math.min(1, Math.max(0, (line - box.top) / box.height));
    }, 0);
  };

  const frame = () => {
    const at = position();
    // Without motion, show each chapter as it ends up.
    const target = still.matches ? Math.min(chapters.length - 1, Math.floor(at)) + 0.7 : at;
    const near = Math.abs(target - shown) < 0.002;
    shown = near || still.matches || shown < 0 ? target : shown + (target - shown) * 0.2;
    draw(shown);
    story.dataset.at = shown.toFixed(2);
    running = !near && !still.matches;
    if (running) requestAnimationFrame(frame);
  };
  const wake = () => {
    if (running) return;
    running = true;
    requestAnimationFrame(frame);
  };
  addEventListener("scroll", wake, { passive: true });
  addEventListener("resize", wake);
  still.addEventListener("change", wake);
  wake();
}
