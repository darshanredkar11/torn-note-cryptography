/** Offers to put the app on the home screen, in whichever way this browser allows. */

import { useEffect, useState } from "preact/hooks";
import { Button } from "./ui";

interface InstallPrompt extends Event {
  prompt(): Promise<{ outcome: "accepted" | "dismissed" }>;
}

// Chrome can fire this before the first screen is drawn, and fires it only once.
let ready: InstallPrompt | undefined;
const changed = new EventTarget();
const set = (event?: InstallPrompt) => {
  ready = event;
  changed.dispatchEvent(new Event("change"));
};
addEventListener("beforeinstallprompt", (event) => {
  event.preventDefault();
  set(event as InstallPrompt);
});
addEventListener("appinstalled", () => set());

const installed = () => matchMedia("(display-mode: standalone)").matches;
const framed = window.top !== window.self;
const apple = /iPhone|iPad/.test(navigator.userAgent) || (/Macintosh/.test(navigator.userAgent) && navigator.maxTouchPoints > 1);

export function Install() {
  const [event, setEvent] = useState(ready);
  useEffect(() => {
    const update = () => setEvent(ready);
    changed.addEventListener("change", update);
    update(); // It may have come between the first render and now.
    return () => changed.removeEventListener("change", update);
  }, []);
  if (installed() || framed || (!event && !apple)) return null;
  return (
    <section class="install">
      <h2>Keep it on your phone</h2>
      {event ? (
        <Button
          kind="quiet"
          onClick={() => {
            event.prompt();
            set();
          }}
        >
          Install app
        </Button>
      ) : (
        <p>In Safari, tap Share, then Add to Home Screen.</p>
      )}
    </section>
  );
}
