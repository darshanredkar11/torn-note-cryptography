/** Turns on offline support where the browser allows it. */
export function registerWorker() {
  navigator.serviceWorker?.register("sw.js").catch(() => {});
}
