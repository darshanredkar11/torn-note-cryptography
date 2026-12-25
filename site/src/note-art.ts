/** Draws the engraved rosette on a note. Every line comes from the note's own fingerprint. */

const TURN = Math.PI * 2;
const STEPS = 360;

export function rosette(fingerprint: string): string[] {
  const byte = (i: number) => Number.parseInt(fingerprint.slice((i * 2) % 64, ((i * 2) % 64) + 2), 16) || 0;
  const petals = 5 + (byte(0) % 9);
  const weave = 2 + (byte(1) % 5);
  const depth = 0.16 + (byte(2) / 255) * 0.2;
  const phase = (byte(3) / 255) * TURN;
  return Array.from({ length: 14 }, (_, ring) => {
    const scale = ring < 9 ? 100 : 46; // a wide band, then a smaller one inside it
    const lean = (ring / 9) * (TURN / petals) + (byte(4 + ring) / 255) * 0.12;
    let path = "";
    for (let i = 0; i <= STEPS; i++) {
      const t = (i / STEPS) * TURN;
      const wave = Math.sin(petals * (t + lean) + phase) * depth + Math.sin(petals * weave * t - ring) * 0.045;
      const radius = scale * (0.7 + wave);
      path += `${i ? "L" : "M"}${(radius * Math.cos(t)).toFixed(1)} ${(radius * Math.sin(t)).toFixed(1)}`;
    }
    return `${path}Z`;
  });
}

/** Short serial printed on the note, taken from the start of its fingerprint. */
export const serial = (fingerprint: string) =>
  `${fingerprint.slice(0, 4)} ${fingerprint.slice(4, 8)} ${fingerprint.slice(8, 12)}`.toUpperCase();
