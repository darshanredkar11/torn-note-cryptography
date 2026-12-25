/** Converts between the server's JSON and the browser's passkey calls. */

const decode = (text: string): ArrayBuffer => {
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0)).buffer;
};

const encode = (buffer: ArrayBuffer): string =>
  btoa(String.fromCharCode(...new Uint8Array(buffer)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");

interface JsonCredential {
  id: string;
  type: "public-key";
  transports?: AuthenticatorTransport[];
}
// biome-ignore lint: the server sends standard WebAuthn JSON
export type ServerOptions = { publicKey: any };

const descriptors = (list?: JsonCredential[]) => list?.map((c) => ({ ...c, id: decode(c.id) }));

export const passkeysSupported = () => typeof PublicKeyCredential !== "undefined" && window.isSecureContext;

/** Thrown when the person closes the passkey sheet or it times out. */
export class PasskeyCancelled extends Error {}

async function ask<T>(work: Promise<Credential | null>, read: (c: PublicKeyCredential) => T): Promise<T> {
  let credential: Credential | null;
  try {
    credential = await work;
  } catch (e) {
    const name = (e as DOMException).name;
    if (name === "InvalidStateError") throw new Error("This device already has a passkey for your account.");
    if (name === "NotAllowedError" || name === "AbortError")
      throw new PasskeyCancelled("The passkey request was closed. Try again when you're ready.");
    throw new Error("This browser could not use a passkey here.");
  }
  if (!credential) throw new PasskeyCancelled("No passkey was chosen. Try again.");
  return read(credential as PublicKeyCredential);
}

export function createPasskey({ publicKey }: ServerOptions) {
  const options = {
    ...publicKey,
    challenge: decode(publicKey.challenge),
    user: { ...publicKey.user, id: decode(publicKey.user.id) },
    excludeCredentials: descriptors(publicKey.excludeCredentials),
  };
  return ask(navigator.credentials.create({ publicKey: options }), (c) => {
    const response = c.response as AuthenticatorAttestationResponse;
    return {
      id: c.id,
      rawId: encode(c.rawId),
      type: c.type,
      extensions: {},
      response: {
        attestationObject: encode(response.attestationObject),
        clientDataJSON: encode(response.clientDataJSON),
        transports: response.getTransports?.() ?? [],
      },
    };
  });
}

export interface Assertion {
  credential: unknown;
  authenticatorData: ArrayBuffer;
  clientDataJSON: ArrayBuffer;
}

export function usePasskey({ publicKey }: ServerOptions): Promise<Assertion> {
  const options = {
    ...publicKey,
    challenge: decode(publicKey.challenge),
    allowCredentials: descriptors(publicKey.allowCredentials) ?? [],
  };
  return ask(navigator.credentials.get({ publicKey: options }), (c) => {
    const r = c.response as AuthenticatorAssertionResponse;
    return {
      authenticatorData: r.authenticatorData,
      clientDataJSON: r.clientDataJSON,
      credential: {
        id: c.id,
        rawId: encode(c.rawId),
        type: c.type,
        extensions: {},
        response: {
          authenticatorData: encode(r.authenticatorData),
          clientDataJSON: encode(r.clientDataJSON),
          signature: encode(r.signature),
          userHandle: r.userHandle ? encode(r.userHandle) : null,
        },
      },
    };
  });
}
