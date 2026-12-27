// auth-base: signs in with a passkey, and adds one (since 0.22.0, SPEC 19).
//
// A form[data-ab-passkey] arrives hidden and is revealed where the browser has passkeys. Its
// submit asks the server for a challenge with the form's own fields, its CSRF token among
// them, then asks the person, and then posts the form as any other, with what the browser
// answered added to it. A person who cancels stays on the page, with a line that says so.
//
// Everything listens on document: a page htmx swaps in does not run the head's scripts again.
{
  const url = { alphabet: "base64url", omitPadding: true };
  const bytes = (text) => Uint8Array.fromBase64(text, url);
  const text = (buffer) => new Uint8Array(buffer).toBase64(url);
  const supported = window.PublicKeyCredential && navigator.credentials && Uint8Array.fromBase64;
  const algorithms = [-7, -257]; // what the server verifies: ES256 and RS256

  const reveal = () => {
    if (supported) document.querySelectorAll("form[data-ab-passkey]").forEach((form) => { form.hidden = false; });
  };

  const create = async (data, challenge) => {
    const { id, response } = await navigator.credentials.create({ publicKey: {
      challenge,
      rp: { id: data.rpId, name: data.name },
      user: { id: bytes(data.userHandle), name: data.userName, displayName: data.userName },
      pubKeyCredParams: algorithms.map((alg) => ({ type: "public-key", alg })),
      authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
      excludeCredentials: data.exclude.split(" ").filter(Boolean).map((id) => ({ type: "public-key", id: bytes(id) })),
    } });
    return {
      "credential-id": id,
      "client-data": text(response.clientDataJSON),
      "authenticator-data": text(response.getAuthenticatorData()),
      "public-key": text(response.getPublicKey()),
      "algorithm": response.getPublicKeyAlgorithm(),
    };
  };

  const get = async (data, challenge) => {
    const { id, response } = await navigator.credentials.get({ publicKey: {
      challenge, rpId: data.rpId, userVerification: "required",
    } });
    return {
      "credential-id": id,
      "client-data": text(response.clientDataJSON),
      "authenticator-data": text(response.authenticatorData),
      "signature": text(response.signature),
      "user-handle": text(response.userHandle),
    };
  };

  // One line at a time: what an earlier act left on the page says nothing of this one.
  const show = (form, name) => {
    (form.closest(".ab") || form).querySelectorAll(".ab-notice").forEach((line) => { line.hidden = true; });
    const line = name && form.querySelector("." + name);
    if (line) line.hidden = false;
  };

  const run = async (form) => {
    show(form, null);
    // What an attempt before this one left, when the page came back from the browser's cache.
    form.querySelectorAll("[data-ab-answer]").forEach((input) => input.remove());
    const reply = await fetch(form.dataset.challenge, {
      method: "POST", body: new URLSearchParams(new FormData(form)), signal: AbortSignal.timeout(15000),
    });
    if (reply.status === 429) return show(form, "ab-passkey-limited");
    const challenge = reply.ok ? await reply.text() : "";
    // The session ended, or is no longer recent enough: the page as it is now says so, and
    // offers to sign in again.
    if (reply.status === 403) return location.assign(location.pathname);
    if (!/^[\w-]{43}$/.test(challenge)) return show(form, "ab-passkey-failed");
    const answer = await (form.dataset.abPasskey === "create" ? create : get)(form.dataset, bytes(challenge));
    for (const [name, value] of Object.entries({ challenge, ...answer })) {
      const input = Object.assign(document.createElement("input"), { type: "hidden", name, value });
      input.dataset.abAnswer = "";
      form.append(input);
    }
    form.submit();
    return true;
  };

  document.addEventListener("submit", async (event) => {
    const form = event.target;
    if (!form.matches("form[data-ab-passkey]")) return;
    event.preventDefault();
    const button = form.querySelector("button");
    if (button.disabled) return;
    button.disabled = true;
    // Cancelled, timed out, or a device that already holds one: the browser says which to
    // the person, and nothing here can tell them apart for sure.
    let leaving = false;
    try { leaving = await run(form); } catch { show(form, "ab-passkey-failed"); }
    button.disabled = leaving === true;
  });

  // The page as it was left, from the browser's cache, with its button still disabled.
  window.addEventListener("pageshow", (event) => {
    if (event.persisted) document.querySelectorAll("form[data-ab-passkey] button").forEach((button) => { button.disabled = false; });
  });

  document.addEventListener("htmx:after:swap", reveal);
  reveal();
}
