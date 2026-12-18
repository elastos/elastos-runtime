// Creator owns the editable form. Home keeps it with the signed-in person's
// Library. The source bytes stay in Library and never enter the draft record.
const API = "/api/apps/creator/drafts";

export class DraftSourceError extends Error {}

export function draftFileName(name, id) {
  const dot = name.toLowerCase().endsWith(".tar.gz") ? name.length - ".tar.gz".length : name.lastIndexOf(".");
  const suffix = dot > 0 ? name.slice(dot) : "";
  const stem = dot > 0 ? name.slice(0, dot) : name;
  const candidate = `${stem} (${id})${suffix}`;
  return new TextEncoder().encode(candidate).length <= 255 ? candidate : id + suffix;
}

export function draftToken(token) {
  return token ? `${token.address.toLowerCase()}:${token.decimals}` : "";
}

async function request(token, body, fetcher) {
  const response = await fetcher(API, {
    method: body ? "PUT" : "GET",
    headers: { "x-elastos-home-token": token, "content-type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
    cache: "no-store",
  });
  if (response.status === 409) {
    throw new Error("The saved draft changed. Reopen Drafts to review the latest copy.");
  }
  if (response.status === 413) {
    throw new Error("Draft storage is full. Use a smaller cover or discard an older draft.");
  }
  if (!response.ok) throw new Error("Home could not access your drafts. Try again.");
  return response.json();
}

export async function readDrafts(token, fetcher = fetch) {
  const result = await request(token, null, fetcher);
  if (result.schema !== "elastos.creator.drafts/v1" || !Array.isArray(result.drafts)) {
    throw new Error("Home could not read your drafts.");
  }
  return result.drafts;
}

export async function writeDraft(token, { id, revision }, draft, fetcher = fetch) {
  const result = await request(token, { id, if_revision: revision, draft }, fetcher);
  if (!Number.isSafeInteger(result.revision) || result.revision < 1) {
    throw new Error("Home did not confirm the draft change. Check Drafts before trying again.");
  }
  return result.revision;
}

export function createDrafts({ token, capture, restore, refresh, onSave = null }) {
  const save = document.querySelector("#save-draft-button");
  const browse = document.querySelector("#drafts-button");
  const dialog = document.querySelector("#drafts-dialog");
  const rows = document.querySelector("#draft-list");
  const message = document.querySelector("#draft-status");
  const feedback = document.querySelector("#draft-dialog-status");
  const close = document.querySelector("#drafts-close");
  let active = null;
  let busy = false;

  function status(text, failed = false) {
    const target = dialog.open ? feedback : message;
    target.classList.toggle("err", failed);
    target.textContent = text;
  }

  async function run(action) {
    if (busy) return;
    busy = true;
    refresh();
    rows.inert = true;
    close.disabled = true;
    try {
      await action();
    } catch (error) {
      status(error.message || "Home could not complete this draft change. Try again.", true);
    } finally {
      busy = false;
      rows.inert = false;
      close.disabled = false;
      refresh();
    }
  }

  function render(entries) {
    rows.replaceChildren();
    status(entries.length ? "Discarding a draft keeps the file in your Library." : "You have no saved drafts.");
    for (const entry of entries) {
      const { fields, source } = entry.draft;
      const item = document.createElement("li");
      const title = document.createElement("strong");
      title.textContent = fields.title?.trim() || source.name;
      const name = document.createElement("p");
      name.className = "hint";
      name.textContent = source.name;
      const actions = document.createElement("div");
      actions.className = "success-actions";
      const open = document.createElement("button");
      open.className = "btn";
      open.type = "button";
      open.dataset.action = "open-draft";
      open.textContent = "Open";
      const recover = document.createElement("button");
      recover.className = "btn";
      recover.type = "button";
      recover.dataset.action = "recover-draft";
      recover.textContent = "Recover details";
      recover.hidden = true;
      recover.addEventListener("click", () => run(async () => {
        const warning = await restore(entry.draft, { detailsOnly: true });
        active = null;
        dialog.close();
        const next = "Details recovered. Choose a file to save a new draft. The original draft is unchanged.";
        status(warning ? `${next} ${warning}` : next, Boolean(warning));
      }));
      open.addEventListener("click", () => run(async () => {
        status("Checking the Library file…");
        recover.hidden = true;
        let warning;
        try {
          warning = await restore(entry.draft);
        } catch (error) {
          if (!(error instanceof DraftSourceError)) throw error;
          recover.hidden = false;
          status(`${error.message} Choose Recover details to copy the form without its file or preview.`, true);
          return;
        }
        active = entry;
        dialog.close();
        status(warning || "Draft opened. Review the terms before publishing.", Boolean(warning));
      }));
      const remove = document.createElement("button");
      remove.className = "btn btn-secondary";
      remove.type = "button";
      remove.dataset.action = "delete-draft";
      remove.textContent = "Discard";
      remove.addEventListener("click", () => {
        if (!remove.dataset.confirm) {
          remove.dataset.confirm = "true";
          remove.textContent = "Confirm discard";
          return;
        }
        void run(async () => {
          await writeDraft(token(), entry, null);
          if (active?.id === entry.id) {
            active = null;
            message.textContent = "Draft discarded. The file is still in your Library.";
          }
          render(entries.filter((item) => item.id !== entry.id));
        });
      });
      actions.append(open, recover, remove);
      item.append(title, name, actions);
      rows.append(item);
    }
  }

  dialog.addEventListener("cancel", (event) => { if (busy) event.preventDefault(); });
  close.addEventListener("click", () => dialog.close());
  browse.addEventListener("click", () => run(async () => {
    rows.replaceChildren();
    dialog.showModal();
    status("Loading drafts…");
    render(await readDrafts(token()));
  }));
  save.addEventListener("click", () => run(async () => {
    status("Saving to your Library…");
    const record = active || { id: crypto.randomUUID().replaceAll("-", ""), revision: 0 };
    const draft = await capture(record.id);
    const revision = await writeDraft(token(), record, draft);
    active = { id: record.id, revision, draft };
    onSave?.(active);
    status("Draft saved. Open Drafts to continue later.");
  }));

  return {
    get busy() { return busy; },
    snapshot() {
      return active ? { id: active.id, revision: active.revision, uri: active.draft.source.uri } : null;
    },
    update({ blocked, ready, listed }) {
      browse.disabled = blocked || busy;
      save.disabled = blocked || busy || !ready || listed;
      save.textContent = active ? "Update draft" : "Save draft";
    },
    detach() {
      active = null;
      message.textContent = "";
    },
    async checkCurrent() {
      if (!active) return;
      const entries = await readDrafts(token());
      if (!entries.some(({ id, revision }) => id === active.id && revision === active.revision)) {
        throw new Error("The saved draft changed. Open Drafts to review it before publishing.");
      }
    },
    async published(uri, expected = undefined) {
      if (!active || active.draft.source.uri !== uri) return;
      if (expected !== undefined) {
        if (!expected || active.id !== expected.id || active.revision !== expected.revision) {
          return;
        }
      }
      const completed = active;
      active = null;
      try {
        await writeDraft(token(), completed, null);
        message.textContent = "";
      } catch {
        status("Published. Check Drafts for a saved copy before discarding it.", true);
      }
    },
  };
}
