import { wireUi } from "./app.js";
import { registerActions } from "./site-actions.js";

wireUi(); // the inspector works fully without the agent runtime or any LLM key

(async () => {
  const status = document.getElementById("agent-status");
  try {
    const { boot } = await import("../runtime/index.js");
    const base = new URL("../", import.meta.url).href;
    const rt = await boot("#agent-widget", { originUrl: base, sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", base).href });
    registerActions((def) => rt.actions.register(def));
    status.textContent = "Agent ready. Ask it to inspect a site; it proposes actions and you confirm them.";
  } catch (e) {
    status.textContent = `Agent runtime unavailable (${e.message}). The inspector panel still works on its own.`;
    console.warn(e);
  }
})();
