// One step in a test browser, over DevTools:  node browser_step.mjs <port> view|listing|upload|download <url> [file or folder]
const [port, step, url, path] = process.argv.slice(2);
const sleep = ms => new Promise(r => setTimeout(r, ms));
const tab = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find(t => t.type === "page");
const ws = new WebSocket(tab.webSocketDebuggerUrl);
await new Promise((ok, bad) => { ws.onopen = ok; ws.onerror = bad; });
let id = 0; const wait = new Map();
ws.onmessage = m => { const d = JSON.parse(m.data); if (wait.has(d.id)) { wait.get(d.id)(d); wait.delete(d.id); } };
const send = (method, params = {}) => new Promise((ok, bad) => {
  wait.set(++id, d => d.error ? bad(new Error(method + ": " + d.error.message)) : ok(d.result));
  ws.send(JSON.stringify({ id, method, params }));
});
const js = async e => (await send("Runtime.evaluate", { expression: e, userGesture: true, awaitPromise: true })).result.value;
if (step === "download") await send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: path });
await send("Page.navigate", { url });
await sleep(step === "upload" ? 2000 : 8000);
if (step === "upload") {
  const { root } = await send("DOM.getDocument");
  const { nodeId } = await send("DOM.querySelector", { nodeId: root.nodeId, selector: "input" });
  await send("DOM.setFileInputFiles", { nodeId, files: [path] });
  await sleep(3000);
  await js("document.querySelector('form').submit()");
  await sleep(4000);
}
console.log(JSON.stringify({ title: await js("document.title"), type: await js("document.contentType") }));
ws.close();
