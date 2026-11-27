// Проверка окна Switchyard в headless Chrome поверх службы-имитации (см. main_other.go).
//
//   go build -o switchyard-dev .            служба-имитация для Linux и macOS
//   cd tests/ui && npm install
//   SINGBOX=/путь/к/sing-box node run.js    SINGBOX нужен для проверки конфигов и просмотра списков настоящим sing-box
//
// Снимки экрана складываются в tests/ui/shots.
const puppeteer = require("puppeteer-core");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const http = require("http");

const root = path.resolve(__dirname, "../..");
const devBin = process.env.SWITCHYARD_DEV || path.join(root, "switchyard-dev");
const chrome = process.env.CHROME || "/usr/bin/google-chrome";
const singbox = process.env.SINGBOX || "";
const shots = path.join(__dirname, "shots");
const data = fs.mkdtempSync(path.join(os.tmpdir(), "switchyard-ui-"));
fs.rmSync(shots, { recursive: true, force: true }); fs.mkdirSync(shots, { recursive: true });

function world(obj) {
  return new Promise((res, rej) => {
    const r = http.request({ host: "127.0.0.1", port: 17999, method: "POST" }, (x) => { x.resume(); x.on("end", res); });
    r.on("error", rej); r.end(JSON.stringify(obj));
  });
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failures = 0;
const sp = (...v) => v.join(" ");
function check(what, got, want) {
  const ok = String(got) === String(want);
  console.log((ok ? "  ok   " : "  FAIL ") + what + (ok ? "" : ` : got '${got}', want '${want}'`));
  if (!ok) failures++;
}

(async () => {
  const dev = spawn(devBin, ["-data", data, "-install", root, "-box", singbox]);
  const url = await new Promise((res) => dev.stdout.on("data", (d) => { const m = /http:\S+/.exec(String(d)); if (m) res(m[0]); }));
  dev.stderr.on("data", (d) => console.log("dev: " + d));
  const browser = await puppeteer.launch({ executablePath: chrome, headless: "new", args: ["--no-sandbox", "--disable-gpu"] });
  const page = await browser.newPage();
  const problems = [];
  page.on("console", (m) => { if ((m.type() === "error" || m.type() === "warning") && !m.text().includes("status of 400")) problems.push(m.text()); });
  page.on("pageerror", (e) => problems.push("pageerror: " + e.message));
  page.on("dialog", async (d) => { problems.push("dialog: " + d.message()); await d.accept(); });
  await page.setViewport({ width: 400, height: 680, deviceScaleFactor: 2 });
  const text = (sel) => page.$eval(sel, (n) => n.textContent.trim());
  const waitPhase = (p, ms = 15000) => page.waitForFunction((p) => document.getElementById("app").classList.contains("s-" + p), { timeout: ms }, p);
  const shot = (name) => page.screenshot({ path: `${shots}/${name}.png` });
  const nav = (v) => page.click(`.nav [data-view="${v}"]`);
  const rules = (id) => page.$$eval(`#${id} li:not(.builtin):not(.more) .what b`, (ns) => ns.map((n) => n.textContent));

  await page.goto(url, { waitUntil: "networkidle0" });
  check("token removed from the address bar", await page.evaluate(() => location.hash), "");
  await waitPhase("off");
  await sleep(500);
  check("title without config", await text("#stateText"), "Нет сервера");
  check("dial disabled without config", await page.$eval("#power", (b) => b.disabled), true);
  check("invitation to load a config", await text("#subText"), "Загрузить конфиг сервера");
  await shot("01-empty");

  // приглашение ведёт в раздел «Сервер»
  await page.click("#subText button");
  check("server view opened", await page.$eval("#v-server", (n) => !n.hidden), true);
  check("strip visible outside the main view", await page.$eval("#strip", (n) => !n.hidden), true);
  await shot("02-server-empty");

  // плохой конфиг текстом
  await page.click("#pasteToggle");
  await page.type("#pasteText", "vpn://AAAA");
  await page.click("#pasteLoad");
  await page.waitForSelector("#configMsg.bad");
  check("bad config message", (await text("#configMsg")).includes("vpn://"), true);
  await page.click("#pasteCancel");

  // хороший конфиг файлом
  const input = await page.$("#file");
  await input.uploadFile(path.join(root, "testdata", "sample.conf"));
  await page.waitForSelector("#configMsg.good");
  await page.waitForFunction(() => document.querySelector("#serverInfo .name"));
  check("conf name", await text("#serverInfo .name"), "sample.conf");
  check("server shown", await text("#serverInfo .meta"), "203.0.113.10:51820");
  await shot("03-server-loaded");

  await nav("main");
  await sleep(300);
  check("title with config", await text("#stateText"), "Отключено");
  check("dial enabled", await page.$eval("#power", (b) => b.disabled), false);
  await shot("04-off");

  // подключение: медленный брандмауэр, чтобы шаги были видны
  await world({ fwDelayMs: 1500, openRules: ["Какое-то правило стороннего антивируса"] });
  await page.click("#power");
  await sleep(120);
  check("knob turns at once", await page.$eval("#app", (n) => n.classList.contains("k-on")), true);
  await waitPhase("connecting");
  await page.waitForFunction(() => document.getElementById("app").dataset.step === "3", { timeout: 15000 });
  check("step text", (await text("#subText")).startsWith("Шаг 3 из 4."), true);
  await sleep(300);
  await shot("05-connecting");
  await waitPhase("on", 30000);
  await page.waitForFunction(() => document.getElementById("dirIp").textContent !== "");
  await sleep(700);
  check("title", await text("#stateText"), "Подключено");
  check("vpn ip on the map", await text("#vpnIp"), "198.51.100.7");
  check("direct ip on the map", await text("#dirIp"), "95.31.1.2");
  check("no step attribute when connected", await page.$eval("#app", (n) => n.dataset.step === undefined), true);
  check("open rules note visible", await page.$eval("#openRules", (n) => !n.hidden), true);
  await shot("06-on");
  await world({ fwDelayMs: 0, openRules: [] });

  // VPN пропал: строгий режим
  await world({ tunnelUp: false });
  await waitPhase("blocked", 20000);
  check("title", await text("#stateText"), "Интернет закрыт");
  await sleep(700);
  await shot("07-blocked");
  // мягкий режим: переключается в разделе Kill switch
  await nav("guard");
  check("no power toggle outside the main view", await page.$("#stripPower"), null);
  check("strip lamp follows the state", await page.$eval("#stripState", (n) => n.textContent), "Интернет закрыт");
  await page.click('input[name="mode"][value="soft"] + i');
  await waitPhase("reconnecting", 10000);
  await sleep(400);
  await shot("08-guard-soft");
  await nav("main");
  await sleep(600);
  await shot("09-reconnecting");

  // kill switch выключается во время обрыва: трафик уходит напрямую
  await nav("guard");
  await page.click("#ksToggle");
  await waitPhase("fallback", 20000);
  await page.waitForFunction(() => document.getElementById("ksToggle").getAttribute("aria-checked") === "false" && !document.getElementById("ksToggle").disabled);
  check("off note shown, modes dimmed", sp(await page.$eval("#ksOffNote", (n) => !n.hidden), await page.$eval("#ksModes", (n) => n.classList.contains("is-off"))), "true true");
  await sleep(300);
  await shot("09a-guard-off");
  await nav("main");
  await page.waitForFunction(() => document.getElementById("dirIp").textContent !== "");
  check("fallback title", await text("#stateText"), "VPN не отвечает");
  check("fallback says where the traffic goes", (await text("#subText")).includes("трафик идёт напрямую"), true);
  check("kill switch label on the map", await text("#ksLabel"), "KILL SWITCH ВЫКЛ");
  check("direct address shown in fallback", await text("#dirIp"), "95.31.1.2");
  await sleep(500);
  await shot("09b-fallback");
  // сервер вернулся: туннель возвращается сам
  await world({ tunnelUp: true });
  await waitPhase("on", 30000);
  check("connected without kill switch", (await text("#subText")).startsWith("Kill switch выключен."), true);
  // надпись на схеме ведёт в раздел; включаем обратно
  await page.click("#ksLabel");
  check("map label opens the kill switch page", await page.$eval("#v-guard", (n) => !n.hidden), true);
  await page.click("#ksToggle");
  await page.waitForFunction(() => document.getElementById("ksToggle").getAttribute("aria-checked") === "true" && !document.getElementById("ksToggle").disabled, { timeout: 20000 });
  await page.click('input[name="mode"][value="strict"] + i');
  await page.waitForFunction(() => document.querySelector('input[name="mode"][value="strict"]').checked);
  await sleep(300);
  await shot("09c-guard-on");

  // маршруты
  await nav("routes");
  await page.waitForSelector("#rulesVpn li.builtin");
  await sleep(300);
  await shot("10-routes");
  check("hint when empty", (await text("#addHint")).startsWith("Адрес сайта"), true);
  check("track buttons disabled when empty", await page.$eval("#adder .to-vpn", (b) => b.disabled), true);

  await page.type("#addInput", "https://Пример.рф/страница");
  check("hint: site", (await text("#addHint")).startsWith("Сайт пример.рф"), true);
  await page.click("#adder .to-vpn");
  await page.waitForFunction(() => Array.from(document.querySelectorAll("#rulesVpn .what b")).some((n) => n.textContent === "пример.рф"));
  check("input cleared", await page.$eval("#addInput", (i) => i.value), "");

  await page.type("#addInput", "cs2");
  check("hint: program", await text("#addHint"), "Программа cs2.exe, где бы она ни лежала.");
  await page.click("#adder .to-dir");
  await page.waitForFunction(() => Array.from(document.querySelectorAll("#rulesDir .what b")).some((n) => n.textContent === "cs2.exe"));
  await page.type("#addInput", "D:\\Games");
  check("hint: folder", await text("#addHint"), "Папка: всё, что запущено из неё.");
  await page.click("#adder .to-dir");
  await page.waitForFunction(() => Array.from(document.querySelectorAll("#rulesDir .what b")).some((n) => n.textContent === "D:\\Games\\"));
  check("direct rules begin with programs, newest first", (await rules("rulesDir")).slice(0, 2).join("|"), "D:\\Games\\|cs2.exe");
  check("rule file written", fs.readFileSync(path.join(data, "rules", "direct-apps.json"), "utf8").includes("cs2"), true);
  await page.type("#addInput", "пример.рф");
  check("hint knows an international name", await text("#addHint"), "Сайт пример.рф со всеми поддоменами. Сейчас идёт через VPN.");
  await page.$eval("#addInput", (i) => { i.value = ""; });
  await page.type("#addInput", "cs2.exe");
  check("hint tells where it goes now", await text("#addHint"), "Программа cs2.exe, где бы она ни лежала. Сейчас идёт напрямую.");
  await page.$eval("#addInput", (i) => { i.value = ""; i.dispatchEvent(new Event("input")); });
  await sleep(200);
  await shot("11-routes-added");

  // перевод правила на другой путь
  await page.evaluate(() => {
    const li = Array.from(document.querySelectorAll("#rulesDir li")).find((l) => l.textContent.includes("cs2.exe"));
    li.querySelector(".mv").click();
  });
  await page.waitForFunction(() => Array.from(document.querySelectorAll("#rulesVpn .what b")).some((n) => n.textContent === "cs2.exe"));
  check("moved out of the direct track", (await rules("rulesDir")).includes("cs2.exe"), false);
  check("vpn-apps file written", fs.readFileSync(path.join(data, "rules", "vpn-apps.json"), "utf8").includes("cs2"), true);
  check("direct-apps file cleaned", fs.readFileSync(path.join(data, "rules", "direct-apps.json"), "utf8").includes("cs2"), false);

  // длинный список свёрнут
  check("long list is folded", (await text("#rulesVpn li.more")).startsWith("Показать ещё"), true);
  check("new site is on top of the sites", (await rules("rulesVpn")).slice(0, 2).join("|"), "cs2.exe|пример.рф");
  await page.click("#rulesVpn li.more button");
  check("unfolded", await text("#rulesVpn li.more"), "Свернуть");
  await page.click("#rulesVpn li.more button");

  // ошибка ввода
  await page.type("#addInput", "bad|name");
  await page.click("#adder .to-dir");
  await page.waitForFunction(() => !document.getElementById("toast").hidden);
  check("bad entry reported", (await text("#toast")).includes("недопустимый символ"), true);
  await page.click("#toast");
  await page.$eval("#addInput", (i) => { i.value = ""; i.dispatchEvent(new Event("input")); });

  // запущенные программы
  await page.click("#pickRunning");
  await page.waitForSelector("#procs .pill");
  check("process list", (await page.$$eval("#procs .who b", (ns) => ns.map((n) => n.textContent))).join(","), "chrome.exe,cs2.exe,Discord.exe,steam.exe,Telegram.exe");
  check("current track marked", await page.evaluate(() => {
    const li = Array.from(document.querySelectorAll("#procs li")).find((l) => l.textContent.includes("cs2.exe"));
    return li.querySelector(".pill.vpn").classList.contains("cur") && !li.querySelector(".pill.dir").classList.contains("cur");
  }), true);
  await page.evaluate(() => {
    const li = Array.from(document.querySelectorAll("#procs li")).find((l) => l.textContent.includes("steam.exe"));
    li.querySelector(".pill.dir").click();
  });
  await page.waitForFunction(() => Array.from(document.querySelectorAll("#rulesDir .what b")).some((n) => n.textContent === "steam.exe"));
  await page.waitForFunction(() => Array.from(document.querySelectorAll("#procs li")).find((l) => l.textContent.includes("steam.exe")).querySelector(".pill.dir.cur"));
  await sleep(200);
  await shot("12-routes-running");
  await page.$eval("#v-routes", (n) => { n.scrollTop = n.scrollHeight; });
  await sleep(200);
  await shot("13-routes-bottom");
  // убрать правило
  await page.evaluate(() => {
    const li = Array.from(document.querySelectorAll("#rulesDir li")).find((l) => l.textContent.includes("steam.exe"));
    li.querySelector(".rm").click();
  });
  await page.waitForFunction(() => !Array.from(document.querySelectorAll("#rulesDir .what b")).some((n) => n.textContent === "steam.exe"));

  // обновление списков России
  await page.click("#geoUpdate");
  await page.waitForFunction(() => document.getElementById("toast").textContent.includes("обновлены") || document.getElementById("toast").textContent.includes("Не удалось"), { timeout: 20000 });
  console.log("  geo: " + (await text("#toast")));
  await page.click("#toast");

  // обратный порядок: «Всё остальное» переезжает на путь «Напрямую»
  check("rest row starts on the VPN track", await page.$eval("#restRow", (n) => n.closest("ul").id), "rulesVpn");
  await page.evaluate(() => {
    // перетаскивание мышью: те же события, что шлёт браузер
    const row = document.getElementById("restRow"), target = document.querySelector('.track[data-track="direct"]');
    const dt = new DataTransfer();
    row.dispatchEvent(new DragEvent("dragstart", { dataTransfer: dt, bubbles: true }));
    target.dispatchEvent(new DragEvent("dragover", { dataTransfer: dt, bubbles: true, cancelable: true }));
    window.__dropOk = target.classList.contains("drop-ok");
    target.dispatchEvent(new DragEvent("drop", { dataTransfer: dt, bubbles: true, cancelable: true }));
    row.dispatchEvent(new DragEvent("dragend", { dataTransfer: dt, bubbles: true }));
  });
  check("the other track offers itself as a drop target", await page.evaluate(() => window.__dropOk), true);
  await page.waitForFunction(() => document.getElementById("restRow") && document.getElementById("restRow").closest("ul").id === "rulesDir", { timeout: 20000 });
  await page.waitForFunction(() => !document.getElementById("splitToggle").disabled);
  check("order note follows", (await text("#orderNote")).includes("идёт напрямую"), true);
  check("Russia is marked as already direct", (await text("#rulesDir li.same small")).startsWith("и так идёт напрямую"), true);
  await page.click("#toast");
  await page.$eval("#v-routes", (n) => { n.scrollTop = n.scrollHeight; });
  await sleep(300);
  await shot("13a-routes-reverse");
  await nav("main");
  await sleep(400);
  check("map labels in reverse order", sp(await text("#vpnLabel"), "|", await text("#dirLabel")), "Через VPN: свои правила | Напрямую: всё остальное");
  await shot("13b-main-reverse");
  await nav("routes");
  await page.evaluate(() => document.querySelector("#restRow .mv").click());
  await page.waitForFunction(() => document.getElementById("restRow") && document.getElementById("restRow").closest("ul").id === "rulesVpn", { timeout: 20000 });
  await page.waitForFunction(() => !document.getElementById("splitToggle").disabled);
  await page.click("#toast");

  // раздельное туннелирование выключено
  await page.$eval("#v-routes", (n) => { n.scrollTop = 0; });
  await page.click("#splitToggle");
  await page.waitForFunction(() => document.getElementById("splitToggle").getAttribute("aria-checked") === "false" && !document.getElementById("splitToggle").disabled, { timeout: 20000 });
  check("rules are dimmed and out of reach", sp(await page.$eval("#routesBody", (n) => n.classList.contains("is-off")), await page.$eval("#routesBody", (n) => n.inert)), "true true");
  await sleep(300);
  await shot("13c-routes-off");
  await nav("main");
  await sleep(400);
  check("map: everything through the VPN", sp(await text("#vpnLabel"), "|", await text("#dirLabel"), "|", await text("#dirIp")), "Через VPN: весь трафик | Только домашняя сеть | ");
  await shot("13d-main-nosplit");
  await page.click("#dirLabel");
  check("map caption opens the routes", await page.$eval("#v-routes", (n) => !n.hidden), true);
  await page.click("#splitToggle");
  await page.waitForFunction(() => document.getElementById("splitToggle").getAttribute("aria-checked") === "true" && !document.getElementById("splitToggle").disabled, { timeout: 20000 });

  // сохранить правила и загрузить обратно
  await page.click("#exportBtn");
  await page.waitForFunction(() => !document.getElementById("exportBox").hidden && document.getElementById("exportText").value.includes('"kind": "routes"'));
  const saved = await page.$eval("#exportText", (t) => t.value);
  check("export holds the rules", sp(saved.includes("cs2.exe"), saved.includes('"rest": "vpn"')), "true true");
  await page.$eval("#v-routes", (n) => { n.scrollTop = n.scrollHeight; });
  await sleep(200);
  await shot("13e-routes-export");
  const changed = path.join(data, "sy-rules.json");
  fs.writeFileSync(changed, saved.replace("cs2.exe", "dota2.exe").replace('"rest": "vpn"', '"rest": "direct"'));
  const imp = await page.$("#importFile");
  await imp.uploadFile(changed);
  await page.waitForFunction(() => !document.getElementById("importAsk").hidden);
  check("import asks first and says how much", (await text("#importMsg")).includes("заменит все нынешние правила"), true);
  await sleep(200);
  await shot("13f-routes-import");
  await page.click("#importYes");
  await page.waitForFunction(() => Array.from(document.querySelectorAll("#rulesVpn .what b")).some((n) => n.textContent === "dota2.exe"), { timeout: 20000 });
  await page.waitForFunction(() => document.getElementById("restRow").closest("ul").id === "rulesDir");
  check("old rule gone after import", (await rules("rulesVpn")).includes("cs2.exe"), false);
  await page.click("#toast");
  // вернуть как было: файл правил можно просто бросить в окно
  fs.writeFileSync(changed, saved);
  await imp.uploadFile(changed);
  await page.waitForFunction(() => !document.getElementById("importAsk").hidden);
  await page.click("#importYes");
  await page.waitForFunction(() => document.getElementById("restRow").closest("ul").id === "rulesVpn", { timeout: 20000 });
  await page.waitForFunction(() => !document.getElementById("splitToggle").disabled);
  await page.click("#toast");
  await page.$eval("#importFile", () => 0);
  // чужой файл
  fs.writeFileSync(changed, '{"hello": 1}');
  await imp.uploadFile(changed);
  await page.waitForFunction(() => !document.getElementById("importAsk").hidden);
  await page.click("#importYes");
  await page.waitForFunction(() => !document.getElementById("toast").hidden && document.getElementById("toast").textContent.includes("не файл правил"));
  await page.click("#toast");
  await page.click("#importNo");

  // встроенные списки России
  await page.click("#geoOpen");
  await page.waitForFunction(() => document.querySelectorAll("#geoList li").length > 100);
  check("viewer shows a page of the list", (await text("#geoCount")).startsWith("Показано 300 из"), true);
  await page.type("#geoSearch", "vk.com");
  await page.waitForFunction(() => !document.getElementById("geoVerdict").hidden);
  check("verdict for a Russian site", (await text("#geoVerdict")).startsWith("vk.com есть в списке"), true);
  await sleep(200);
  await shot("13g-geo-sites");
  await page.$eval("#geoSearch", (i) => { i.value = ""; });
  await page.type("#geoSearch", "example.org");
  await page.waitForFunction(() => document.getElementById("geoVerdict").textContent.startsWith("example.org в списке сайтов нет"));
  await page.click('input[name="geo"][value="ips"] + span');
  await page.$eval("#geoSearch", (i) => { i.value = ""; });
  await page.type("#geoSearch", "77.88.8.8");
  await page.waitForFunction(() => document.getElementById("geoVerdict").textContent.startsWith("77.88.8.8 есть в списке"));
  await sleep(200);
  await shot("13h-geo-ips");
  await page.keyboard.press("Escape");
  check("Esc closes the viewer", await page.$eval("#geo", (n) => n.hidden), true);

  // журнал
  await nav("log");
  await page.waitForFunction(() => document.getElementById("logText").textContent.includes("подключено к 203.0.113.10"));
  await sleep(200);
  await shot("14-log");

  // имя сервера
  await nav("server");
  await page.click("#renameBtn");
  await page.waitForSelector("#renameInput");
  await page.$eval("#renameInput", (i) => { i.value = ""; });
  await page.type("#renameInput", "Амстердам, AWG");
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => document.querySelector("#serverInfo .name") && document.querySelector("#serverInfo .name").textContent === "Амстердам, AWG");
  await sleep(200);
  await shot("14a-server-renamed");

  // отключение: только ручкой на пульте
  await nav("main");
  await page.click("#power");
  await waitPhase("off", 15000);
  check("title after disconnect", await text("#stateText"), "Отключено");
  await nav("server");
  check("remove offered when off", await page.$eval("#serverInfo", (n) => n.textContent.includes("Удалить конфиг")), true);
  check("strip lamp is dark when off", await page.$eval("#stripLamp", (n) => getComputedStyle(n).boxShadow.includes("inset")), true);
  await nav("main");

  // неудачное подключение: трафик пропадает после включения kill switch
  await world({ breakWhenBlocked: true });
  await page.click("#power");
  await page.waitForFunction(() => !document.getElementById("error").hidden, { timeout: 40000 });
  check("error shown", (await text("#error")).includes("Всё возвращено"), true);
  check("back to off", await page.$eval("#app", (n) => n.classList.contains("s-off") && !n.classList.contains("k-on")), true);
  await sleep(700);
  await shot("15-connect-failed");
  await world({ breakWhenBlocked: false });

  // бросили файл в окно: показываем завесу
  await page.evaluate(() => {
    const dt = new DataTransfer();
    dt.items.add(new File(["x"], "a.conf"));
    window.dispatchEvent(new DragEvent("dragenter", { dataTransfer: dt, bubbles: true, cancelable: true }));
  });
  check("drop veil shown", await page.$eval("#dropveil", (n) => !n.hidden), true);
  await shot("16-dropveil");
  await page.evaluate(() => {
    const dt = new DataTransfer();
    dt.items.add(new File(["x"], "a.conf"));
    window.dispatchEvent(new DragEvent("dragleave", { dataTransfer: dt, bubbles: true, cancelable: true }));
  });
  check("drop veil hidden", await page.$eval("#dropveil", (n) => n.hidden), true);

  // окно без ключа
  const p2 = await browser.newPage();
  await p2.setViewport({ width: 400, height: 680, deviceScaleFactor: 2 });
  await p2.goto(url.split("#")[0], { waitUntil: "networkidle0" });
  check("no token: explanation instead of the app", await p2.$eval("#lost", (n) => !n.hidden && n.textContent.includes("значок")), true);
  await p2.screenshot({ path: `${shots}/17-no-token.png` });

  check("no console errors, CSP violations or dialogs", problems.join(" | "), "");
  await browser.close();
  dev.kill();
  console.log(failures ? `FAILED: ${failures}` : "ALL PASSED");
  process.exit(failures ? 1 : 0);
})().catch((e) => { console.error("CRASH", e); process.exit(2); });
