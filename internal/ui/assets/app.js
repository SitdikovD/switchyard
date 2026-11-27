"use strict";
(function () {
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  };

  const SVG = "http://www.w3.org/2000/svg";
  const ICONS = {
    app: ["M5.5 5h13a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2z", "M3.5 9.5h17"],
    folder: ["M3.5 7.5a2 2 0 0 1 2-2h4l2 2.5h7a2 2 0 0 1 2 2v7.5a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"],
    site: ["M12 3.5a8.5 8.5 0 1 0 0 17a8.5 8.5 0 1 0 0-17", "M3.5 12h17", "M12 3.5c3.2 3 3.2 14 0 17", "M12 3.5c-3.2 3-3.2 14 0 17"],
    home: ["M4 11.5l8-7 8 7", "M6.5 10v9.5h11V10"],
    flag: ["M6 20.5v-16", "M6 5h11.5l-2.2 3.8 2.2 3.7H6"],
    // стрелочный перевод: с прямого пути на ответвление
    down: ["M4 7h16", "M4 7c7 0 7 10 15 10", "M19.5 17l-3.6.6", "M19.5 17l-2-3"],
    up: ["M4 17h16", "M4 17c7 0 7-10 15-10", "M19.5 7l-3.6-.6", "M19.5 7l-2 3"],
    remove: ["M6.5 6.5l11 11", "M17.5 6.5l-11 11"],
    refresh: ["M19.5 12a7.5 7.5 0 1 1-2.2-5.3", "M19.5 4.5v4h-4"],
    list: ["M8.5 7h11", "M8.5 12h11", "M8.5 17h11", "M4.5 7h.01", "M4.5 12h.01", "M4.5 17h.01"],
    pencil: ["M4.5 19.5l1-4L16 5a1.8 1.8 0 0 1 2.6 0l.4.4a1.8 1.8 0 0 1 0 2.6L8.5 18.5z", "M14.5 6.5l3 3"],
  };
  function icon(name, cls) {
    const s = document.createElementNS(SVG, "svg");
    s.setAttribute("viewBox", "0 0 24 24");
    s.setAttribute("aria-hidden", "true");
    if (cls) s.setAttribute("class", cls);
    for (const d of ICONS[name]) {
      const p = document.createElementNS(SVG, "path");
      p.setAttribute("d", d);
      s.append(p);
    }
    return s;
  }
  // шесть точек: за них перетаскивают
  function gripDots() {
    const s = document.createElementNS(SVG, "svg");
    s.setAttribute("viewBox", "0 0 14 16");
    s.setAttribute("aria-hidden", "true");
    s.setAttribute("class", "grip-dots");
    for (const [x, y] of [[4, 3], [10, 3], [4, 8], [10, 8], [4, 13], [10, 13]]) {
      const c = document.createElementNS(SVG, "circle");
      c.setAttribute("cx", x); c.setAttribute("cy", y); c.setAttribute("r", 1.5);
      s.append(c);
    }
    return s;
  }

  // ---- ключ доступа: приходит в адресе после #, живёт только в этом окне
  let token = "";
  const m = /[#&]t=([0-9a-f]{64})/.exec(location.hash);
  if (m) {
    token = m[1];
    try { sessionStorage.setItem("switchyard-token", token); } catch (e) { /* private mode */ }
    history.replaceState(null, "", location.pathname);
  } else {
    try { token = sessionStorage.getItem("switchyard-token") || ""; } catch (e) { token = ""; }
  }

  function lost(text) {
    $("app").hidden = true;
    $("lost").hidden = false;
    if (text) $("lostText").textContent = text;
  }

  let toastTimer = null;
  function toast(text, stay) {
    const t = $("toast");
    t.textContent = text;
    t.hidden = false;
    clearTimeout(toastTimer);
    if (!stay) toastTimer = setTimeout(() => { t.hidden = true; }, 7000);
  }
  $("toast").addEventListener("click", () => { $("toast").hidden = true; });

  async function api(method, path, body) {
    const opt = { method, headers: { "X-Switchyard-Token": token }, cache: "no-store" };
    if (body !== undefined) {
      opt.headers["Content-Type"] = "application/json";
      opt.body = JSON.stringify(body);
    }
    let resp;
    try {
      resp = await fetch(path, opt);
    } catch (e) {
      throw new Error("Служба Switchyard не отвечает. Если она только что запускалась, подожди несколько секунд.");
    }
    let data = null;
    try { data = await resp.json(); } catch (e) { /* no body */ }
    if (resp.status === 401) {
      lost(data && data.error);
      throw new Error((data && data.error) || "Нет доступа");
    }
    if (!resp.ok) throw new Error((data && data.error) || "Ошибка " + resp.status);
    return data;
  }

  // буфер обмена бывает недоступен: тогда текст выделяется, остаётся нажать Ctrl+C
  function copyFrom(area, button) {
    const label = button.dataset.label || (button.dataset.label = button.textContent);
    const done = (text) => { button.textContent = text; setTimeout(() => { button.textContent = label; }, 1800); };
    const select = () => { area.focus(); area.select(); done("Выделено, нажми Ctrl+C"); };
    try { navigator.clipboard.writeText(area.value).then(() => done("Скопировано"), select); } catch (e) { select(); }
  }

  // ================================================================ состояние
  let state = null;
  let acting = "";          // "connect" | "disconnect": запрос отправлен, служба ещё работает
  let switching = "";       // "ks" | "split" | "rest": меняется настройка
  let serviceDown = false;
  let view = "main";

  // положение ручки: она поворачивается сразу, схема догоняет по мере работы службы
  function knobOn() {
    if (acting === "connect") return true;
    if (acting === "disconnect") return false;
    return !!state && (state.desired || state.phase === "connecting");
  }
  function shownPhase() {
    if (acting === "connect" && state.phase === "off") return "connecting";
    return state.phase;
  }

  function plural(n, one, few, many) {
    const a = n % 10, b = n % 100;
    if (a === 1 && b !== 11) return one;
    if (a >= 2 && a <= 4 && (b < 12 || b > 14)) return few;
    return many;
  }
  function span(sec) {
    if (sec < 60) return "меньше минуты";
    const min = Math.floor(sec / 60);
    if (min < 60) return min + " мин";
    const h = Math.floor(min / 60);
    if (h < 24) return h + " ч " + (min % 60) + " мин";
    return Math.floor(h / 24) + " д " + (h % 24) + " ч";
  }

  const TITLE = {
    off: "Отключено",
    connecting: "Подключаюсь",
    on: "Подключено",
    blocked: "Интернет закрыт",
    reconnecting: "VPN не отвечает",
    fallback: "VPN не отвечает",
  };

  function render() {
    const s = state;
    if (!s) return;
    const phase = shownPhase();
    const on = knobOn();
    const reverse = s.split && s.rest === "direct";
    const app = $("app");
    app.className = "desk s-" + phase + (on ? " k-on" : "") + (serviceDown ? " is-down" : "") +
      (s.killSwitch ? "" : " ks-off") + (s.split ? "" : " no-split");
    if (phase === "connecting" && s.step) app.dataset.step = String(s.step); else delete app.dataset.step;

    // ---- схема: подписи говорят, что идёт по каждой ветке при нынешних настройках
    const viaVpn = !s.split ? "Через VPN: весь трафик" : reverse ? "Через VPN: свои правила" : "Через VPN";
    const viaDirect = !s.split ? "Только домашняя сеть" : reverse ? "Напрямую: всё остальное" : "Напрямую: РФ и свои правила";
    let vpnLabel = "", dirLabel = "", vpnIp = "", dirIp = "";
    switch (phase) {
      case "off": vpnLabel = "VPN выключен"; dirLabel = "Весь трафик идёт без VPN"; break;
      case "connecting": vpnLabel = "Поднимаю туннель"; dirLabel = s.split ? "Напрямую" : viaDirect; break;
      case "on": vpnLabel = viaVpn; dirLabel = viaDirect; vpnIp = s.vpnIp || ""; dirIp = s.split ? s.directIp || "" : ""; break;
      case "blocked": vpnLabel = "Жду VPN"; dirLabel = "Закрыто, пока нет VPN"; break;
      case "reconnecting": vpnLabel = "Жду VPN"; dirLabel = viaDirect; dirIp = s.split ? s.directIp || "" : ""; break;
      case "fallback": vpnLabel = "Жду VPN"; dirLabel = "Весь трафик идёт без VPN"; dirIp = s.directIp || ""; break;
    }
    $("ksLabel").textContent = s.killSwitch ? "KILL SWITCH" : "KILL SWITCH ВЫКЛ";
    $("vpnLabel").textContent = vpnLabel;
    $("dirLabel").textContent = dirLabel;
    $("vpnIp").textContent = vpnIp;
    $("dirIp").textContent = dirIp;

    // ---- показания
    let title = TITLE[phase] || phase, sub = "", busy = "";
    const up = s.since ? Math.max(0, Math.floor(Date.now() / 1000) - s.since) : 0;
    const guard = s.killSwitch ? "Kill switch включён." : "Kill switch выключен.";
    switch (phase) {
      case "off":
        if (!s.hasConfig) { title = "Нет сервера"; sub = ""; }
        else if (!s.split) sub = "Поверни ручку, и весь трафик пойдёт через VPN.";
        else if (reverse) sub = "Поверни ручку, и через VPN пойдёт то, что выбрано в «Маршрутах».";
        else sub = "Поверни ручку, и всё, кроме России, пойдёт через VPN.";
        busy = s.busy || "";
        break;
      case "connecting":
        sub = (s.step ? "Шаг " + s.step + " из 4. " : "") + (s.busy || "Готовлю подключение");
        break;
      case "on":
        sub = guard + " На связи " + span(up) + ".";
        busy = s.busy || "";
        break;
      case "blocked":
        sub = "Kill switch ничего не выпускает, пока VPN не вернётся.";
        busy = s.busy || "Ручка на ВЫКЛ вернёт прямой интернет без VPN.";
        break;
      case "reconnecting":
        sub = "Прямой путь работает, всё остальное ждёт VPN.";
        busy = s.busy || "";
        break;
      case "fallback":
        sub = "Kill switch выключен: трафик идёт напрямую, пока сервер не вернётся.";
        busy = s.busy || "";
        break;
    }
    if (s.drill) busy = "Идёт автопроверка: обрыв VPN изображён специально.";
    if (acting === "disconnect") busy = "Отключаю";
    const showErr = !!s.lastError && phase !== "on" && phase !== "connecting" && !serviceDown;
    if (showErr && phase === "off") sub = "";
    if (serviceDown) { title = "Служба не отвечает"; sub = "Если она только что запускалась, подожди несколько секунд."; busy = ""; }
    $("stateText").textContent = title;
    const subBox = $("subText");
    if (!serviceDown && phase === "off" && !s.hasConfig) {
      if (subBox.dataset.kind !== "need") {
        subBox.dataset.kind = "need";
        const b = el("button", "linkbtn", "Загрузить конфиг сервера");
        b.type = "button";
        b.addEventListener("click", () => show("server"));
        subBox.replaceChildren(b);
      }
    } else {
      delete subBox.dataset.kind;
      if (subBox.textContent !== sub || subBox.firstElementChild) subBox.textContent = sub;
    }
    $("busy").textContent = busy;

    // ---- ручка
    const dial = $("power");
    dial.setAttribute("aria-pressed", on ? "true" : "false");
    dial.setAttribute("aria-label", on ? "Отключить VPN" : "Подключить VPN");
    dial.title = on ? "Отключить" : "Подключить";
    dial.disabled = serviceDown || (!on && !s.hasConfig);
    dial.setAttribute("aria-busy", acting ? "true" : "false");
    $("stripState").textContent = title;
    $("stripSub").textContent = phase === "on" ? s.vpnIp || "" : phase === "connecting" && s.step ? "шаг " + s.step + " из 4" : phase === "fallback" ? "трафик идёт напрямую" : "";

    // ---- ошибки и предупреждения
    const err = $("error");
    err.hidden = !showErr;
    if (showErr && err.textContent !== s.lastError) err.textContent = s.lastError;

    const open = $("openRules");
    const rules = s.openRules || [];
    open.hidden = !(rules.length && s.desired && s.killSwitch);
    if (!open.hidden && open.dataset.key !== rules.join("\n")) {
      open.dataset.key = rules.join("\n");
      open.querySelector("summary").textContent = "Не удалось закрыть " + rules.length + " " + plural(rules.length, "правило", "правила", "правил") + " брандмауэра";
      open.querySelector("ul").replaceChildren(...rules.map((r) => el("li", "", r)));
    }

    renderGuard();
    renderSplit();
    renderServer();
    $("versions").textContent = "Switchyard " + (s.version || "") + (s.engine ? ", " + s.engine : "");
  }

  async function refresh() {
    try {
      state = await api("GET", "/api/state");
      serviceDown = false;
    } catch (e) {
      if (!$("lost").hidden) return;
      serviceDown = true;
    }
    render();
  }

  async function toggle() {
    if (!state || acting || serviceDown) return;
    const on = knobOn();
    if (!on && !state.hasConfig) { show("server"); return; }
    acting = on ? "disconnect" : "connect";
    render();
    let failed = "";
    try {
      await api("POST", on ? "/api/disconnect" : "/api/connect");
    } catch (e) {
      failed = e.message;
    }
    acting = "";
    await refresh();
    // причину отказа служба хранит сама; своё сообщение нужно, только если её нет
    if (failed && !(state && state.lastError)) toast(failed);
  }
  $("power").addEventListener("click", toggle);

  // настройки: служба отвечает новым состоянием
  async function setSettings(kind, body) {
    if (switching || !state) return false;
    switching = kind;
    render();
    let ok = true;
    try {
      state = await api("PUT", "/api/settings", body);
    } catch (e) {
      ok = false;
      toast(e.message);
    }
    switching = "";
    await refresh();
    return ok;
  }

  // надписи на схеме ведут в свои разделы
  function go(id, target) {
    const node = $(id);
    node.addEventListener("click", () => show(target));
    node.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); show(target); } });
  }
  go("ksLabel", "guard");
  go("vpnLabel", "routes");
  go("dirLabel", "routes");

  // ================================================================ kill switch
  function renderGuard() {
    const s = state;
    const t = $("ksToggle");
    t.setAttribute("aria-checked", s.killSwitch ? "true" : "false");
    t.disabled = !!switching || serviceDown;
    $("ksText").textContent = s.killSwitch
      ? (s.desired ? "Включён: наружу выходит только то, что идёт через Switchyard." : "Включён. Начнёт работать, когда подключишь VPN.")
      : "Выключен: брандмауэр Windows не тронут, обрыв VPN ничего не закроет.";
    $("ksBusy").textContent = switching === "ks" ? (s.busy || (s.killSwitch ? "Выключаю kill switch" : "Включаю kill switch. В первый раз это занимает до пары минут")) : "";
    $("ksModes").classList.toggle("is-off", !s.killSwitch);
    $("ksOffNote").hidden = s.killSwitch;
    for (const r of document.querySelectorAll('input[name="mode"]')) {
      r.checked = s.killSwitch && r.value === s.mode;
      r.disabled = !s.killSwitch;
    }
  }
  $("ksToggle").addEventListener("click", () => setSettings("ks", { killSwitch: !state.killSwitch }));
  for (const r of document.querySelectorAll('input[name="mode"]')) {
    r.addEventListener("change", () => setSettings("mode", { mode: r.value }));
  }

  // ================================================================ сервер
  let renaming = false;
  // Что за туннель: по тому, какие параметры были в конфиге.
  function protocolLabel(s) {
    if (!s.awg) return "WireGuard без маскировки";
    if (s.awgGen === 3) return "AmneziaWG 3, с защитой заголовков";
    if (s.awgGen === 2) return "AmneziaWG 2, с маскировкой";
    return "AmneziaWG, с маскировкой";
  }

  function renderServer() {
    const s = state;
    const box = $("serverInfo");
    const key = JSON.stringify([s.hasConfig, s.server, s.serverHost, s.confName, s.awg, s.awgGen, s.desired, renaming]);
    if (box.dataset.key === key) return;
    box.dataset.key = key;
    box.replaceChildren();
    const dropTitle = $("drop").querySelector(".drop-title");
    if (!s.hasConfig) {
      box.append(el("p", "none", "Сервера пока нет. Загрузи конфиг, который выдал AmneziaVPN или твой сервер."));
      dropTitle.textContent = "Перетащи сюда файл .conf";
      return;
    }
    dropTitle.textContent = "Сменить сервер: перетащи другой .conf";
    if (renaming) {
      const form = el("form", "rename");
      const input = el("input");
      input.type = "text";
      input.id = "renameInput";
      input.maxLength = 60;
      input.value = s.confName || "";
      input.setAttribute("aria-label", "Имя сервера");
      const save = el("button", "btn", "Сохранить");
      save.type = "submit";
      const cancel = el("button", "btn ghost", "Отмена");
      cancel.type = "button";
      const close = () => { renaming = false; renderServer(); };
      cancel.addEventListener("click", close);
      input.addEventListener("keydown", (e) => { if (e.key === "Escape") close(); });
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (!input.value.trim()) { input.focus(); return; }
        try { await api("PUT", "/api/config/name", { name: input.value }); } catch (err) { toast(err.message); return; }
        renaming = false;
        await refresh();
      });
      form.append(input, save, cancel);
      box.append(form);
      setTimeout(() => { input.focus(); input.select(); }, 0);
    } else {
      const row = el("div", "name-row");
      row.append(el("p", "name", s.confName || "Сервер"));
      const edit = el("button", "ico");
      edit.type = "button";
      edit.id = "renameBtn";
      edit.title = "Переименовать";
      edit.setAttribute("aria-label", "Переименовать сервер");
      edit.append(icon("pencil"));
      edit.addEventListener("click", () => { renaming = true; renderServer(); });
      row.append(edit);
      box.append(row);
    }
    const host = s.serverHost && s.server.indexOf(s.serverHost) !== 0 ? s.serverHost + " (" + s.server + ")" : s.server;
    box.append(el("p", "meta", host));
    box.append(el("p", "meta", protocolLabel(s)));
    if (!s.desired) {
      const b = el("button", "linkbtn danger", "Удалить конфиг");
      b.type = "button";
      let armed = null;
      b.addEventListener("click", async () => {
        if (!armed) {
          b.textContent = "Точно удалить? Нажми ещё раз";
          armed = setTimeout(() => { armed = null; b.textContent = "Удалить конфиг"; }, 4000);
          return;
        }
        clearTimeout(armed);
        try { await api("DELETE", "/api/config"); showConfigMsg("Конфиг удалён.", true); } catch (e) { showConfigMsg(e.message, false); }
        refresh();
      });
      box.append(b);
    } else {
      box.append(el("p", "foot", "Чтобы удалить конфиг, сначала отключись."));
    }
  }

  let configMsgTimer = null;
  function showConfigMsg(text, good, warnings) {
    const box = $("configMsg");
    clearTimeout(configMsgTimer);
    // простое подтверждение уходит само; ошибки и предупреждения остаются до следующего действия
    if (good && !(warnings && warnings.length)) configMsgTimer = setTimeout(() => { box.hidden = true; }, 8000);
    box.hidden = false;
    box.className = "msg " + (good ? "good" : "bad");
    box.replaceChildren(el("p", "", text));
    if (warnings && warnings.length) {
      const ul = el("ul");
      for (const w of warnings) ul.append(el("li", "", w));
      box.append(ul);
    }
  }

  async function loadConfig(name, text) {
    show("server");
    if (!text || !text.trim()) { showConfigMsg("Файл пустой.", false); return; }
    if (text.length > 200000) { showConfigMsg("Файл слишком большой для конфига.", false); return; }
    showConfigMsg("Проверяю конфиг…", true);
    try {
      const sum = await api("POST", "/api/config", { name, text });
      showConfigMsg("Конфиг загружен: сервер " + sum.server + ". Можно подключаться.", true, sum.warnings);
      $("pasteBox").hidden = true;
      $("pasteText").value = "";
    } catch (e) {
      showConfigMsg(e.message, false);
    }
    refresh();
  }

  // файл из окна выбора или брошенный в окно: по содержимому видно, конфиг это или правила
  function readFile(file, expect) {
    if (!file) return;
    const isRules = expect === "rules" || (expect !== "config" && /\.json$/i.test(file.name));
    if (file.size > 1000000) {
      if (isRules) { show("routes"); toast("Файл слишком большой для правил."); }
      else { show("server"); showConfigMsg("Файл слишком большой для конфига.", false); }
      return;
    }
    const fr = new FileReader();
    fr.onload = () => {
      const text = String(fr.result || "");
      if (isRules || /^\s*\{/.test(text)) askImport(file.name, text);
      else loadConfig(file.name, text);
    };
    fr.onerror = () => toast("Не удалось прочитать файл.");
    fr.readAsText(file);
  }

  $("pick").addEventListener("click", () => $("file").click());
  $("file").addEventListener("change", (e) => { readFile(e.target.files[0], "config"); e.target.value = ""; });
  $("pasteToggle").addEventListener("click", () => { $("pasteBox").hidden = !$("pasteBox").hidden; if (!$("pasteBox").hidden) $("pasteText").focus(); });
  $("pasteCancel").addEventListener("click", () => { $("pasteBox").hidden = true; });
  $("pasteLoad").addEventListener("click", () => loadConfig("вставленный конфиг", $("pasteText").value));

  // файл можно бросить в любое место окна
  let dragDepth = 0;
  const hasFiles = (e) => !!e.dataTransfer && Array.from(e.dataTransfer.types || []).indexOf("Files") >= 0;
  window.addEventListener("dragenter", (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    dragDepth++;
    $("dropveil").hidden = false;
  });
  window.addEventListener("dragover", (e) => { if (hasFiles(e)) e.preventDefault(); });
  window.addEventListener("dragleave", (e) => {
    if (!hasFiles(e)) return;
    dragDepth = Math.max(0, dragDepth - 1);
    if (!dragDepth) $("dropveil").hidden = true;
  });
  window.addEventListener("drop", (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    dragDepth = 0;
    $("dropveil").hidden = true;
    readFile(e.dataTransfer.files[0]);
  });

  // ================================================================ маршруты
  let lists = { apps: [], vpnapps: [], direct: [], vpn: [] };
  const expanded = { vpn: false, direct: false };
  let fresh = "";           // правило, которое только что добавили: подсветить один раз
  const LIMIT = 6;
  const TRACK_NAME = { vpn: "через VPN", direct: "напрямую" };
  const TRACK_TITLE = { vpn: "Через VPN", direct: "Напрямую" };
  const REST_TYPE = "application/x-switchyard-rest";

  function renderSplit() {
    const s = state;
    const t = $("splitToggle");
    t.setAttribute("aria-checked", s.split ? "true" : "false");
    t.disabled = !!switching || serviceDown;
    $("splitText").textContent = switching === "split" || switching === "rest" ? (s.busy || "Перестраиваю маршруты")
      : s.split ? "Включено: сайты и программы идут по правилам ниже."
      : "Выключено: весь трафик идёт через VPN. Правила сохранены и вернутся, когда включишь.";
    const body = $("routesBody");
    body.classList.toggle("is-off", !s.split);
    body.inert = !s.split;
    const key = s.split + "|" + s.rest;
    if (body.dataset.key !== key) {
      body.dataset.key = key;
      renderRoutes();
    }
  }
  $("splitToggle").addEventListener("click", () => setSettings("split", { split: !state.split }));

  // то же деление, что делает служба: программа или сайт
  function classify(text) {
    const t = text.trim().replace(/^"+|"+$/g, "").toLowerCase();
    if (t.indexOf("://") >= 0) return "site";
    if (/\.exe$/.test(t) || t.indexOf("\\") >= 0 || (t.length > 1 && t[1] === ":")) return "app";
    if (t.indexOf("/") >= 0) return "site";
    if (t.indexOf(".") < 0) return "app";
    return "site";
  }
  function siteKey(text) {
    let d = text.trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
    d = d.split(/[/?#]/)[0];
    d = d.slice(d.lastIndexOf("@") + 1).split(":")[0];
    return d.replace(/^\*+/, "").replace(/^\.+|\.+$/g, "");
  }
  function appKey(text) {
    let e = text.trim().replace(/^"+|"+$/g, "").replace(/\//g, "\\");
    if (e.indexOf("\\") >= 0) { if (!/\.exe$/i.test(e) && !/\\$/.test(e)) e += "\\"; }
    else if (!/\.exe$/i.test(e)) e += ".exe";
    return e.toLowerCase();
  }
  function trackOf(what, text) {
    const key = what === "app" ? appKey(text) : siteKey(text);
    const pairs = what === "app" ? [["vpn", lists.vpnapps], ["direct", lists.apps]] : [["vpn", lists.vpn], ["direct", lists.direct]];
    for (const [track, items] of pairs) {
      if ((items || []).some((v) => v.toLowerCase() === key || showDomain(v) === key)) return track;
    }
    return "";
  }

  // xn--e1afmkfd.xn--p1ai показывается как пример.рф (RFC 3492)
  function puny(label) {
    const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
    let n = 128, i = 0, bias = 72;
    const out = [];
    const d = label.lastIndexOf("-");
    if (d > 0) for (const ch of label.slice(0, d)) out.push(ch.codePointAt(0));
    let pos = d > 0 ? d + 1 : 0;
    while (pos < label.length) {
      const oldi = i;
      let w = 1;
      for (let k = base; ; k += base) {
        if (pos >= label.length) return "";
        const c = label.charCodeAt(pos++);
        const digit = c >= 48 && c <= 57 ? c - 22 : c >= 97 && c <= 122 ? c - 97 : -1;
        if (digit < 0) return "";
        i += digit * w;
        const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
        if (digit < t) break;
        w *= base - t;
      }
      const len = out.length + 1;
      let delta = Math.floor((i - oldi) / (oldi === 0 ? damp : 2));
      delta += Math.floor(delta / len);
      let k = 0;
      while (delta > ((base - tMin) * tMax) >> 1) { delta = Math.floor(delta / (base - tMin)); k += base; }
      bias = k + Math.floor(((base - tMin + 1) * delta) / (delta + skew));
      n += Math.floor(i / len);
      i %= len;
      if (n > 0x10ffff) return "";
      out.splice(i++, 0, n);
    }
    return String.fromCodePoint(...out);
  }
  function showDomain(d) {
    if (d.indexOf("xn--") < 0) return d;
    return d.split(".").map((l) => (l.indexOf("xn--") === 0 && puny(l.slice(4))) || l).join(".");
  }

  function hintFor(text) {
    const v = text.trim();
    if (!v) return "Адрес сайта, имя программы или папка с игрой. Сам пойму, что это.";
    const what = classify(v);
    let line;
    if (what === "site") {
      line = "Сайт " + (siteKey(v) || v) + " со всеми поддоменами";
    } else {
      const key = appKey(v);
      if (/\\$/.test(key)) line = "Папка: всё, что запущено из неё";
      else if (key.indexOf("\\") >= 0) line = "Программа по этому пути";
      else line = "Программа " + key + ", где бы она ни лежала";
    }
    const now = trackOf(what, v);
    return line + (now ? ". Сейчас идёт " + TRACK_NAME[now] : "") + ".";
  }

  function updateAdder() {
    const v = $("addInput").value;
    $("addHint").textContent = hintFor(v);
    for (const b of document.querySelectorAll("#adder .to")) b.disabled = !v.trim();
  }
  $("addInput").addEventListener("input", updateAdder);
  $("adder").addEventListener("submit", (e) => {
    e.preventDefault();
    if ($("addInput").value.trim()) $("addHint").textContent = "Выбери путь кнопкой ниже: через VPN или напрямую.";
  });
  for (const b of document.querySelectorAll("#adder .to")) {
    b.addEventListener("click", async () => {
      const input = $("addInput");
      const value = input.value.trim();
      if (!value) return;
      if (await setRoute("auto", value, b.dataset.track)) {
        input.value = "";
        updateAdder();
        input.focus();
      }
    });
  }

  async function setRoute(what, value, track) {
    try {
      const before = lists;
      const out = await api("POST", "/api/route", { what, value, track });
      lists = out;
      // что именно появилось на пути, видно по разнице списков: служба сама приводит запись к виду
      if (track !== "none") {
        for (const [kind, name] of track === "vpn" ? [["app", "vpnapps"], ["site", "vpn"]] : [["app", "apps"], ["site", "direct"]]) {
          const was = before[name] || [];
          const added = (out[name] || []).find((v) => was.indexOf(v) < 0);
          if (added) fresh = track + "|" + kind + "|" + added.toLowerCase();
        }
      }
      renderRoutes();
      if (!$("procs").hidden) loadProcs();
      return true;
    } catch (e) {
      toast(e.message);
      return false;
    }
  }

  function appParts(entry) {
    if (/\\$/.test(entry)) return { icon: "folder", title: entry, note: "папка: всё, что запущено из неё" };
    const cut = entry.lastIndexOf("\\");
    if (cut >= 0) return { icon: "app", title: entry.slice(cut + 1), note: entry };
    return { icon: "app", title: entry, note: "" };
  }

  function moveButton(other, label, act) {
    const mv = el("button", "ico mv");
    mv.type = "button";
    mv.style.setProperty("--to", other === "vpn" ? "var(--green)" : "var(--amber)");
    mv.title = "Перевести на путь «" + TRACK_TITLE[other] + "»";
    mv.setAttribute("aria-label", mv.title + ": " + label);
    mv.append(icon(other === "vpn" ? "up" : "down"));
    mv.addEventListener("click", act);
    return mv;
  }

  function ruleRow(track, what, entry) {
    const other = track === "vpn" ? "direct" : "vpn";
    const parts = what === "app" ? appParts(entry) : { icon: "site", title: showDomain(entry), note: "" };
    const li = el("li");
    li.append(icon(parts.icon, "kind"));
    const box = el("div", "what");
    box.append(el("b", "", parts.title));
    if (parts.note) box.append(el("small", "", parts.note));
    li.append(box);
    li.append(moveButton(other, entry, () => setRoute(what, entry, other)));

    const rm = el("button", "ico rm");
    rm.type = "button";
    rm.title = "Убрать правило";
    rm.setAttribute("aria-label", "Убрать правило: " + entry);
    rm.append(icon("remove"));
    rm.addEventListener("click", () => setRoute(what, entry, "none"));
    li.append(rm);

    if (fresh === track + "|" + what + "|" + entry.toLowerCase()) li.classList.add("fresh");
    return li;
  }

  function builtinRow(ic, title, note, cls) {
    const li = el("li", "builtin" + (cls ? " " + cls : ""));
    li.append(ic);
    const box = el("div", "what");
    box.append(el("b", "", title));
    if (note) box.append(note instanceof Node ? note : el("small", "", note));
    li.append(box);
    return li;
  }

  // «Всё остальное»: строка, которую перетаскивают с пути на путь. Где она лежит, туда и идёт всё без правила.
  function restRow(track) {
    const other = track === "vpn" ? "direct" : "vpn";
    const li = builtinRow(gripDots(), "Всё остальное",
      "всё, для чего нет правила. Перетащи на другой путь, чтобы поменять", "rest");
    li.id = "restRow";
    li.draggable = true;
    li.title = "Перетащи на путь «" + TRACK_TITLE[other] + "»";
    li.addEventListener("dragstart", (e) => {
      e.dataTransfer.setData(REST_TYPE, track);
      e.dataTransfer.setData("text/plain", "Всё остальное");
      e.dataTransfer.effectAllowed = "move";
      li.classList.add("dragging");
    });
    li.addEventListener("dragend", () => {
      li.classList.remove("dragging");
      for (const t of document.querySelectorAll(".track.drop-ok")) t.classList.remove("drop-ok");
    });
    li.append(moveButton(other, "всё остальное", () => setRest(other)));
    return li;
  }

  async function setRest(track) {
    if (!state || state.rest === track) return;
    if (await setSettings("rest", { rest: track })) {
      toast(track === "direct"
        ? "Теперь через VPN идёт только то, что стоит на пути «Через VPN». Всё остальное идёт напрямую."
        : "Теперь всё, для чего нет правила, идёт через VPN.");
    }
  }
  for (const sec of document.querySelectorAll(".track")) {
    const isRest = (e) => !!e.dataTransfer && Array.from(e.dataTransfer.types || []).indexOf(REST_TYPE) >= 0;
    sec.addEventListener("dragover", (e) => {
      if (!isRest(e) || !state || sec.dataset.track === state.rest) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = "move";
      sec.classList.add("drop-ok");
    });
    sec.addEventListener("dragleave", (e) => { if (!sec.contains(e.relatedTarget)) sec.classList.remove("drop-ok"); });
    sec.addEventListener("drop", (e) => {
      if (!isRest(e)) return;
      e.preventDefault();
      sec.classList.remove("drop-ok");
      setRest(sec.dataset.track);
    });
  }

  let geoBusy = false;
  function geoButton() {
    const b = el("button", "ico" + (geoBusy ? " spin" : ""));
    b.type = "button";
    b.id = "geoUpdate";
    b.title = "Обновить списки российских сайтов и адресов";
    b.setAttribute("aria-label", b.title);
    b.disabled = geoBusy;
    b.append(icon("refresh"));
    b.addEventListener("click", async () => {
      if (geoBusy) return;
      geoBusy = true;
      renderRoutes();
      toast("Скачиваю свежие списки через VPN…", true);
      try {
        await api("POST", "/api/geo");
        toast("Списки российских сайтов и адресов обновлены.");
      } catch (e) {
        toast(e.message);
      }
      geoBusy = false;
      renderRoutes();
    });
    return b;
  }

  function renderTrack(track) {
    const ul = $(track === "vpn" ? "rulesVpn" : "rulesDir");
    const rest = state ? state.rest : "vpn";
    const apps = lists[track === "vpn" ? "vpnapps" : "apps"] || [];
    const sites = lists[track === "vpn" ? "vpn" : "direct"] || [];
    // свежие правила сверху: служба дописывает новое в конец списка
    const rows = apps.map((e) => ["app", e]).reverse().concat(sites.map((e) => ["site", e]).reverse());
    if (fresh && fresh.indexOf(track + "|") === 0) {
      const at = rows.findIndex(([what, e]) => fresh === track + "|" + what + "|" + e.toLowerCase());
      if (at >= LIMIT) expanded[track] = true;
    }
    const fold = rows.length > LIMIT + 1;
    const shown = fold && !expanded[track] ? rows.slice(0, LIMIT) : rows;
    const items = shown.map(([what, e]) => ruleRow(track, what, e));
    if (fold) {
      const li = el("li", "more");
      const b = el("button", "linkbtn", expanded[track] ? "Свернуть" : "Показать ещё " + (rows.length - LIMIT));
      b.type = "button";
      b.addEventListener("click", () => { expanded[track] = !expanded[track]; renderTrack(track); });
      li.append(b);
      items.push(li);
    }
    if (track === "direct") {
      // при обратном порядке Россия и так идёт напрямую вместе со всем остальным
      const view = el("button", "linkbtn", "посмотреть списки");
      view.type = "button";
      view.id = "geoOpen";
      view.addEventListener("click", openGeo);
      const note = el("small");
      note.append(rest === "direct" ? "и так идёт напрямую, " : "готовые списки, ", view);
      const ru = builtinRow(icon("flag", "kind"), "Сайты и адреса России", note, rest === "direct" ? "same" : "");
      ru.append(geoButton());
      items.push(ru);
      items.push(builtinRow(icon("home", "kind"), "Домашняя сеть", "роутер, принтер, соседние устройства"));
    }
    if (track === rest) items.push(restRow(track));
    ul.replaceChildren(...items);
    const n = rows.length;
    $(track === "vpn" ? "cntVpn" : "cntDir").textContent = n ? n + " " + plural(n, "правило", "правила", "правил") : "своих правил нет";
    const lit = ul.querySelector(".fresh");
    if (lit) lit.scrollIntoView({ block: "nearest" });
  }

  function renderRoutes() {
    renderTrack("vpn");
    renderTrack("direct");
    fresh = "";
    $("orderNote").textContent = state && state.rest === "direct"
      ? "Если подходит несколько правил, побеждает первое: сначала программа, потом сайт. Всё, чего нет на пути «Через VPN», идёт напрямую."
      : "Если подходит несколько правил, побеждает первое: сначала программа, потом сайт, потом «Россия» и «всё остальное».";
    updateAdder();
  }

  async function loadLists() {
    try {
      lists = await api("GET", "/api/lists");
      renderRoutes();
    } catch (e) { /* состояние службы видно на пульте */ }
  }

  // ---- запущенные программы
  async function loadProcs() {
    const ul = $("procs");
    try {
      const procs = await api("GET", "/api/processes");
      if (!procs.length) { ul.replaceChildren(el("li", "", "Запущенных программ не видно.")); return; }
      const top = ul.scrollTop;
      ul.replaceChildren(...procs.map((p) => {
        const li = el("li");
        const who = el("div", "who");
        who.append(el("b", "", p.name));
        who.append(el("small", "", p.path));
        li.append(who);
        for (const [track, label, cls] of [["vpn", "VPN", "vpn"], ["direct", "Напрямую", "dir"]]) {
          const cur = p.track === track;
          const b = el("button", "pill " + cls + (cur ? " cur" : ""), label);
          b.type = "button";
          b.title = cur ? "Уже идёт " + TRACK_NAME[track] + ". Нажми, чтобы убрать правило" : "Пустить " + p.name + " " + TRACK_NAME[track];
          b.setAttribute("aria-pressed", cur ? "true" : "false");
          b.addEventListener("click", () => setRoute("app", p.name, cur ? "none" : track));
          li.append(b);
        }
        return li;
      }));
      ul.scrollTop = top;
    } catch (e) {
      ul.replaceChildren(el("li", "", e.message));
    }
  }
  $("pickRunning").addEventListener("click", () => {
    const ul = $("procs");
    ul.hidden = !ul.hidden;
    $("pickRunning").textContent = ul.hidden ? "Выбрать из запущенных программ" : "Скрыть запущенные программы";
    if (!ul.hidden) loadProcs();
  });

  // ---- перенос правил: файл и то же самое текстом
  $("exportBtn").addEventListener("click", async () => {
    let text;
    try {
      text = JSON.stringify(await api("GET", "/api/routes/export"), null, 2);
    } catch (e) { toast(e.message); return; }
    $("exportText").value = text;
    $("exportBox").hidden = false;
    $("importAsk").hidden = true;
    let sent = false;
    try {
      const a = el("a");
      a.href = URL.createObjectURL(new Blob([text], { type: "application/json" }));
      a.download = "switchyard-routes.json";
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 10000);
      sent = true;
    } catch (e) { /* остаётся текст */ }
    $("exportMsg").textContent = sent
      ? "Файл switchyard-routes.json сохраняется в «Загрузки». Если его там нет, вот те же правила текстом: скопируй и сохрани сам."
      : "Сохранить файлом не вышло. Вот правила текстом: скопируй и сохрани в файл .json.";
    $("exportBox").scrollIntoView({ block: "nearest" });
  });
  $("exportCopy").addEventListener("click", () => copyFrom($("exportText"), $("exportCopy")));

  let pendingImport = null;
  function askImport(name, text) {
    show("routes");
    let total = -1;
    try {
      const doc = JSON.parse(text.replace(/^\uFEFF/, ""));
      if (doc && doc.lists) total = ["apps", "vpnapps", "direct", "vpn"].reduce((n, k) => n + ((doc.lists[k] || []).length), 0);
    } catch (e) { /* служба объяснит, что не так */ }
    pendingImport = text;
    $("importMsg").textContent = "Файл " + name + (total >= 0 ? ": " + total + " " + plural(total, "правило", "правила", "правил") : "") +
      ". Он заменит все нынешние правила и порядок маршрутов.";
    $("importAsk").hidden = false;
    $("exportBox").hidden = true;
    $("importAsk").scrollIntoView({ block: "nearest" });
    $("importYes").focus();
  }
  $("importBtn").addEventListener("click", () => $("importFile").click());
  $("importFile").addEventListener("change", (e) => { readFile(e.target.files[0], "rules"); e.target.value = ""; });
  $("importNo").addEventListener("click", () => { pendingImport = null; $("importAsk").hidden = true; });
  $("importYes").addEventListener("click", async () => {
    if (pendingImport === null) return;
    const text = pendingImport;
    $("importYes").disabled = true;
    try {
      lists = await api("POST", "/api/routes/import", { text });
      pendingImport = null;
      $("importAsk").hidden = true;
      await refresh();
      $("routesBody").dataset.key = "";
      renderSplit();
      toast("Правила загружены из файла.");
    } catch (e) {
      toast(e.message);
    }
    $("importYes").disabled = false;
  });

  // ================================================================ встроенные списки России
  let geoKind = "sites", geoTimer = null, geoSeq = 0;
  const GEO_TYPE = { domain: "только этот адрес", suffix: "сайт и поддомены", keyword: "всё, где есть это слово", regex: "шаблон", cidr: "" };
  function geoLine(it) {
    if (it.type === "suffix" && it.value[0] === ".") return [showDomain(it.value), "вся зона"];
    return [it.type === "cidr" ? it.value : showDomain(it.value), GEO_TYPE[it.type] || ""];
  }
  async function loadGeo() {
    const seq = ++geoSeq;
    const q = $("geoSearch").value.trim();
    let v;
    try {
      v = await api("GET", "/api/geo/view?kind=" + geoKind + "&limit=300&q=" + encodeURIComponent(q));
    } catch (e) {
      if (seq !== geoSeq) return;
      $("geoList").replaceChildren(el("li", "empty", e.message));
      $("geoCount").textContent = "";
      $("geoVerdict").hidden = true;
      return;
    }
    if (seq !== geoSeq) return; // пришёл ответ на прежний запрос
    const sites = geoKind === "sites";
    const verdict = $("geoVerdict");
    verdict.hidden = !v.asked;
    if (v.asked) {
      const name = sites ? showDomain(v.asked) : v.asked;
      verdict.className = "verdict" + (v.match ? " yes" : "");
      if (v.match) {
        const [value, kind] = geoLine(v.match);
        verdict.textContent = name + " есть в списке: строка «" + value + "»" + (kind ? ", " + kind : "") + ". Идёт напрямую, если для него нет своего правила.";
      } else {
        verdict.textContent = sites
          ? name + " в списке сайтов нет. Напрямую он пойдёт, только если его сервер стоит в России (вкладка «Адреса») или ты добавишь правило."
          : name + " не входит ни в один диапазон: это не российский адрес.";
      }
    }
    $("geoCount").textContent = !v.found ? (q ? "Ничего не найдено." : "Список пуст.")
      : v.found > v.items.length ? "Показано " + v.items.length + " из " + v.found + ". Уточни поиск, чтобы увидеть остальное."
      : (q ? "Найдено: " : "Всего: ") + v.found + ".";
    $("geoList").replaceChildren(...v.items.map((it) => {
      const [value, kind] = geoLine(it);
      const li = el("li");
      li.append(el("b", "", value));
      if (kind) li.append(el("small", "", kind));
      return li;
    }));
    $("geoList").scrollTop = 0;
    $("geoFoot").textContent = "В списке " + v.total + " " + (sites ? plural(v.total, "строка", "строки", "строк") : plural(v.total, "диапазон", "диапазона", "диапазонов")) +
      (v.updated ? ", обновлён " + new Date(v.updated * 1000).toLocaleDateString("ru-RU") : "") + ".";
  }
  function openGeo() {
    $("geo").hidden = false;
    $("geoSearch").value = "";
    loadGeo();
    $("geoSearch").focus();
  }
  function closeGeo() {
    if ($("geo").hidden) return;
    $("geo").hidden = true;
    const back = $("geoOpen");
    if (back) back.focus();
  }
  $("geoClose").append(icon("remove"));
  $("geoClose").addEventListener("click", closeGeo);
  $("geoSearch").addEventListener("input", () => { clearTimeout(geoTimer); geoTimer = setTimeout(loadGeo, 220); });
  for (const r of document.querySelectorAll('input[name="geo"]')) {
    r.addEventListener("change", () => {
      geoKind = r.value;
      $("geoSearch").placeholder = geoKind === "sites" ? "Найти или проверить: vk.com" : "Найти или проверить: 77.88.8.8";
      loadGeo();
    });
  }
  window.addEventListener("keydown", (e) => { if (e.key === "Escape") closeGeo(); });

  // ================================================================ журнал
  let logTimer = null;
  async function loadLog() {
    const name = document.querySelector('input[name="log"]:checked').value;
    const pre = $("logText");
    try {
      const out = await api("GET", "/api/logs?name=" + encodeURIComponent(name));
      const atEnd = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 30;
      const text = out.text || "Журнал пуст.";
      if (pre.textContent !== text) {
        pre.textContent = text;
        if (atEnd) pre.scrollTop = pre.scrollHeight;
      }
    } catch (e) { pre.textContent = e.message; }
  }
  const logToEnd = () => loadLog().then(() => { $("logText").scrollTop = $("logText").scrollHeight; });
  for (const r of document.querySelectorAll('input[name="log"]')) {
    r.addEventListener("change", () => { $("logText").textContent = ""; logToEnd(); });
  }

  // ================================================================ разделы
  const VIEWS = ["main", "routes", "guard", "server", "log"];
  const tabs = Array.from(document.querySelectorAll('.nav [role="tab"]'));
  function show(name) {
    view = name;
    closeGeo();
    for (const t of tabs) {
      const on = t.dataset.view === name;
      t.setAttribute("aria-selected", on ? "true" : "false");
      t.tabIndex = on ? 0 : -1;
    }
    for (const v of VIEWS) $("v-" + v).hidden = v !== name;
    $("strip").hidden = name === "main";
    clearInterval(logTimer);
    logTimer = null;
    if (name === "routes") loadLists();
    if (name === "log") {
      logToEnd();
      logTimer = setInterval(loadLog, 3000);
    }
  }
  tabs.forEach((t, i) => {
    t.addEventListener("click", () => show(t.dataset.view));
    t.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      const next = tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
      next.focus();
      show(next.dataset.view);
    });
  });

  // ================================================================ окно программы, а не страница
  // без масштаба колесом, без «найти на странице», печати и перезагрузки; своё меню только в полях ввода
  window.addEventListener("wheel", (e) => { if (e.ctrlKey) e.preventDefault(); }, { passive: false });
  window.addEventListener("keydown", (e) => {
    const k = e.key.toLowerCase();
    if (k === "f3" || k === "f5" || k === "f7" || ((e.ctrlKey || e.metaKey) && k.length === 1 && "rfgpsuojhd+-=0".indexOf(k) >= 0)) e.preventDefault();
  });
  window.addEventListener("contextmenu", (e) => {
    const t = e.target;
    if (!(t instanceof HTMLInputElement || t instanceof HTMLTextAreaElement)) e.preventDefault();
  });

  // ================================================================ запуск
  if (!token) {
    lost();
    return;
  }
  $("app").hidden = false;
  show("main");
  updateAdder();

  // пока идёт подключение или меняется настройка, состояние спрашивается чаще: шаги видны по одному
  async function loop() {
    if (!document.hidden) await refresh();
    const fast = acting || switching || (state && (state.phase === "connecting" || state.busy));
    setTimeout(loop, fast ? 300 : 1000);
  }
  loop();
  loadLists();
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) return;
    refresh();
    if (view === "routes") loadLists();
  });
})();
