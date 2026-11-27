const $ = selector => document.querySelector(selector);
const search = $("#search");
const list = $("#users");
const status = $("#status");
const create = $("#create");
const revoke = $("#revoke");
const manual = $("#manual");
const username = $("#username");
let users = [];
let relay = false;

async function request(path, data) {
  const options = data === undefined ? {} : {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data)
  };
  const response = await fetch(path, options);
  if (!response.ok) throw new Error((await response.text()).trim());
  if (response.status !== 204) return response.json();
}

function userPath(name) {
  return "./users/" + encodeURIComponent(name);
}

function action(label, name, handler) {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = label;
  button.setAttribute("aria-label", label + " for " + name);
  button.addEventListener("click", handler);
  return button;
}

function render() {
  const query = search.value.trim().toLowerCase();
  const matches = users.filter(name => name.includes(query));
  list.replaceChildren();
  list.hidden = matches.length === 0;
  $("#empty").hidden = matches.length !== 0;
  $("#count").textContent = users.length;
  $("#routes").textContent = relay ? "Direct + relay" : "Direct";

  for (const name of matches) {
    const row = document.createElement("li");
    const initial = document.createElement("span");
    initial.className = "initial";
    initial.textContent = name[0].toUpperCase();
    initial.setAttribute("aria-hidden", "true");
    const label = document.createElement("span");
    label.className = "name";
    label.textContent = name;

    const actions = document.createElement("div");
    actions.className = "actions";
    actions.append(action("Copy direct", name, () => copy(name, "direct")));
    if (relay) actions.append(action("Copy relay", name, () => copy(name, "relay")));
    const remove = action("Revoke", name, () => {
      revoke.dataset.name = name;
      revoke.querySelector(".feedback").textContent = "";
      $("#revoke-note").textContent = name + " will lose access. Existing proxy connections may reconnect.";
      revoke.showModal();
    });
    remove.className = "danger";
    remove.disabled = users.length === 1;
    if (remove.disabled) remove.title = "Keep at least one user.";
    actions.append(remove);

    row.append(initial, label, actions);
    list.append(row);
  }
}

async function refresh() {
  const names = await request("./users");
  const routes = names.length ? await request(userPath(names[0]) + "/link/routes", {}) : {};
  users = names;
  relay = Boolean(routes.relay);
  render();
  $("#new-user").disabled = false;
}

async function copy(name, route) {
  let pending;
  try {
    pending = request(userPath(name) + "/link/" + route, {});
    if (!navigator.clipboard || !window.ClipboardItem) throw new Error();
    const content = pending.then(({ link }) => new Blob([link], { type: "text/plain" }));
    await navigator.clipboard.write([new ClipboardItem({ "text/plain": content })]);
    status.textContent = (route === "relay" ? "Relay" : "Direct") + " link copied for " + name + ".";
  } catch {
    try {
      const { link } = await pending;
      $("#link").value = link;
      manual.showModal();
      $("#link").select();
    } catch (error) {
      status.textContent = error.message;
    }
  }
}

function mutation(dialog, form, operation) {
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const controls = [...form.elements];
    const feedback = dialog.querySelector(".feedback");
    feedback.textContent = "Applying change...";
    controls.forEach(control => { control.disabled = true; });
    try {
      const message = await operation();
      dialog.close();
      status.textContent = message;
      try {
        await refresh();
      } catch (error) {
        status.textContent = message + " Could not refresh the list. Reload the page.";
      }
    } catch (error) {
      feedback.textContent = error.message;
    } finally {
      controls.forEach(control => { control.disabled = false; });
    }
  });
  dialog.addEventListener("cancel", event => {
    if (form.querySelector("button:disabled")) event.preventDefault();
  });
}

$("#new-user").addEventListener("click", () => {
  username.value = "";
  create.querySelector(".feedback").textContent = "";
  create.showModal();
});
$("#cancel-create").addEventListener("click", () => create.close());
$("#cancel-revoke").addEventListener("click", () => revoke.close());
manual.addEventListener("close", () => { $("#link").value = ""; });

mutation(create, $("#create-form"), async () => {
  const name = username.value;
  await request("./users", { name });
  search.value = "";
  return name + " added.";
});
mutation(revoke, $("#revoke-form"), async () => {
  const name = revoke.dataset.name;
  await request(userPath(name) + "/revoke", {});
  return "Access revoked for " + name + ".";
});

search.addEventListener("input", render);
refresh().catch(error => { status.textContent = error.message; });
