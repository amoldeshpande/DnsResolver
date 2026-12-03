internal static class Dashboard
{
    public const string Page = """
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DNS Filter</title>
<style>
  :root {color-scheme: light dark; font-family: system-ui,sans-serif}
  body {max-width: 56rem; margin: 3rem auto; padding: 0 1rem}
  h1 {margin-bottom: 2rem} h2 {font-size: 1.15rem}
  label {display:block; margin: 1rem 0 .25rem}
  input,textarea,button {font:inherit; padding:.5rem}
  input,textarea {box-sizing:border-box; width:100%}
  textarea {min-height:5rem} button {margin-top:1rem; cursor:pointer}
  #login {max-width:27rem}
  section {margin-bottom:2rem}
  table {width:100%; border-collapse:collapse; overflow-wrap:anywhere}
  th,td {padding:.5rem; text-align:left; border-bottom:1px solid gray}
  #clients fieldset {margin:1rem 0; padding:0 1rem 1rem}
  #clients details {margin-top:1rem}
  #clients summary {cursor:pointer}
  .tags {display:flex; flex-wrap:wrap; gap:.25rem 1rem}
  .tags label {margin:0}
  .tags input {width:auto; margin-right:.35rem}
  .service-choices {max-height:11rem; overflow:auto}
  .service-choices [hidden] {display:none}
</style>
</head>
<body>
<h1>DNS Filter</h1>
<p id="message" role="status"></p>
<form id="login" hidden>
  <div id="setup" hidden><label for="code">Setup code from the Windows host</label><input id="code" autocomplete="off"></div>
  <label for="password">Admin password</label><input id="password" type="password" minlength="12" maxlength="256" required>
  <button id="signIn">Sign in</button>
</form>
<main id="admin" hidden>
  <button id="signOut" type="button">Sign out</button>
  <section>
    <h2>Resolver settings</h2>
    <form id="config">
      <label for="upstream">Upstream IP and port</label><input id="upstream" required placeholder="1.1.1.1:53">
      <label for="subscriptions">Filter subscriptions, one HTTPS URL per line</label><textarea id="subscriptions"></textarea>
      <h2>Network-wide blocked services</h2>
      <div id="globalServices"></div>
      <h2>Named clients</h2>
      <div id="clients"></div>
      <button id="addClient" type="button">Add client</button>
      <label for="rules">Custom filter rules</label><textarea id="rules"></textarea>
      <button>Apply settings and refresh lists</button>
    </form>
    <p id="status" role="status"></p>
  </section>
  <section>
    <h2>Recent queries</h2>
    <p id="dropped"></p>
    <table><thead><tr><th>Time</th><th>Domain</th><th>Client</th><th>Decision</th></tr></thead><tbody id="queries"></tbody></table>
  </section>
</main>
<script>
const el = id => document.getElementById(id);
const message = text => el('message').textContent = text;
let needsSetup;
let timer;
let supportedTags = [];
let supportedServices = [];
const days = ['Sunday','Monday','Tuesday','Wednesday','Thursday','Friday','Saturday'];
function serviceEditor(policy) {
  const editor = document.createElement('details');
  editor.className = 'services';
  const summary = document.createElement('summary');
  summary.textContent = 'Blocked services';
  const choices = document.createElement('div');
  choices.className = 'service-choices';
  const searchLabel = document.createElement('label');
  searchLabel.textContent = 'Find a service';
  const search = document.createElement('input');
  search.type = 'search';
  searchLabel.append(search);
  for (const service of supportedServices) {
    const label = document.createElement('label');
    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox';
    checkbox.value = service;
    checkbox.checked = policy?.services.includes(service) ?? false;
    label.append(checkbox, service);
    choices.append(label);
  }
  search.oninput = () => {
    const term = search.value.trim().toLowerCase();
    for (const label of choices.children)
      label.hidden = !label.textContent.toLowerCase().includes(term);
  };
  choices.classList.add('tags');
  const zoneLabel = document.createElement('label');
  zoneLabel.textContent = 'Time zone (e.g. America/Los_Angeles or UTC)';
  const zone = document.createElement('input');
  zone.className = 'service-zone';
  zone.value = policy?.timeZone ?? Intl.DateTimeFormat().resolvedOptions().timeZone ?? 'UTC';
  zoneLabel.append(zone);
  const hint = document.createElement('p');
  hint.textContent = 'Enter a daily pause in 24-hour time. Blank days block all day. Use 24:00 for midnight at the end of the day.';
  editor.append(summary, searchLabel, choices, zoneLabel, hint);
  const format = minute => String(Math.floor(minute / 60)).padStart(2,'0') + ':' + String(minute % 60).padStart(2,'0');
  for (const [day, name] of days.entries()) {
    const label = document.createElement('label');
    label.textContent = name;
    const pause = policy?.pauses.find(item => item.day === day);
    const window = document.createElement('input');
    window.className = 'service-pause';
    window.placeholder = '09:00-17:00';
    window.value = pause ? format(pause.start) + '-' + format(pause.end) : '';
    label.append(window);
    editor.append(label);
  }
  return editor;
}
function readServicePolicy(editor) {
  const services = Array.from(editor.querySelectorAll('input:checked'), input => input.value);
  if (!services.length) return null;
  const timeZone = editor.querySelector('.service-zone').value.trim();
  const pauses = [];
  for (const [day, input] of Array.from(editor.querySelectorAll('.service-pause')).entries()) {
    if (!input.value.trim()) continue;
    const match = /^(\d{2}):([0-5]\d)\s*-\s*(\d{2}):([0-5]\d)$/.exec(input.value.trim());
    if (!match) throw Error('Enter the ' + days[day] + ' pause as HH:MM-HH:MM.');
    const start = Number(match[1]) * 60 + Number(match[2]);
    const end = Number(match[3]) * 60 + Number(match[4]);
    if (start >= end || end > 1440) throw Error('Enter a valid ' + days[day] + ' pause.');
    pauses.push({day,start,end});
  }
  return {services,timeZone,pauses};
}
async function write(path, value) {
  const response = await fetch(path, {method:'POST', headers:{'Content-Type':'application/json','X-Dns-Admin':'1'}, body:JSON.stringify(value)});
  if (!response.ok) throw Error(response.status === 401 ? 'Sign-in failed or expired.' : response.status === 429 ? 'Too many attempts. Try again in a minute.' : (await response.text()).slice(0,250));
}
function addClient(client) {
  const row = document.createElement('fieldset');
  const nameLabel = document.createElement('label');
  nameLabel.textContent = 'Client name';
  const name = document.createElement('input');
  name.required = true;
  name.value = client?.name ?? '';
  nameLabel.append(name);
  const addressLabel = document.createElement('label');
  addressLabel.textContent = 'IP addresses or CIDR ranges, separated by commas';
  const addresses = document.createElement('input');
  addresses.required = true;
  addresses.value = client?.addresses.join(', ') ?? '';
  addressLabel.append(addresses);
  const tagEditor = document.createElement('details');
  const summary = document.createElement('summary');
  summary.textContent = 'Tags';
  const tags = document.createElement('div');
  tags.className = 'tags';
  for (const tag of supportedTags) {
    const label = document.createElement('label');
    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox';
    checkbox.value = tag;
    checkbox.checked = client?.tags?.includes(tag) ?? false;
    label.append(checkbox, tag);
    tags.append(label);
  }
  tagEditor.className = 'tag-editor';
  tagEditor.append(summary, tags);
  const remove = document.createElement('button');
  remove.type = 'button';
  remove.textContent = 'Remove client';
  remove.onclick = () => row.remove();
  const modeLabel = document.createElement('label');
  modeLabel.textContent = 'Service blocking';
  const mode = document.createElement('select');
  mode.className = 'service-mode';
  mode.add(new Option('Use network settings', 'global'));
  mode.add(new Option('Use custom settings', 'custom'));
  mode.add(new Option('Turn off for this client', 'off'));
  mode.value = !client || client.useGlobalServices ? 'global' : client.servicePolicy ? 'custom' : 'off';
  modeLabel.append(mode);
  const editor = serviceEditor(client?.servicePolicy);
  const updateMode = () => {
    editor.hidden = mode.value !== 'custom';
    if (!editor.hidden) editor.open = true;
  };
  mode.onchange = updateMode;
  updateMode();
  row.append(nameLabel, addressLabel, tagEditor, modeLabel, editor, remove);
  el('clients').append(row);
}
async function show() {
  clearInterval(timer);
  needsSetup = (await (await fetch('/api/setup')).json()).needsSetup;
  const response = await fetch('/api/config');
  el('admin').hidden = !response.ok;
  el('login').hidden = response.ok;
  el('setup').hidden = !needsSetup;
  el('signIn').textContent = needsSetup ? 'Set up administrator' : 'Sign in';
  el('password').autocomplete = needsSetup ? 'new-password' : 'current-password';
  if (!response.ok) return;
  const config = await response.json();
  const {settings} = config;
  supportedTags = config.supportedTags;
  supportedServices = config.supportedServices;
  el('globalServices').replaceChildren(serviceEditor(settings.globalServicePolicy));
  el('upstream').value = settings.upstream;
  el('subscriptions').value = settings.subscriptions.join('\n');
  el('rules').value = settings.customRules;
  el('clients').replaceChildren();
  for (const client of settings.clients ?? []) addClient(client);
  await refresh();
  timer = setInterval(() => refresh().catch(error => message(error.message)), 3000);
}
async function refresh() {
  const [config, queries] = await Promise.all([fetch('/api/config'),fetch('/api/queries')]);
  if (config.status === 401) return show();
  if (!config.ok || !queries.ok) throw Error('Could not refresh the dashboard.');
  const {status} = await config.json();
  el('status').textContent = status.message + ' | ' + status.rules + ' active rules | ' + status.unsupported + ' unsupported lines';
  const data = await queries.json();
  el('dropped').textContent = data.dropped ? data.dropped + ' log entries dropped during contention.' : '';
  const rows = data.queries.slice(0,100).map(query => {
    const row = document.createElement('tr');
    const client = query.clientName ? query.clientName + ' (' + query.client + ')' : query.client;
    for (const value of [new Date(query.time).toLocaleTimeString(),query.domain,client,query.decision])
      row.insertCell().textContent = value;
    return row;
  });
  el('queries').replaceChildren(...rows);
}
el('login').onsubmit = async event => {
  event.preventDefault();
  try {
    await write(needsSetup ? '/api/setup' : '/api/login', {code:el('code').value,password:el('password').value});
    el('login').reset();
    message('');
    await show();
  } catch (error) { message(error.message); }
};
el('addClient').onclick = () => addClient(null);
el('config').onsubmit = async event => {
  event.preventDefault();
  try {
    const clients = Array.from(el('clients').children,row => {
      const [name, addresses] = row.querySelectorAll('input');
      const tags = Array.from(row.querySelectorAll('.tag-editor input:checked'), checkbox => checkbox.value);
      const mode = row.querySelector('.service-mode').value;
      const servicePolicy = mode === 'custom' ? readServicePolicy(row.querySelector('.services')) : null;
      if (mode === 'custom' && !servicePolicy) throw Error('Select a blocked service for ' + name.value.trim() + '.');
      return {name:name.value.trim(), addresses:addresses.value.split(',').map(value => value.trim()).filter(Boolean), tags,
        useGlobalServices:mode === 'global', servicePolicy};
    });
    const globalServicePolicy = readServicePolicy(el('globalServices').firstElementChild);
    await write('/api/config', {upstream:el('upstream').value.trim(),subscriptions:el('subscriptions').value.split(/\r?\n/).map(line => line.trim()).filter(Boolean),customRules:el('rules').value,clients,globalServicePolicy});
    message('Update queued.');
    await refresh();
  } catch (error) { message(error.message); }
};
el('signOut').onclick = async () => {
  try { await write('/api/logout',{}); message(''); await show(); } catch (error) { message(error.message); }
};
show().catch(error => message(error.message));
</script>
</body>
</html>
""";
}
