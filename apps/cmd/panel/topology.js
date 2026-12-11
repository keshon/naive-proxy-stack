'use strict';

function topologyModel(config, routes) {
  const roleLabels = { client: 'Client', relay: 'Relay', exit: 'Exit' };
  const attached = new Set(routes.map(route => 'exit:' + route.exitId));
  const nodes = new Map(config.nodes.map(node => [node.id, {
    ...node, type: roleLabels[node.role], column: node.role === 'relay' ? 1 : 0, status: node.policy,
    unattached: node.role === 'exit' && !attached.has(node.id),
  }]));
  const aliases = new Map();
  const primaryByHost = new Map();
  for (const node of nodes.values()) {
    if (node.type !== 'Relay' || node.status?.relay?.address) continue;
    const host = node.address.split(':')[0];
    if (!primaryByHost.has(host) || node.address.endsWith(':443')) primaryByHost.set(host, node);
  }
  for (const node of nodes.values()) {
    const host = node.status?.relay?.address;
    if (!host) continue;
    const primary = primaryByHost.get(host);
    if (!primary || routes.some(route => route.hops.includes(primary.address) && route.hops.includes(node.address))) continue;
    aliases.set(node.id, primary.id);
    primary.endpoints = [...(primary.endpoints ?? [primary.address]), node.address];
    primary.managedEndpoint = node;
    nodes.delete(node.id);
  }
  const links = new Map();
  const paths = routes.map(route => {
    const id = 'exit:' + route.exitId;
    const relays = route.hops.map((hop, index) => {
      const endpoint = 'relay:' + hop;
      const key = aliases.get(endpoint) ?? endpoint;
      const node = nodes.get(key);
      node.column = Math.max(node.column, index + 1);
      return key;
    });
    const ordered = ['device', ...relays, id];
    for (let index = 1; index < ordered.length; index++) {
      const link = [ordered[index - 1], ordered[index]];
      links.set(JSON.stringify(link), link);
    }
    return { ...route, ordered, protocols: ['NaïveProxy'] };
  });

  const lastColumn = Math.max(0, ...Array.from(nodes.values(), node => node.column)) + 1;
  for (const node of nodes.values()) {
    if (node.type === 'Exit') node.column = lastColumn;
  }
  const firstEdges = new Map();
  for (const path of paths) {
    const first = path.ordered[1];
    firstEdges.set(first, (firstEdges.get(first) ?? 0) + 1);
  }
  const captions = new Map();
  for (const path of paths) {
    const [, first, second] = path.ordered;
    if (firstEdges.get(first) === 1) captions.set(JSON.stringify(['device', first]), path.label);
    else if (path.ordered.length === 3) captions.set(JSON.stringify([first, second]), path.label);
  }
  return { nodes, links: [...links.values()], paths, captions };
}

function createPanelTopology(root, { escape, icon, configure }) {
  const $ = selector => root.querySelector(selector);
  const surface = $('#graph-surface');
  const drawer = $('#graph-drawer');
  const fullScreenDrawer = matchMedia('(max-width: 680px)');
  const canvas = $('#graph-nodes');
  const wires = $('#wires');
  const draftBar = document.querySelector('#graph-draft');
  const draftList = draftBar.querySelector('#graph-draft-hops');
  const draftStatus = draftBar.querySelector('#graph-draft-status');
  const undoDraft = draftBar.querySelector('#graph-draft-undo');
  const reviewDraft = draftBar.querySelector('#graph-draft-review');
  const camera = createTopologyCamera(root);
  const captionMetrics = document.createElement('canvas').getContext('2d');
  const glyphs = { Client: 'device', Relay: 'relay', Exit: 'server' };
  const elements = new Map();
  const lanes = new Map();
  let graph;
  let selected = null;
  let draft = null;

  for (const [id, glyph] of [['zoom-in', 'plus'], ['zoom-out', 'minus'], ['fit-graph', 'fit'], ['close-graph-node', 'close']]) {
    $(`#${id}`).innerHTML = icon(glyph);
  }

  function drawWires() {
    if (root.hidden || !graph || !surface.offsetWidth) return;
    const connections = graph.links.map(link => {
      const [from, to] = link;
      const lane = lanes.get(link);
      return {
        from: elements.get(from).querySelector('.out'),
        to: elements.get(to).querySelector('.in'),
        label: graph.captions.get(JSON.stringify(link)),
        lane: lane === undefined ? undefined : lane > 0 ? lane : canvas.offsetHeight + lane,
      };
    });
    if (draft) {
      const path = draftPath();
      path.slice(1).forEach((to, i) => {
        connections.push({
          from: elements.get(path[i]).querySelector('.out'),
          to: elements.get(to).querySelector('.in'),
          kind: 'draft',
        });
      });
    }
    drawTopologyWires(wires, connections, camera.scale);
  }

  function describe(id) {
    const node = graph.nodes.get(id);
    return node.type === 'Relay' && node.name === 'Relay' ? node.address : node.name;
  }

  function draftPath() {
    return ['device', ...draft.hops, ...(draft.exit ? [draft.exit] : [])];
  }

  function renderDraft(message) {
    draftBar.hidden = !draft;
    root.toggleAttribute('data-drafting', Boolean(draft));
    const path = draft ? draftPath() : [];
    const included = new Set(path);
    for (const [id, card] of elements) {
      const node = graph.nodes.get(id);
      const button = card.querySelector('button');
      card.toggleAttribute('data-draft-node', included.has(id));
      if (draft) {
        const available = node.type === 'Relay' || graph.draftExits.has(id);
        button.setAttribute('aria-disabled', String(!available));
        button.setAttribute('aria-pressed', String(included.has(id)));
      } else {
        button.removeAttribute('aria-disabled');
        button.removeAttribute('aria-pressed');
      }
    }
    draftList.innerHTML = path.map(id => `<li><span>${escape(describe(id))}</span></li>`).join('');
    draftStatus.textContent = draft ? message ?? (draft.exit
      ? 'Configure ports before saving.'
      : draft.hops.length ? 'Select another relay or an exit.' : 'Select the first relay.') : '';
    undoDraft.disabled = path.length < 2;
    reviewDraft.disabled = !draft?.exit || !draft.hops.length;
    drawWires();
  }

  function pickDraftNode(id) {
    const node = graph.nodes.get(id);
    if (node.type === 'Relay') {
      if (draft.hops.includes(id)) {
        renderDraft('This relay is already in the draft.');
        return;
      }
      if (draft.hops.length === 8) {
        renderDraft('A route supports up to eight relays.');
        return;
      }
      draft.hops.push(id);
    } else if (graph.draftExits.has(id)) {
      if (!draft.hops.length) {
        renderDraft('Select at least one relay first.');
        return;
      }
      draft.exit = id;
    } else {
      return;
    }
    renderDraft();
  }

  function stopDraft() {
    draft = null;
    renderDraft();
    document.querySelector('#compose-route').focus({ preventScroll: true });
  }

  draftBar.querySelector('#graph-draft-cancel').onclick = stopDraft;
  undoDraft.onclick = () => {
    if (draft.exit) draft.exit = '';
    else draft.hops.pop();
    renderDraft();
    if (undoDraft.disabled) canvas.querySelector('[data-graph-node^="relay:"]')?.focus();
  };
  reviewDraft.onclick = () => {
    const hops = draft.hops.map(id => graph.nodes.get(id).address);
    const exitId = draft.exit.slice('exit:'.length);
    stopDraft();
    configure(hops, exitId);
  };

  function policyStatus(status) {
    if (!status) return '';
    if (!status.online) return status.published ? 'Node has not checked in recently' : 'Waiting for the node to connect';
    if (status.pending) return 'Waiting for the relay to apply the requested upstream';
    if (status.applied === status.published) return `Applied policy ${status.applied}`;
    return `Applied ${status.applied || 'none'}, published ${status.published}`;
  }

  function nodeCard(node, row) {
    const incoming = graph.links.some(([, to]) => to === node.id);
    const outgoing = graph.links.some(([from]) => from === node.id);
    const protocols = new Set(graph.paths.filter(route => route.ordered.includes(node.id))
      .flatMap(route => route.protocols));
    const element = document.createElement('div');
    element.className = 'graph-node';
    element.style.gridArea = `${row} / ${node.column + 1} / span 2`;
    element.innerHTML = `
      <button class="node-open" type="button" aria-controls="graph-drawer" aria-expanded="false">
        <span class="node-head">
          <span class="node-icon">${icon(glyphs[node.type])}</span>
          <span class="graph-node-heading"><strong>${escape(node.name)}</strong>
            ${node.address ? `<small>${escape(node.address)}</small>` : ''}
          </span>
        </span>
        <span class="node-ports node-protocols">
          ${[...protocols].map(protocol => `<span>${escape(protocol)}</span>`).join('')}
          ${node.unattached ? '<span>No route</span>' : ''}
        </span>
      </button>
      ${node.type !== 'Client' ? `<span class="port in" data-connected="${incoming}" aria-hidden="true"></span>` : ''}
      ${outgoing || node.type === 'Relay' ? `<span class="port out" data-connected="${outgoing}" aria-hidden="true"></span>` : ''}`;
    element.querySelector('button').dataset.graphNode = node.id;
    return element;
  }

  function buildNodes() {
    const columns = new Map();
    for (const node of graph.nodes.values()) {
      if (!columns.has(node.column)) columns.set(node.column, []);
      columns.get(node.column).push(node);
    }
    const columnsCount = Math.max(...columns.keys()) + 1;
    const rows = Math.max(...Array.from(columns.values(), nodes => nodes.length));
    canvas.style.setProperty('--graph-columns', columnsCount);
    canvas.style.setProperty('--graph-rows', rows * 2);

    const graphGap = parseFloat(getComputedStyle(canvas).getPropertyValue('--graph-gap'));
    captionMetrics.font = getComputedStyle(wires).getPropertyValue('--wire-caption-font');
    const entryLabels = graph.links.filter(([from, to]) => from === 'device' && graph.nodes.get(to).column === 1);
    const labelWidth = Math.max(0, ...entryLabels.map(link => captionMetrics.measureText(graph.captions.get(JSON.stringify(link)) ?? '').width));
    // Reserve room beside Device without widening every gap in a long chain.
    const extraSpace = Math.max(0, Math.ceil(labelWidth + 26 - graphGap));
    canvas.style.setProperty('--graph-label-space', extraSpace + 'px');
    const onwardLabels = graph.links.filter(([from, to]) => from !== 'device' &&
      graph.nodes.get(to).column === graph.nodes.get(from).column + 1);
    const onwardWidth = Math.max(0, ...onwardLabels.map(link => captionMetrics.measureText(graph.captions.get(JSON.stringify(link)) ?? '').width));
    canvas.style.setProperty('--graph-port-gap', Math.max(graphGap, Math.ceil(onwardWidth + 26)) + 'px');

    elements.clear();
    for (const nodes of columns.values()) {
      nodes.forEach((node, index) => {
        const row = rows - nodes.length + index * 2 + 1;
        elements.set(node.id, nodeCard(node, row));
      });
    }
    // Long edges use the top and bottom gutters so they never pass behind a relay.
    lanes.clear();
    const bypasses = graph.links.filter(([from, to]) => graph.nodes.get(to).column - graph.nodes.get(from).column > 1);
    const topCount = Math.ceil(bypasses.length / 2);
    const bottomCount = bypasses.length - topCount;
    for (const [index, link] of bypasses.entries()) {
      const offset = 12 * (index < topCount ? index + 1 : -(index - topCount + 1));
      lanes.set(link, offset);
    }
    canvas.style.setProperty('--graph-top', 18 + topCount * 12 + 'px');
    canvas.style.setProperty('--graph-bottom', 18 + bottomCount * 12 + 'px');
    canvas.replaceChildren(...elements.values());
  }

  function routeItem(route) {
    const action = route.hops.length && !graph.enrolled ? 'Edit route' : 'Rename profile';
    const hops = route.ordered.map(id => `<li><span${id === selected ? ' data-highlight' : ''}>${escape(describe(id))}</span></li>`);
    return `<li>
      <div class="route-heading">
        <strong>${escape(route.label)}</strong>
        <div class="route-heading-actions">
          <button class="icon-btn route-edit" type="button" data-route-edit="${escape(route.id)}" aria-label="${action} ${escape(route.label)}" title="${action}">${icon('edit')}</button>
          ${route.hops.length && route.id !== 'relay' ? `<button class="icon-btn route-edit" type="button" data-route-remove="${escape(route.id)}" aria-label="Remove route ${escape(route.label)}" title="Remove route">${icon('trash')}</button>` : ''}
        </div>
      </div>
      <div class="route-protocols" role="group" aria-label="Protocols">
        ${route.protocols.map(protocol => `<span>${escape(protocol)}</span>`).join('')}
      </div>
      <ol class="route-path" aria-label="Full hop order">${hops.join('')}</ol>
    </li>`;
  }

  function renderDrawer() {
    for (const [id, card] of elements) {
      card.querySelector('button').setAttribute('aria-expanded', String(id === selected));
    }
    drawer.hidden = !selected;
    surface.inert = Boolean(selected && fullScreenDrawer.matches);
    if (!selected) return;

    const node = graph.nodes.get(selected);
    $('#graph-node-title').textContent = node.name;
    $('#graph-node-type').textContent = node.name === node.type ? node.address : node.type;
    $('#graph-node-icon').innerHTML = icon(glyphs[node.type]);
    const status = policyStatus(node.status);
    const facts = [
      [node.endpoints ? 'Endpoints' : 'Endpoint',
        node.endpoints?.join(', ') || (node.name !== node.type && node.address)],
      ['Managed port', node.managedEndpoint && policyStatus(node.managedEndpoint.status)],
      ['Policy', status],
      ['Active upstream', node.status?.activeUpstream],
      ['Desired upstream', node.status?.pending && node.status.relay?.upstream],
      ['Preparing identity for', node.status?.preparingFor],
      ['Prepared identity for', node.status?.preparedFor],
    ].filter(([, value]) => value);
    $('#graph-node-connections').innerHTML = facts.map(([key, value]) => `<div><dt>${key}</dt><dd>${escape(value)}</dd></div>`).join('');
    const paths = graph.paths.filter(route => route.ordered.includes(selected));
    $('#graph-route-count').textContent = `(${paths.length})`;
    $('#graph-routes-empty').hidden = paths.length !== 0;
    $('#graph-routes').innerHTML = paths.map(routeItem).join('');
    const actions = $('#graph-node-actions');
    actions.hidden = selected === 'device';
    if (actions.hidden) {
      actions.replaceChildren();
      return;
    }
    const rename = `<button type="button" data-node-rename="${escape(selected)}" data-node-name="${escape(node.name)}">Rename server</button>`;
    let primary = '';
    let secondary = rename;
    if (node.type === 'Relay') {
      primary = `<button class="btn primary" type="button" data-compose-hop="${escape(node.address)}" aria-label="Add route from ${escape(node.name)}">Add route</button>`;
      if (graph.reconnect) {
        secondary = `<button type="button" data-reconnect-hop="${escape(node.address)}">Reconnect</button>` + secondary;
      }
      if (node.status?.relay?.upstream) {
        secondary += `<button type="button" data-relay-upstream="${escape(node.status.id)}">Change upstream</button>`;
      } else if (graph.registration && paths.some(route => route.hops[0] === node.address)) {
        secondary += `<button type="button" data-register-relay="${escape(node.address)}">Register relay</button>`;
      }
    } else if (node.unattached) {
      primary = `<button class="btn primary" type="button" data-attach-exit="${escape(node.status.id)}">Add direct route</button>`;
    }
    actions.innerHTML = primary
      ? `<details class="node-actions-menu">
          <summary class="icon-btn header-btn" aria-label="More server actions" title="More server actions">${icon('more')}</summary>
          <div class="node-actions-list">${secondary}</div>
        </details>${primary}`
      : rename;
    if (!primary) actions.firstElementChild.className = 'btn';
  }

  function select(id, focus = true) {
    if (!graph?.nodes.has(id)) return;
    selected = id;
    renderDrawer();
    if (focus) {
      drawer.querySelector('.drawer-body').scrollTop = 0;
      $('#graph-node-title').focus({ preventScroll: true });
      camera.reveal(elements.get(id).querySelector('button'));
    }
  }

  function close() {
    const button = elements.get(selected)?.querySelector('button');
    camera.stop();
    selected = null;
    renderDrawer();
    button?.focus({ preventScroll: true });
  }

  $('#close-graph-node').onclick = close;
  const actions = $('#graph-node-actions');
  actions.addEventListener('click', event => {
    const menu = event.target.closest('.node-actions-list')?.parentElement;
    if (menu && event.target.closest('button')) {
      menu.open = false;
      menu.querySelector('summary').focus();
    }
  });
  actions.addEventListener('focusout', event => {
    const menu = event.target.closest('.node-actions-menu');
    if (menu && !menu.contains(event.relatedTarget)) menu.open = false;
  });
  fullScreenDrawer.addEventListener('change', () => {
    surface.inert = Boolean(selected && fullScreenDrawer.matches);
  });
  document.addEventListener('keydown', event => {
    if (event.key !== 'Escape' || root.hidden || document.querySelector('dialog[open]')) return;
    if (draft) {
      stopDraft();
      return;
    }
    if (!selected) return;
    const menu = actions.querySelector('details[open]');
    if (menu) {
      menu.open = false;
      menu.querySelector('summary').focus();
      return;
    }
    close();
  });
  canvas.addEventListener('click', event => {
    const button = event.target.closest('[data-graph-node]');
    if (!button) return;
    if (draft) {
      pickDraftNode(button.dataset.graphNode);
      return;
    }
    if (selected === button.dataset.graphNode) close();
    else select(button.dataset.graphNode);
  });
  new ResizeObserver(() => {
    if (root.hidden || !surface.offsetWidth) return;
    camera.resize();
    drawWires();
  }).observe(surface);

  return {
    startDraft(firstHop) {
      if (!graph) return;
      selected = null;
      renderDrawer();
      camera.stop();
      draft = { hops: firstHop ? [firstHop] : [], exit: '' };
      renderDraft();
      const firstRelay = graph.nodes.get(firstHop) ?? [...graph.nodes.values()].find(node => node.type === 'Relay');
      if (firstRelay) elements.get(firstRelay.id).querySelector('button').focus({ preventScroll: true });
    },
    set(config, routes, draftExits) {
      const opening = root.hidden;
      graph = topologyModel(config, routes);
      graph.enrolled = Boolean(config.enrollment);
      graph.draftExits = new Set(draftExits);
      if (draft) {
        draft.hops = draft.hops.filter(id => graph.nodes.has(id));
        if (!graph.draftExits.has(draft.exit)) draft.exit = '';
      }
      graph.registration = config.nodeRegistration && !config.nodeStatusUnavailable;
      graph.reconnect = Boolean(config.enrollment && config.nodes.some(node =>
        node.policy?.relayPort && routes.some(route => route.exitId === node.policy.id && !route.hops.length)));
      if (!graph.nodes.has(selected)) selected = null;
      root.hidden = false;
      buildNodes();
      renderDrawer();
      camera.resize({ fit: opening });
      renderDraft();
    },
    clear() {
      root.hidden = true;
      selected = null;
      graph = null;
      draft = null;
      draftBar.hidden = true;
      root.removeAttribute('data-drafting');
      elements.clear();
      canvas.replaceChildren();
      wires.replaceChildren();
      drawer.hidden = true;
      surface.inert = false;
      $('#graph-node-connections').replaceChildren();
      $('#graph-routes').replaceChildren();
      $('#graph-node-actions').replaceChildren();
      camera.reset();
    },
    showRoute(id) {
      const route = graph?.paths.find(path => path.id === id);
      if (!route) return;
      select(route.ordered[0]);
      $('#graph-routes').querySelector(`[data-route-edit="${CSS.escape(id)}"]`)?.focus();
    },
  };
}
