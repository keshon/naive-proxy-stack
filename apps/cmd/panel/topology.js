'use strict';

function nodeEndpoints(node) {
  return node.endpoints ?? (node.address ? [node.address] : ['']);
}

function topologyModel(config, routes) {
  const roleLabels = { client: 'Client', relay: 'Relay', exit: 'Exit' };
  const attached = new Set(routes.map(route => 'exit:' + route.exitId));
  const nodes = new Map(config.nodes.map(node => [node.id, {
    ...node, type: roleLabels[node.role], column: node.role === 'relay' ? 1 : 0, status: node.policy,
    unattached: node.role === 'exit' && !attached.has(node.id),
  }]));
  const aliases = new Map();
  const groups = new Map();
  const serverGroups = new Map();
  const relays = [...nodes.values()].filter(node => node.type === 'Relay').sort((a, b) =>
    Number(b.address.endsWith(':443')) - Number(a.address.endsWith(':443')) ||
    Number(Boolean(a.status?.relay?.address)) - Number(Boolean(b.status?.relay?.address)));
  for (const node of relays) {
    const host = node.address.slice(0, node.address.lastIndexOf(':'));
    const peers = groups.get(host) ?? [];
    const sameServer = serverGroups.get(node.status?.id) ?? [];
    const candidates = [...new Set([...peers, ...sameServer])];
    const primary = candidates.find(card => !routes.some(route =>
      route.hops.includes(node.address) && nodeEndpoints(card).some(address => route.hops.includes(address))));
    if (!primary) {
      groups.set(host, [...peers, node]);
      if (node.status?.id) serverGroups.set(node.status.id, [...sameServer, node]);
      continue;
    }
    if (!peers.includes(primary)) groups.set(host, [...peers, primary]);
    if (node.status?.id && !sameServer.includes(primary)) serverGroups.set(node.status.id, [...sameServer, primary]);
    aliases.set(node.id, primary.id);
    primary.endpoints = [...nodeEndpoints(primary), node.address];
    if (node.status?.relay?.address) primary.managedEndpoint = node;
    nodes.delete(node.id);
  }
  for (const node of nodes.values()) {
    node.endpoints?.sort((a, b) => Number(a.slice(a.lastIndexOf(':') + 1)) - Number(b.slice(b.lastIndexOf(':') + 1)));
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
    const endpoints = ['', ...route.hops, nodes.get(id)?.address ?? ''];
    const edges = ordered.slice(1).map((to, i) => {
      const link = [ordered[i], to, endpoints[i], endpoints[i + 1]];
      const key = JSON.stringify(link);
      links.set(key, link);
      return key;
    });
    return { ...route, ordered, endpoints, edges };
  });

  const lastColumn = Math.max(0, ...Array.from(nodes.values(), node => node.column)) + 1;
  for (const node of nodes.values()) {
    if (node.type === 'Exit') node.column = lastColumn;
  }
  const edgeUse = new Map();
  for (const { edges } of paths) {
    for (const key of edges) edgeUse.set(key, (edgeUse.get(key) ?? 0) + 1);
  }
  const captions = new Map();
  for (const path of paths) {
    const key = path.edges.find(edge => edgeUse.get(edge) === 1);
    if (key) captions.set(key, path.label);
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
  let portRoutes = [];
  let pinned = false;
  const timings = new Map();
  const focusBar = $('#graph-route-focus');
  const routeChoice = $('#graph-route-choice');
  const latency = $('#graph-route-latency');
  const clearHighlight = $('#graph-route-clear');
  clearHighlight.innerHTML = icon('close');
  clearHighlight.onclick = () => highlightRoutes([]);
  routeChoice.onchange = () => {
    pinned = true;
    updateHighlight();
  };

  function routesAtPort(row) {
    const { portNode, endpoint } = row.dataset;
    return graph.paths.filter(route => route.ordered.some((id, i) => id === portNode && route.endpoints[i] === endpoint));
  }

  function timingText(id) {
    const result = timings.get(id);
    return result?.milliseconds !== undefined ? result.milliseconds + ' ms' : result?.status ?? '';
  }

  function updateHighlight() {
    focusBar.hidden = !portRoutes.length;
    latency.textContent = routeChoice.value ? timingText(routeChoice.value) : '';
    drawWires();
  }

  function highlightRoutes(routes, lock = false) {
    portRoutes = routes;
    pinned = lock && Boolean(routes.length);
    const options = routes.map(route => new Option(route.label, route.id));
    if (routes.length > 1) options.unshift(new Option('All routes (' + routes.length + ')', ''));
    routeChoice.replaceChildren(...options);
    updateHighlight();
  }

  for (const [id, glyph] of [['zoom-in', 'plus'], ['zoom-out', 'minus'], ['fit-graph', 'fit'], ['close-graph-node', 'close']]) {
    $(`#${id}`).innerHTML = icon(glyph);
  }

  function port(id, side, address = graph.nodes.get(id).address ?? '') {
    const index = nodeEndpoints(graph.nodes.get(id)).indexOf(address);
    return elements.get(id).querySelector(`.${side}[data-port-row="${index}"]`);
  }

  function drawWires() {
    if (root.hidden || !graph || !surface.offsetWidth) return;
    const activeRoutes = routeChoice.value ? portRoutes.filter(route => route.id === routeChoice.value) : portRoutes;
    const activeEdges = new Set(activeRoutes.flatMap(route => route.edges));
    const connections = graph.links.map(link => {
      const [from, to, source, destination] = link;
      const key = JSON.stringify(link);
      const lane = lanes.get(link);
      return {
        from: port(from, 'out', source),
        to: port(to, 'in', destination),
        kind: activeEdges.size ? (activeEdges.has(key) ? 'highlighted' : 'muted') : 'current',
        label: activeEdges.size ? undefined : graph.captions.get(key),
        lane: lane === undefined ? undefined : lane > 0 ? lane : canvas.offsetHeight + lane,
      };
    });
    if (draft) {
      const path = draftPath();
      path.slice(1).forEach((to, i) => {
        connections.push({
          from: port(path[i], 'out'),
          to: port(to, 'in'),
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
    const element = document.createElement('div');
    element.className = 'graph-node';
    element.style.gridArea = `${row} / ${node.column + 1} / span 2`;
    element.innerHTML = `
      <button class="node-open" type="button" aria-controls="graph-drawer" aria-expanded="false">
        <span class="node-head">
          <span class="node-icon">${icon(glyphs[node.type])}</span>
          <span class="graph-node-heading"><strong>${escape(node.name)}</strong></span>
        </span>
      </button>
        ${nodeEndpoints(node).map((address, index) => {
          const incoming = graph.links.some(([, to, , destination]) => to === node.id && destination === address);
          const outgoing = graph.links.some(([from, , source]) => from === node.id && source === address);
          const dot = (side, connected) => `<span class="port ${side}" data-port-row="${index}" data-connected="${connected}" aria-hidden="true"></span>`;
          const connected = incoming || outgoing;
          const tag = connected ? 'button' : 'span';
          return `<${tag} class="node-endpoint-row"${connected ? ` type="button" data-port-node="${escape(node.id)}" data-endpoint="${escape(address)}" aria-label="Routes at ${escape(address || node.name)}"` : ''}>
            ${node.type !== 'Client' ? dot('in', incoming) : ''}
            ${address || node.unattached ? `<span class="node-endpoint-address">${escape(address || 'No route')}</span>` : ''}
            ${node.type !== 'Exit' ? dot('out', outgoing) : ''}
          </${tag}>`;
        }).join('')}`;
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
    const action = route.hops.length && !graph.enrolled ? 'Edit route' : 'Rename route';
    const hops = route.ordered.map(id => `<li><button type="button" class="route-crumb"
      data-route-node="${escape(id)}"${id === selected ? ' data-highlight aria-current="step"' : ''}>
      ${escape(describe(id))}</button></li>`);
    return `<li>
      <div class="route-heading">
        <div class="route-title"><strong>${escape(route.label)}</strong>
          <output class="route-timing" title="HTTPS time from master" data-route-timing="${escape(route.id)}">${escape(timingText(route.id))}</output>
        </div>
        <details class="node-actions-menu route-actions">
          <summary class="icon-btn route-menu-toggle" aria-label="Actions for ${escape(route.label)}" title="Route actions">${icon('more')}</summary>
          <div class="node-actions-list">
            <button type="button" data-route-edit="${escape(route.id)}">${icon('edit')}${action}</button>
            ${route.hops.length && route.id !== 'relay' ? `<button type="button" data-route-remove="${escape(route.id)}">${icon('trash')}Remove route</button>` : ''}
          </div>
        </details>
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
    $('#graph-node-type').textContent = node.name === node.type ? '' : node.type;
    $('#graph-node-icon').innerHTML = icon(glyphs[node.type]);
    const status = policyStatus(node.status);
    const facts = [
      ['Managed port', node.managedEndpoint && policyStatus(node.managedEndpoint.status)],
      ['Policy', status],
      ['Active upstream', node.status?.activeUpstream],
      ['Desired upstream', node.status?.pending && node.status.relay?.upstream],
      ['Preparing identity for', node.status?.preparingFor],
      ['Prepared identity for', node.status?.preparedFor],
    ].filter(([, value]) => value);
    const addresses = nodeEndpoints(node).filter(Boolean);
    const endpointRow = addresses.length ? `<div><dt>${addresses.length > 1 ? 'Endpoints' : 'Endpoint'}</dt>
      <dd><ul class="endpoint-list">${addresses.map(address => {
        const parts = /^(.*):(\d+)$/.exec(address);
        const chip = parts ? `<span>${escape(parts[1])}</span><span class="endpoint-port">:${escape(parts[2])}</span>` : escape(address);
        return `<li><span class="endpoint-chip">${chip}</span></li>`;
      }).join('')}</ul></dd></div>` : '';
    $('#graph-node-connections').innerHTML = endpointRow +
      facts.map(([key, value]) => `<div><dt>${key}</dt><dd>${escape(value)}</dd></div>`).join('');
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
  drawer.addEventListener('click', event => {
    const crumb = event.target.closest('[data-route-node]');
    if (crumb) {
      select(crumb.dataset.routeNode);
      return;
    }
    const menu = event.target.closest('.node-actions-list')?.parentElement;
    if (menu && event.target.closest('button')) {
      menu.open = false;
      menu.querySelector('summary').focus();
    }
  });
  drawer.addEventListener('focusout', event => {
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
    const menu = drawer.querySelector('details[open]');
    if (menu) {
      menu.open = false;
      menu.querySelector('summary').focus();
      return;
    }
    close();
  });
  canvas.addEventListener('pointerover', event => {
    const row = event.target.closest('[data-port-node]');
    if (row && !row.contains(event.relatedTarget) && !draft && !pinned && event.pointerType !== 'touch') {
      highlightRoutes(routesAtPort(row));
    }
  });
  canvas.addEventListener('pointerout', event => {
    const row = event.target.closest('[data-port-node]');
    if (row && !row.contains(event.relatedTarget) && !pinned) highlightRoutes([]);
  });
  canvas.addEventListener('click', event => {
    const row = event.target.closest('[data-port-node]');
    if (row) {
      if (draft) pickDraftNode(row.dataset.portNode);
      else highlightRoutes(routesAtPort(row), true);
      return;
    }
    const button = event.target.closest('[data-graph-node]');
    if (!button) return;
    if (draft) {
      pickDraftNode(button.dataset.graphNode);
      return;
    }
    if (selected === button.dataset.graphNode) close();
    else select(button.dataset.graphNode);
  });
  surface.addEventListener('click', event => {
    if (draft || event.target.closest('.graph-node')) return;
    if (portRoutes.length) highlightRoutes([]);
    if (selected) {
      camera.stop();
      selected = null;
      renderDrawer();
      surface.focus({ preventScroll: true });
    }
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
      highlightRoutes([]);
      draft = { hops: firstHop ? [firstHop] : [], exit: '' };
      renderDraft();
      const firstRelay = graph.nodes.get(firstHop) ?? [...graph.nodes.values()].find(node => node.type === 'Relay');
      if (firstRelay) elements.get(firstRelay.id).querySelector('button').focus({ preventScroll: true });
    },
    set(config, routes, draftExits) {
      const opening = root.hidden;
      graph = topologyModel(config, routes);
      portRoutes = [];
      pinned = false;
      focusBar.hidden = true;
      timings.clear();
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
    setTiming(id, result) {
      timings.set(id, result);
      for (const output of drawer.querySelectorAll('[data-route-timing]')) {
        if (output.dataset.routeTiming === id) output.textContent = timingText(id);
      }
      if (routeChoice.value === id) latency.textContent = timingText(id);
    },
    showRoute(id) {
      const route = graph?.paths.find(path => path.id === id);
      if (!route) return;
      select(route.ordered[0]);
      const edit = $('#graph-routes').querySelector(`[data-route-edit="${CSS.escape(id)}"]`);
      edit?.closest('details').querySelector('summary').focus();
    },
  };
}
