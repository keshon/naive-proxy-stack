'use strict';

(() => {
  const params = new URLSearchParams(location.search);
  let signedIn = params.get('state') !== 'signed-out';
  const state = params.get('state');
  const host = 'exit.example.com';
  const relay = '192.0.2.10:443';
  const routes = [
    { id: 'relay', hops: [relay], exitId: 'local' },
    { id: 'west', hops: ['192.0.2.20:443'], exitId: 'local' },
    { id: 'long-chain', hops: ['192.0.2.30:443', '192.0.2.40:443', relay], exitId: 'local' },
    { id: 'remote', hops: [], exitId: 'remote', host },
  ];
  const topology = {
    exit: 'proxy.example.com', routes,
    labels: { west: 'Via West', 'long-chain': 'Via North', remote: 'Remote direct' },
    nodeLabels: { ['relay:' + relay]: 'East', 'exit:remote': 'Remote exit' },
    enrollment: { url: 'https://proxy.example.com/relay-enroll', gateway: 'proxy.example.com:17442',
      gatewayName: 'proxy.example.com', image: 'registry.example.com/route-relay:preview' },
  };
  const users = [
    { name: 'alice', enabled: true, created: '2026-01-12' },
    { name: 'demo-user', enabled: false, created: '2026-01-15' },
  ];
  const reply = (value, status = 200) => Response.json(value, { status });
  const empty = () => new Response(null, { status: 204 });
  const profile = name => ({ link: 'naive+https://preview:example@proxy.example.com:443#' + name });

  window.fetch = async (input, options = {}) => {
    const path = String(input).replace(/^\.\//, '');
    const post = options.method === 'POST';
    const inputData = options.body ? JSON.parse(options.body) : {};
    if (path === 'session') {
      if (state === '404') return new Promise(() => {});
      if (post) { signedIn = true; return empty(); }
      return reply({ signedIn });
    }
    if (path === 'logout') { signedIn = false; return empty(); }
    if (path === 'details') return state === '503' ? new Response('Preview unavailable', { status: 503 }) : reply({ users, routeAccess: true });
    if (path === 'setup') return reply(topology);
    if (path === 'setup/exits') return reply([{ id: 'remote', relayPort: 17442, applied: 7, published: 7 }]);
    if (post && path.startsWith('setup/exits/')) {
      const id = path.split('/').at(-1);
      return reply({ id, policyURL: 'https://proxy.example.com/exit-policy/' + id,
        token: '0'.repeat(64), publicKey: '1'.repeat(64) }, 201);
    }
    if (path === 'setup/reconnect/preview' || path === 'setup/reconnect/apply') {
      const affected = routes.filter(route => route.hops.includes(inputData.hop));
      const paths = affected.map(route => {
        const hops = route.hops.slice(0, route.hops.indexOf(inputData.hop) + 1);
        return { id: route.id, label: topology.labels[route.id], hops,
          before: [...route.hops, (route.host ?? topology.exit) + ':443'], after: [...hops, host + ':443'] };
      });
      if (path.endsWith('/apply')) {
        affected.forEach((route, index) => Object.assign(route, { hops: paths[index].hops, host, exitId: 'remote' }));
        return empty();
      }
      return reply({ revision: 'preview', ready: true, host, gateway: host + ':17442', routes: paths });
    }
    if (path.endsWith('/transport-profiles')) return reply([
      ['naive+https', 443], ['trojan', 18443], ['anytls', 18444], ['hysteria2', 18445],
    ].map(([protocol, port]) => ({ protocol, endpoint: host + ':' + port,
      link: protocol + '://preview:example@' + host + ':' + port + '#Remote' })));
    if (/^users\/[^/]+\/link\//.test(path)) return reply(profile(path.split('/').at(-1)));
    if (/^users\/[^/]+\/subscription\//.test(path)) return reply({ url: 'https://proxy.example.com/subscriptions/example' });
    if (path === 'setup/node-label') { topology.nodeLabels[inputData.id] = inputData.label; return empty(); }
    return new Response('This action is unavailable in the preview.', { status: 409 });
  };

  document.addEventListener('DOMContentLoaded', () => {
    window.addEventListener('message', event => {
      if (event.source !== parent || event.data?.type !== 'bm-route-theme') return;
      if (['light', 'dark'].includes(event.data.theme)) document.documentElement.dataset.theme = event.data.theme;
    });
    if (state === '404') {
      document.body.replaceChildren(document.querySelector('#preview-not-found').content.cloneNode(true));
    } else if (params.get('view') === 'setup') {
      const workspace = document.querySelector('#workspace');
      const showSetup = () => {
        if (workspace.hidden) return;
        observer.disconnect();
        document.querySelector('[data-view="setup"]').click();
      };
      const observer = new MutationObserver(showSetup);
      observer.observe(workspace, { attributes: true, attributeFilter: ['hidden'] });
      showSetup();
    }
  });
})();
