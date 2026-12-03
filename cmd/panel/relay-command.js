function relayCommand({ hop, upstream, hostname, mode, network, entrypoint }) {
  const port = hop.slice(hop.lastIndexOf(':') + 1);
  const name = 'naive-relay-' + hop.replace(/[^0-9]/g, '-');
  const quote = value => "'" + value.replaceAll("'", "'\\''") + "'";
  const config = [
    'defaults',
    '    mode tcp',
    '    timeout connect 8s',
    '    timeout client 1h',
    '    timeout server 1h',
    'listen naive',
    '    bind :8443',
    '    server upstream ' + upstream,
  ].join('\n');
  const args = [
    'docker run -d --name ' + quote(name),
    '--restart unless-stopped --user 65534:65534',
    '--cap-drop ALL --security-opt no-new-privileges --read-only',
    '--tmpfs /tmp:rw,noexec,nosuid,nodev,mode=1777,size=1m',
    '--env ' + quote('RELAY_CONFIG=' + config),
  ];
  if (mode === 'traefik') {
    const router = 'traefik.tcp.routers.' + name;
    const labels = [
      'traefik.enable=true',
      'traefik.docker.network=' + network,
      router + '.rule=HostSNI(`' + hostname + '`)',
      router + '.entrypoints=' + entrypoint,
      router + '.tls.passthrough=true',
      router + '.service=' + name,
      'traefik.tcp.services.' + name + '.loadbalancer.server.port=8443',
    ];
    args.push('--network ' + quote(network), ...labels.map(label => '--label ' + quote(label)));
  } else {
    args.push('--publish ' + quote(port + ':8443/tcp'));
  }
  args.push(
    '--entrypoint /bin/sh haproxy:3.2-alpine -ec ' +
      quote('printf "%s\\n" "$RELAY_CONFIG" > /tmp/relay.cfg && exec haproxy -db -f /tmp/relay.cfg'),
  );
  return args.join(' \\\n  ') + '\n';
}

function renderRelayCommands(container, hops, hostname, buttonClass) {
  const toast = container.closest('dialog').querySelector('[data-relay-toast]');
  let toastTimer;
  const showCopied = () => {
    toast.textContent = 'Relay command copied';
    toast.showPopover();
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.hidePopover(), 1800);
  };
  for (const [index, hop] of hops.entries()) {
    const upstream = hops[index + 1] ?? hostname + ':443';
    const row = document.createElement('details');
    row.className = 'relay-command';
    row.innerHTML = `
      <summary></summary>
      <div class="relay-command-body">
        <p class="relay-target"></p>
        <label>Deployment mode
          <select>
            <option value="standalone">Standalone Docker</option>
            <option value="traefik">Existing Traefik</option>
          </select>
        </label>
        <div class="relay-traefik" hidden>
          <label>Docker network<input value="proxy" spellcheck="false"></label>
          <label>Traefik entrypoint<input value="https" spellcheck="false"></label>
        </div>
        <p class="relay-requirements"></p>
        <label>Command to run<textarea rows="9" readonly spellcheck="false"></textarea></label>
        <div class="relay-command-actions">
          <span class="relay-copy-status" role="status"></span>
          <button type="button" class="${buttonClass}">Copy relay command</button>
        </div>
      </div>`;
    row.querySelector('summary').textContent = 'Relay ' + (index + 1) + ' at ' + hop;
    row.querySelector('.relay-target').textContent = 'Forwards to ' + upstream;
    const mode = row.querySelector('select');
    const traefik = row.querySelector('.relay-traefik');
    const [network, entrypoint] = row.querySelectorAll('input');
    const requirements = row.querySelector('.relay-requirements');
    const command = row.querySelector('textarea');
    const copy = row.querySelector('button');
    const status = row.querySelector('[role=status]');
    const port = hop.slice(hop.lastIndexOf(':') + 1);

    const update = () => {
      const behindTraefik = mode.value === 'traefik';
      traefik.hidden = !behindTraefik;
      const validName = /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/;
      const valid = !behindTraefik || [network, entrypoint].every(field => validName.test(field.value.trim()));
      requirements.textContent = behindTraefik
        ? `Traefik must listen on TCP ${port} and watch the selected Docker network. TLS hostname is ${hostname}. Check for an existing rule for this hostname before running.`
        : `TCP ${port} must be free on this host. Docker publishes it on all interfaces.`;
      copy.disabled = !valid;
      status.textContent = valid ? '' : 'Enter a valid Docker network and Traefik entrypoint name.';
      command.value = valid ? relayCommand({
        hop, upstream, hostname, mode: mode.value, network: network.value.trim(), entrypoint: entrypoint.value.trim(),
      }) : '';
    };
    row.addEventListener('input', update);
    traefik.addEventListener('keydown', event => {
      if (event.key === 'Enter' && event.target instanceof HTMLInputElement) event.preventDefault();
    });
    copy.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(command.value);
      } catch {
        command.focus();
        command.select();
        status.textContent = 'Command selected. Copy it manually.';
        return;
      }
      if (!row.isConnected || !row.closest('dialog').open) return;
      if (toast.showPopover) {
        status.textContent = '';
        showCopied();
      } else {
        status.textContent = 'Relay command copied';
      }
    });
    update();
    container.append(row);
  }
}
