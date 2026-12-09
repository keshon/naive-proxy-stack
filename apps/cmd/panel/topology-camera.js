'use strict';

function drawTopologyWires(layer, connections, scale, vertical = false) {
  const bounds = layer.getBoundingClientRect();
  const svg = name => document.createElementNS('http://www.w3.org/2000/svg', name);
  const anchor = port => {
    const box = port.getBoundingClientRect();
    return {
      x: (box.x + box.width / 2 - bounds.x) / scale,
      y: (box.y + box.height / 2 - bounds.y) / scale,
    };
  };
  const wires = connections.map(({ from, to, kind = 'current', lane }) => {
    const start = anchor(from);
    const end = anchor(to);
    const dx = Math.abs(end.x - start.x) * .58;
    const dy = (end.y - start.y) * .62;
    const handles = vertical ? `${start.x} ${start.y + dy}, ${end.x} ${end.y - dy}`
      : `${start.x + dx} ${start.y}, ${end.x - dx} ${end.y}`;
    let curve = `M ${start.x} ${start.y} C ${handles}, ${end.x} ${end.y}`;
    if (lane !== undefined) {
      const bend = Math.min(48, (end.x - start.x) / 4);
      curve = `M ${start.x} ${start.y}
        C ${start.x + bend / 2} ${start.y}, ${start.x + bend / 2} ${lane}, ${start.x + bend} ${lane}
        H ${end.x - bend}
        C ${end.x - bend / 2} ${lane}, ${end.x - bend / 2} ${end.y}, ${end.x} ${end.y}`;
    }
    const wire = svg('g');
    wire.setAttribute('class', `wire ${kind}`);
    for (const style of ['cable', 'pulse']) {
      const path = svg('path');
      path.setAttribute('d', curve);
      path.setAttribute('class', style);
      wire.append(path);
    }
    return wire;
  });
  layer.replaceChildren(...wires);
}

function createTopologyCamera(root, { raised = () => false } = {}) {
  const $ = selector => root.querySelector(selector);
  const surface = $('#graph-surface');
  const stage = $('#graph-stage');
  const compactView = matchMedia('(max-width: 680px)');
  const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
  let camera = { x: 0, y: 0, scale: 1, fitted: true };
  let cameraFrame = 0;
  let cameraTarget = null;

  function paintCamera() {
    stage.style.transform = `translate(${camera.x}px, ${camera.y}px) scale(${camera.scale})`;
    surface.style.setProperty('--bm-grid-x', camera.x + 'px');
    surface.style.setProperty('--bm-grid-y', camera.y + 'px');
    surface.style.setProperty('--bm-grid-step', 22 * camera.scale + 'px');
    surface.style.setProperty('--bm-grid-dot', Math.max(.85, camera.scale) + 'px');
    $('#zoom-level').textContent = Math.round(camera.scale * 100) + '%';
  }

  function visibleCanvas() {
    const width = surface.clientWidth;
    const height = surface.clientHeight;
    const drawer = $('#graph-drawer');
    if (drawer.hidden) return { width, height };
    if (compactView.matches) return { width, height: height - drawer.offsetHeight - 7 };
    return { width: width - drawer.offsetWidth - 9, height };
  }

  function cameraPosition(x, y, scale = camera.scale, elastic = false) {
    const visible = visibleCanvas();
    const limit = (value, viewport, clearSpace, content) => {
      const min = Math.min(0, viewport - content, clearSpace / 2 - content);
      const max = Math.max(viewport - content, viewport / 2);
      const edge = Math.max(min, Math.min(max, value));
      if (!elastic || reducedMotion.matches) return edge;
      const excess = (value - edge) * .55;
      return edge + excess / (1 + Math.abs(excess) / 58);
    };
    return {
      x: limit(x, surface.clientWidth, visible.width, stage.offsetWidth * scale),
      y: limit(y, surface.clientHeight, visible.height, stage.offsetHeight * scale),
    };
  }

  function stopCameraAnimation() {
    cancelAnimationFrame(cameraFrame);
    cameraTarget = null;
  }

  function syncCamera() {
    stopCameraAnimation();
    Object.assign(camera, cameraPosition(camera.x, camera.y));
    paintCamera();
  }

  function releaseCamera() {
    animateCamera(cameraPosition(camera.x, camera.y));
  }

  function animateCamera(end, duration = 260) {
    stopCameraAnimation();
    const start = { x: camera.x, y: camera.y, scale: camera.scale };
    const target = { scale: camera.scale, ...end };
    if (reducedMotion.matches || (start.x === target.x && start.y === target.y && start.scale === target.scale)) {
      Object.assign(camera, target);
      syncCamera();
      return;
    }
    cameraTarget = target;
    const startTime = performance.now();
    const settle = time => {
      const progress = Math.max(0, Math.min((time - startTime) / duration, 1));
      const remaining = (1 - progress) ** 3;
      camera.x = target.x + (start.x - target.x) * remaining;
      camera.y = target.y + (start.y - target.y) * remaining;
      camera.scale = target.scale + (start.scale - target.scale) * remaining;
      paintCamera();
      if (progress < 1) cameraFrame = requestAnimationFrame(settle);
      else cameraTarget = null;
    };
    cameraFrame = requestAnimationFrame(settle);
  }

  function fittedY(scale) {
    const center = (surface.clientHeight - stage.offsetHeight * scale) / 2;
    if (raised()) {
      return Math.min(center, 8);
    }
    return center;
  }

  function fitScale() {
    return Math.min(1, surface.clientWidth / stage.offsetWidth, surface.clientHeight / stage.offsetHeight);
  }

  function fitGraph(smooth = false) {
    const scale = fitScale();
    const target = {
      x: (surface.clientWidth - stage.offsetWidth * scale) / 2,
      y: fittedY(scale),
      scale,
      fitted: true,
    };
    camera.fitted = true;
    if (smooth) animateCamera(target);
    else {
      camera = target;
      syncCamera();
    }
  }

  function zoom(factor, x = visibleCanvas().width / 2, y = visibleCanvas().height / 2) {
    if (drag) return;
    const base = cameraTarget ?? camera;
    const scale = Math.max(fitScale(), Math.min(2.5, base.scale * factor));
    if (scale === base.scale) return;
    const ratio = scale / base.scale;
    const target = cameraPosition(x + (base.x - x) * ratio, y + (base.y - y) * ratio, scale);
    camera.fitted = false;
    animateCamera({ ...target, scale }, 180);
  }

  function revealNode(button) {
    if (!surface.hasAttribute('data-camera')) return;
    const view = surface.getBoundingClientRect();
    const node = button.getBoundingClientRect();
    const available = visibleCanvas();
    const shift = (start, size, viewport) => {
      const margin = 12;
      if (size > viewport - 2 * margin) return (viewport - size) / 2 - start;
      return Math.max(margin, Math.min(viewport - size - margin, start)) - start;
    };
    const dx = shift(node.left - view.left, node.width, available.width);
    const dy = shift(node.top - view.top, node.height, available.height);
    if (Math.abs(dx) < 1 && Math.abs(dy) < 1) return;
    camera.fitted = false;
    animateCamera(cameraPosition(camera.x + dx, camera.y + dy));
  }

  $('#fit-graph').onclick = () => fitGraph(true);
  $('#zoom-in').onclick = () => zoom(1.2);
  $('#zoom-out').onclick = () => zoom(1 / 1.2);

  surface.addEventListener('wheel', event => {
    if (!surface.hasAttribute('data-camera') || event.ctrlKey || event.metaKey) return;
    event.preventDefault();
    const bounds = surface.getBoundingClientRect();
    const unit = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? bounds.height : 1;
    const distance = Math.max(-180, Math.min(180, event.deltaY * unit));
    zoom(Math.exp(-distance * .0017), event.clientX - bounds.left, event.clientY - bounds.top);
  }, { passive: false });

  let drag = null;
  surface.addEventListener('pointerdown', event => {
    if (drag || !surface.hasAttribute('data-camera')) return;
    const onBackground = event.button === 0 && !event.target.closest('button');
    if (event.button === 0 && cameraTarget) {
      camera.fitted = false;
      stopCameraAnimation();
    }
    if (!onBackground && event.button !== 1) return;
    event.preventDefault();
    stopCameraAnimation();
    surface.setPointerCapture(event.pointerId);
    drag = { id: event.pointerId, x: event.clientX, y: event.clientY, cameraX: camera.x, cameraY: camera.y };
    surface.setAttribute('data-dragging', '');
  });
  surface.addEventListener('pointermove', event => {
    if (drag?.id !== event.pointerId) return;
    Object.assign(camera, cameraPosition(drag.cameraX + event.clientX - drag.x, drag.cameraY + event.clientY - drag.y, camera.scale, true));
    camera.fitted = false;
    paintCamera();
  });
  surface.addEventListener('lostpointercapture', event => {
    if (drag?.id !== event.pointerId) return;
    drag = null;
    surface.removeAttribute('data-dragging');
    releaseCamera();
  });

  surface.addEventListener('keydown', event => {
    if (event.target !== surface) return;
    const offsets = { ArrowLeft: [80, 0], ArrowRight: [-80, 0], ArrowUp: [0, 80], ArrowDown: [0, -80] };
    const move = offsets[event.key];
    if (!move) return;
    event.preventDefault();
    camera.x += move[0];
    camera.y += move[1];
    camera.fitted = false;
    syncCamera();
  });

  surface.addEventListener('focusin', event => {
    if (!event.target.matches('button:focus-visible') || !surface.hasAttribute('data-camera')) return;
    const viewport = surface.getBoundingClientRect();
    const box = event.target.getBoundingClientRect();
    if (box.left >= viewport.left && box.right <= viewport.right &&
        box.top >= viewport.top && box.bottom <= viewport.bottom) return;
    camera.x += (viewport.left + viewport.right - box.left - box.right) / 2;
    camera.y += (viewport.top + viewport.bottom - box.top - box.bottom) / 2;
    camera.fitted = false;
    syncCamera();
  });

  return {
    get scale() { return camera.scale; },
    reset(fitted = true) {
      stopCameraAnimation();
      camera = { x: 0, y: 0, scale: 1, fitted };
    },
    resize({ enabled = true, fit = false } = {}) {
      surface.toggleAttribute('data-camera', enabled);
      surface.tabIndex = enabled ? 0 : -1;
      $('#camera-tools').hidden = !enabled;
      if (fit || !enabled || camera.fitted) fitGraph();
      else syncCamera();
    },
    raise() {
      animateCamera({ x: camera.x, y: fittedY(camera.scale) });
    },
    stop: stopCameraAnimation,
    reveal: revealNode,
  };
}
