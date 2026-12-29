// 跟著滑鼠的球。每一格都把整張圖重新調亮一次，像修圖軟體；記下每兩格隔了多久。
function feel(c, auto, each) {
  const W = c.width = 1280, H = c.height = 720, g = c.getContext('2d', {willReadFrequently: true});
  const src = new Uint32Array(W * H), out = g.createImageData(W, H), px = new Uint32Array(out.data.buffer);
  for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) { const v = 40 + ((x >> 6) + (y >> 6)) % 2 * 14; src[y * W + x] = v << 16 | v << 8 | v; }
  let mx = W / 2, my = H / 2, last = 0, gaps = [], trail = [];
  c.onpointermove = e => { const r = c.getBoundingClientRect(); mx = (e.clientX - r.left) * W / r.width; my = (e.clientY - r.top) * H / r.height; };
  const f = t => {
    if (last && !document.hidden) gaps.push([Math.round(performance.timeOrigin + t), +(t - last).toFixed(1)]);
    last = document.hidden ? 0 : t;
    if (auto) { mx = W / 2 + Math.sin(t / 420) * W * .42; my = H / 2 + Math.sin(t / 270) * H * .34; }
    for (let i = 0, n = W * H; i < n; i++) { const v = src[i]; px[i] = 0xff000000 | (v + (v >> 3 & 0x1f1f1f)); }
    g.putImageData(out, 0, 0);
    trail.push([mx, my]); if (trail.length > 14) trail.shift();
    trail.forEach(([x, y], i) => { g.globalAlpha = (i + 1) / 16; g.fillStyle = '#ffc629'; g.beginPath(); g.arc(x, y, 14 + i * 2, 0, 7); g.fill(); }); g.globalAlpha = 1;
    requestAnimationFrame(f);
  };
  requestAnimationFrame(f);
  setInterval(() => { const a = gaps; gaps = []; if (a.length) each(a); }, 250);
}
