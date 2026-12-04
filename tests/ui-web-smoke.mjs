import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';

const [debugPort, appUrl] = process.argv.slice(2);
assert.match(debugPort ?? '', /^\d+$/, 'pass the Chrome CDP port and isolated DSH Web URL');
const app = new URL(appUrl);
assert.ok(app.protocol === 'http:' && app.hostname === '127.0.0.1', 'use an isolated loopback Web profile');

const debug = 'http://127.0.0.1:' + debugPort;
const opened = await fetch(debug + '/json/new?about:blank', { method: 'PUT', signal: AbortSignal.timeout(5000) });
assert.ok(opened.ok, 'Chrome must accept a new target');
const target = await opened.json();
const socket = new WebSocket(target.webSocketDebuggerUrl);
const pending = new Map();
const exceptions = [];
let id = 0;

function send(method, params = {}) {
  const request = ++id;
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      pending.delete(request);
      reject(new Error(method + ' timed out'));
    }, 5000);
    pending.set(request, { resolve, reject, timeout });
    socket.send(JSON.stringify({ id: request, method, params }));
  });
}
socket.addEventListener('message', ({ data }) => {
  const message = JSON.parse(data);
  const request = pending.get(message.id);
  if (request) {
    clearTimeout(request.timeout);
    pending.delete(message.id);
    if (message.error) request.reject(new Error(message.error.message));
    else request.resolve(message.result);
  }
  if (message.method === 'Page.javascriptDialogOpening') {
    send('Page.handleJavaScriptDialog', { accept: true }).catch(error => exceptions.push(error.message));
  }
  if (message.method === 'Runtime.exceptionThrown') {
    const detail = message.params.exceptionDetails;
    exceptions.push(detail.exception?.description ?? detail.text);
  }
  if (message.method === 'Runtime.consoleAPICalled' && ['warning', 'error'].includes(message.params.type)) {
    const line = message.params.args.map(item => item.value ?? item.description ?? '').join(' ');
    if (line.includes('dsh-guard-assurance')) exceptions.push(line);
  }
});
await new Promise((resolve, reject) => {
  const timeout = setTimeout(() => reject(new Error('Chrome CDP connection timed out')), 5000);
  socket.addEventListener('open', () => { clearTimeout(timeout); resolve(); }, { once: true });
  socket.addEventListener('error', () => { clearTimeout(timeout); reject(new Error('Chrome CDP connection failed')); }, { once: true });
});

async function evaluate(fn, argument) {
  const result = await send('Runtime.evaluate', {
    expression: '(' + fn + ')(' + JSON.stringify(argument) + ')',
    returnByValue: true,
  });
  assert.equal(result.exceptionDetails, undefined, 'DOM evaluation failed');
  return result.result.value;
}

async function until(label, probe, timeout = 12000) {
  const deadline = Date.now() + timeout;
  do {
    const result = await probe();
    if (result) return result;
    await delay(150);
  } while (Date.now() < deadline);
  throw new Error('Timed out waiting for ' + label);
}

async function dismissLoginPrompt() {
  const hasPrompt = await evaluate(() => {
    return [...document.querySelectorAll('h1,h2,h3,[role=heading]')].some(element =>
      ['开始使用', 'Get started'].includes(element.innerText.trim()) && element.getClientRects().length);
  });
  if (!hasPrompt) return;
  await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
  await send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
}

async function click(locator, optional = false) {
  async function position() {
    if (!optional) await dismissLoginPrompt();
    return evaluate(({ selector, names }) => {
      for (const element of document.querySelectorAll(selector)) {
        if (names && !names.includes(element.innerText.trim())) continue;
        if (element.disabled) continue;
        const rect = element.getBoundingClientRect();
        if (!rect.width || !rect.height) continue;
        const x = rect.x + rect.width / 2;
        const y = rect.y + rect.height / 2;
        if (element.contains(document.elementFromPoint(x, y))) return { x, y };
      }
      return null;
    }, locator);
  }
  const coordinates = optional ? await position() : await until(locator.names?.join('/') ?? locator.selector, position);
  if (!coordinates) return false;
  await send('Input.dispatchMouseEvent', { ...coordinates, type: 'mouseMoved' });
  await send('Input.dispatchMouseEvent', { ...coordinates, type: 'mousePressed', button: 'left', clickCount: 1 });
  await send('Input.dispatchMouseEvent', { ...coordinates, type: 'mouseReleased', button: 'left', clickCount: 1 });
  return true;
}

const dockMode = () => evaluate(() => document.querySelector('.gua-dock[data-mode]')?.getAttribute('data-mode'));
try {
  await send('Page.enable');
  await send('Runtime.enable');
  await send('Emulation.setDeviceMetricsOverride', { width: 1400, height: 900, deviceScaleFactor: 1, mobile: false });
  await send('Page.navigate', { url: app.href });
  await until('DSH page or preview dialog', () => evaluate(() => document.querySelector('button') !== null));
  await click({ selector: 'button', names: ['Continue', '继续'] }, true);
  await until('ready guard dock', dockMode);
  const modes = { off: ['Off', '关闭'], enforce: ['Enforce', '强制'], observe: ['Observe', '观察'] };
  async function choose(mode) {
    await click({ selector: '.gua-dock button', names: modes[mode] });
    await until(mode + ' mode', async () => await dockMode() === mode);
    assert.ok(await evaluate(label => [...document.querySelectorAll('.gua-dock button[aria-pressed=true]')]
      .some(button => label.includes(button.innerText.trim())), modes[mode]), 'selected control matches mode');
  }
  await choose('observe');
  await choose('enforce');
  await send('Page.reload');
  assert.equal(await until('persisted guard dock after reload', dockMode), 'enforce');
  await choose('off');
  await choose('observe');
  await click({ selector: 'button', names: ['Plugins', '插件'] });
  await click({ selector: 'button', names: ['Guard assurance', '命令守卫'] });
  await until('guard tab form', () => evaluate(() => !!document.querySelector('.gua-form[data-mode=observe]')));
  assert.deepEqual(exceptions, []);
  console.log('PASS: pointer clicks, three dock modes, reload persistence, Plugins tab');
} catch (error) {
  const state = await evaluate(() => ({
    mode: document.querySelector('.gua-dock')?.getAttribute('data-mode'),
    controls: [...document.querySelectorAll('.gua-dock button')].map(button => {
      const rect = button.getBoundingClientRect();
      const hit = document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2);
      return { label: button.innerText.trim(), disabled: button.disabled, pointerTarget: button.contains(hit) };
    }),
  })).catch(() => undefined);
  console.error(JSON.stringify({ state, exceptionCount: exceptions.length }));
  throw error;
} finally {
  socket.close();
  await fetch(debug + '/json/close/' + target.id, { signal: AbortSignal.timeout(5000) }).catch(() => {});
}
