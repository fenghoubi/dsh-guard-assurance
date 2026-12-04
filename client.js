/**
 * Browser half of dsh-guard-assurance: the row's configuration page on the
 * Plugins page.
 *
 * Registration follows the community `dsh-fs-search-timeout` plugin verbatim:
 * `window.__ModuleLoader__.load({ id: <package name>, factory })` returns the
 * `Module` namespace, `apply` registers through `ctx.slots.inject(...)` and
 * `ctx.slots.register({ name, key, order, inject: () => ({ ctx }) })`, and the
 * key is `<package name>#<row id>` exactly as
 * `rowConfigKey(bundle, rowId)` in @deepseek-ai/dsh-client-ui-plugin-manager's
 * `config-ledger.ts` builds it. Only a registered key makes
 * `PluginManagerPage` render the row's Configure control (RowsSection) and the
 * row detail page.
 */
window.__ModuleLoader__.load({
  id: '@local/dsh-guard-assurance',
  factory(require) {
    const module = { exports: {} };
    const exports = module.exports;
    Object.defineProperty(exports, Symbol.toStringTag, { value: 'Module' });

    const React = require('react');
    const h = React.createElement;
    const PKG = '@local/dsh-guard-assurance';
    const ENTRY = 'dsh-guard-assurance';
    const ROW_KEY = PKG + '#' + ENTRY;
    const STYLE_ID = 'dsh-guard-assurance-styles';

    const zh = {
      title: '命令守卫',
      summary: '只覆盖 pwsh：关闭、观察或强制。插件保留在安装列表中。',
      description: '关闭会停止记录和强制执行。插件可随时重新启用。',
      off: '关闭',
      observe: '观察',
      enforce: '强制',
      policy: '策略文件',
      evidence: '证据目录',
      save: '保存路径',
      saved: '已保存',
      refused: '写入被拒绝',
      loading: '正在读取配置…',
      unavailable: '此 profile 不提供配置写入。',
      readOnly: '只读',
      current: '当前',
      askMode: 'askMode',
      pwshOnly: '仅覆盖 pwsh；文件/PTC/outer 不在本插件覆盖范围。',
      policyPlaceholder: 'C:/path/to/policy.json',
      evidencePlaceholder: 'C:/path/to/evidence',
      confirmOff: '关闭命令守卫会停止记录和强制执行。继续？',
    };
    const en = {
      title: 'Guard assurance',
      summary: 'pwsh only: off, observe, or enforce. The plugin stays installed.',
      description: 'Off disables recording and enforcement. You can re-enable the plugin at any time.',
      off: 'Off',
      observe: 'Observe',
      enforce: 'Enforce',
      policy: 'Policy file',
      evidence: 'Evidence directory',
      save: 'Save paths',
      saved: 'Saved',
      refused: 'Write refused',
      loading: 'Loading configuration…',
      unavailable: 'Configuration writes are unavailable in this profile.',
      readOnly: 'Read-only',
      current: 'Current',
      askMode: 'askMode',
      pwshOnly: 'pwsh only; file/PTC/outer coverage is out of scope.',
      policyPlaceholder: 'C:/path/to/policy.json',
      evidencePlaceholder: 'C:/path/to/evidence',
      confirmOff: 'Turn off Guard assurance recording and enforcement?',
    };

    const dict = () => {
      const lang = String((typeof navigator !== 'undefined' && navigator.language) || 'en').toLowerCase();
      return lang.startsWith('zh') ? zh : en;
    };

    const CSS = `
.gua-dock { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; padding: 4px 0; }
.gua-form { display: flex; flex-direction: column; gap: 12px; padding: 12px 0; }
.gua-head { display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap; align-items: center; }
.gua-title { font-size: 14px; font-weight: 600; color: var(--dsw-alias-label-primary); }
.gua-muted { font-size: 12px; color: var(--dsw-alias-label-secondary); }
.gua-actions { display: flex; gap: 8px; flex-wrap: wrap; }
.gua-btn { appearance: none; font: inherit; cursor: pointer; border: 1px solid var(--dsw-alias-border-l2); border-radius: 8px; padding: 6px 14px; font-size: 13px; background: var(--dsw-alias-bg-layer-1); color: var(--dsw-alias-label-primary); }
.gua-btn:hover:not(:disabled) { border-color: var(--dsw-alias-brand-primary); }
.gua-btn[data-active="true"] { background: var(--dsw-alias-brand-primary); border-color: var(--dsw-alias-brand-primary); color: var(--dsw-alias-label-primary-inverted, #fff); }
.gua-btn:disabled { opacity: 0.5; cursor: default; }
.gua-field { display: grid; gap: 4px; }
.gua-field label { font-size: 12px; color: var(--dsw-alias-label-secondary); }
.gua-input { height: 32px; border: 1px solid var(--dsw-alias-border-l2); background: var(--dsw-alias-bg-layer-1); color: var(--dsw-alias-label-primary); border-radius: 8px; padding: 0 10px; font-size: 13px; outline: none; }
.gua-input:focus { border-color: var(--dsw-alias-brand-primary); }
.gua-status { font-size: 12px; color: var(--dsw-alias-label-tertiary); }
.gua-error { color: var(--dsw-alias-state-error-primary); }
`;

    if (typeof document !== 'undefined' && !document.getElementById(STYLE_ID)) {
      const style = document.createElement('style');
      style.id = STYLE_ID;
      style.setAttribute('data-dsh-plugin', PKG);
      style.textContent = CSS;
      document.head.appendChild(style);
    }

    /**
     * The settings scope for this row. The Host serves one namespace per row:
     * the row id as the patch declares it, with the include-prefixed entry id
     * and the package name kept as fallbacks.
     */
    function resolveScope(ctx) {
      if (!ctx) return null;
      let forms;
      try {
        forms = ctx.get?.('configForms');
      } catch {
        // Some client contexts only expose the service as a property.
      }
      if (!forms) {
        try {
          forms = ctx.configForms;
        } catch {
          return null;
        }
      }
      if (!forms) return null;
      for (const candidate of [ENTRY, 'include:' + ENTRY, PKG]) {
        try {
          const scope = forms.get(candidate);
          if (scope) return scope;
        } catch {
          // Try the next candidate.
        }
      }
      return null;
    }

    function snapshotOf(scope) {
      if (!scope) return { status: 'unavailable', value: undefined, writable: false };
      try {
        return typeof scope.getSnapshot === 'function' ? scope.getSnapshot() : { status: 'loading' };
      } catch {
        return { status: 'unavailable', value: undefined, writable: false };
      }
    }

    function valueOf(snapshot) {
      return snapshot && snapshot.value && typeof snapshot.value === 'object' ? snapshot.value : {};
    }

    function Form({ view, form: owner, ctx }) {
      const t = dict();
      const id = React.useId();
      const dock = view === 'dock';
      const rootClass = dock ? 'gua-dock' : 'gua-form';
      const scopeRef = React.useRef(owner ? null : resolveScope(ctx));
      const [fallback, setFallback] = React.useState(() => snapshotOf(scopeRef.current));
      const [policyFile, setPolicyFile] = React.useState('');
      const [evidenceDir, setEvidenceDir] = React.useState('');
      const [message, setMessage] = React.useState('');
      const [busy, setBusy] = React.useState(false);

      React.useEffect(() => {
        const scope = scopeRef.current;
        if (!scope || typeof scope.subscribe !== 'function') return undefined;
        setFallback(snapshotOf(scope));
        return scope.subscribe(() => setFallback(snapshotOf(scope)));
      }, []);

      const snapshot = owner && owner.state ? owner.state : fallback;
      const value = valueOf(snapshot);
      const mode = value.enforce === true ? 'enforce' : value.observe === true ? 'observe' : 'off';

      React.useEffect(() => {
        setPolicyFile(value.policyFile || '');
        setEvidenceDir(value.evidenceDir || '');
      }, [value.policyFile, value.evidenceDir]);

      if (view === 'summary') {
        return h('span', { className: 'gua-muted' }, `${mode} · ${t.pwshOnly}`);
      }
      if (snapshot.status === 'loading') {
        return h('div', { className: rootClass, role: 'status' }, h('span', { className: 'gua-muted' }, t.loading));
      }
      if (snapshot.status === 'unavailable' || (!owner && !scopeRef.current)) {
        return h('div', { className: rootClass, role: 'status' }, h('span', { className: 'gua-muted' }, t.unavailable));
      }

      const target = owner ?? scopeRef.current;
      const writable = typeof target?.mutate === 'function' && snapshot.writable !== false && snapshot.status === 'ready';
      const disabled = !writable || busy;

      async function write(ops) {
        return target.mutate(ops, snapshot.revision);
      }

      async function choose(next) {
        setMessage('');
        const activePolicy = (dock ? value.policyFile ?? '' : policyFile).trim();
        const activeEvidence = (dock ? value.evidenceDir ?? '' : evidenceDir).trim();
        if (next !== 'off' && !activeEvidence) {
          setMessage(t.evidence + ': ' + t.evidencePlaceholder);
          return;
        }
        if (next === 'enforce' && !activePolicy) {
          setMessage(t.policy + ': ' + t.policyPlaceholder);
          return;
        }
        if (next === 'off' && typeof window !== 'undefined' && typeof window.confirm === 'function' && !window.confirm(t.confirmOff)) {
          return;
        }
        setBusy(true);
        try {
          const ops = [];
          if (next === 'off') {
            ops.push({ op: 'set', path: ['observe'], value: false }, { op: 'set', path: ['enforce'], value: false });
          } else if (next === 'observe') {
            ops.push(
              { op: 'set', path: ['evidenceDir'], value: activeEvidence },
              { op: 'set', path: ['enforce'], value: false },
              { op: 'set', path: ['observe'], value: true },
            );
          } else {
            ops.push(
              { op: 'set', path: ['policyFile'], value: activePolicy },
              { op: 'set', path: ['evidenceDir'], value: activeEvidence },
              { op: 'set', path: ['askMode'], value: 'deny' },
              { op: 'set', path: ['observe'], value: true },
              { op: 'set', path: ['enforce'], value: true },
            );
          }
          const accepted = await write(ops);
          setMessage(accepted ? t.saved : t.refused);
        } catch (error) {
          setMessage(String((error && error.message) || error));
        } finally {
          setBusy(false);
        }
      }

      async function savePaths() {
        setMessage('');
        setBusy(true);
        try {
          const ops = [];
          if (policyFile.trim()) ops.push({ op: 'set', path: ['policyFile'], value: policyFile.trim() });
          if (evidenceDir.trim()) ops.push({ op: 'set', path: ['evidenceDir'], value: evidenceDir.trim() });
          const accepted = ops.length === 0 ? true : await write(ops);
          setMessage(accepted ? t.saved : t.refused);
        } catch (error) {
          setMessage(String((error && error.message) || error));
        } finally {
          setBusy(false);
        }
      }

      const modeButtons = h('div', { className: 'gua-actions' },
        ...['off', 'observe', 'enforce'].map(option => h('button', {
          key: option, type: 'button', className: 'gua-btn', 'data-active': mode === option,
          'aria-pressed': mode === option, disabled, onClick: () => choose(option),
        }, t[option])),
      );
      const status = message
        ? h('span', { className: message === t.saved ? 'gua-status' : 'gua-status gua-error', role: 'status' }, message)
        : null;
      if (dock) {
        return h('div', { className: rootClass, 'data-mode': mode, role: 'group', 'aria-label': t.title },
          h('span', { className: 'gua-title' }, t.title), modeButtons, status);
      }
      return h('div', { className: rootClass, 'data-mode': mode },
        h('div', { className: 'gua-head' },
          h('span', { className: 'gua-title' }, t.title),
          h('span', { className: 'gua-muted' }, !writable ? t.readOnly : ''),
        ),
        h('span', { className: 'gua-muted' }, t.description),
        modeButtons,
        h('div', { className: 'gua-field' },
          h('label', { htmlFor: id + '-policy' }, t.policy),
          h('input', {
            id: id + '-policy',
            className: 'gua-input',
            value: policyFile,
            disabled,
            placeholder: t.policyPlaceholder,
            onChange: (event) => setPolicyFile(event.target.value),
          }),
        ),
        h('div', { className: 'gua-field' },
          h('label', { htmlFor: id + '-evidence' }, t.evidence),
          h('input', {
            id: id + '-evidence',
            className: 'gua-input',
            value: evidenceDir,
            disabled,
            placeholder: t.evidencePlaceholder,
            onChange: (event) => setEvidenceDir(event.target.value),
          }),
        ),
        h('div', { className: 'gua-actions' },
          h('button', { type: 'button', className: 'gua-btn', disabled, onClick: savePaths }, t.save),
          status,
        ),
        h('span', { className: 'gua-muted' }, `${t.current}: ${mode} · ${t.askMode}=${value.askMode || 'deny'}`),
      );
    }

    exports.inject = ['slots'];
    exports.apply = function apply(ctx) {
      function registerSlotWhenReady(name, key, register) {
        if (!ctx.slots) return;
        if (typeof ctx.slots.inject === 'function') {
          try {
            ctx.slots.inject(name, () => {
              try {
                const dispose = register();
                console.info('[' + PKG + '] registered ' + name + ' ' + key);
                return dispose;
              } catch (error) {
                console.warn('[' + PKG + '] slot register failed for ' + name + ' ' + key + ':', error);
                return () => {};
              }
            });
            return;
          } catch (error) {
            console.warn('[' + PKG + '] slot inject failed for ' + name + ':', error);
          }
        }
        if (typeof ctx.slots.register === 'function') {
          try {
            register();
            console.info('[' + PKG + '] registered ' + name + ' ' + key + ' (eager)');
          } catch (error) {
            console.warn('[' + PKG + '] slot register failed for ' + name + ' ' + key + ':', error);
          }
        }
      }

      registerSlotWhenReady('plugins.tab', 'guard-assurance', () =>
        ctx.slots.register(
          { name: 'plugins.tab', id: 'guard-assurance', label: dict().title, order: 10, inject: () => ({ ctx }) },
          (props) => h(Form, { ...props, ctx }),
        ),
      );
      registerSlotWhenReady('settings.section', 'guard-assurance', () =>
        ctx.slots.register(
          { name: 'settings.section', id: 'guard-assurance', order: 34, label: () => dict().title, inject: () => ({ ctx }) },
          (props) => h(Form, { ...props, view: 'page', ctx }),
        ),
      );
      registerSlotWhenReady('conversation.input.dock', 'guard-assurance-dock', () =>
        ctx.slots.register(
          { name: 'conversation.input.dock', id: 'guard-assurance-dock', order: 50, inject: () => ({ ctx }) },
          (props) => h(Form, { ...props, view: 'dock', ctx }),
        ),
      );
      // The row page: key is `<package name>#<row id>` and it is what makes the
      // row's Configure control appear on the package page.
      registerSlotWhenReady('plugins.row.config', ROW_KEY, () =>
        ctx.slots.register(
          { name: 'plugins.row.config', key: ROW_KEY, order: 10, inject: () => ({ ctx }) },
          (props) => h(Form, { ...props, ctx }),
        ),
      );
      // The package page's own configuration block, keyed by the package name.
      registerSlotWhenReady('plugins.bundle.config', PKG, () =>
        ctx.slots.register(
          { name: 'plugins.bundle.config', key: PKG, order: 10, inject: () => ({ ctx }) },
          (props) => h(Form, { ...props, ctx }),
        ),
      );
    };

    return module.exports;
  },
});
