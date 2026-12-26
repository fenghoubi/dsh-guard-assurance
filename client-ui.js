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
      description: '此配置档的所有会话共用设置。下一次 pwsh 调用读取新模式。同路径策略内容变更后请重启配置档。启用强制会设 askMode=deny。请查宿主日志确认有无策略或写入错误，并核对证据目录中的 observed.jsonl。',
      profile: '全部会话 · pwsh',
      guidance: '强制模式下向模型提供通用命令格式（不包含实际路径或写入值）',
      setup: '请先在设置 → 命令守卫中保存路径。',
      pathsRequired: '请填写策略文件或证据目录路径。',
      confirmObserve: '切换到观察后，当前配置档的所有会话将停止强制拦截。继续？',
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
      current: '已配置',
      askMode: 'askMode',
      pwshOnly: '仅覆盖 pwsh；文件/PTC/outer 不在本插件覆盖范围。',
      policyPlaceholder: 'C:/path/to/policy.json',
      evidencePlaceholder: 'C:/path/to/evidence',
      confirmUnavailable: '无法确认，已保留当前守卫模式。',
      confirmOff: '关闭命令守卫会停止记录和强制执行。继续？',
    };
    const en = {
      title: 'Guard assurance',
      summary: 'pwsh only: off, observe, or enforce. The plugin stays installed.',
      description: 'Applies to all sessions in this profile on the next pwsh call. Restart the profile after editing a policy in place. Enforce sets askMode=deny. Check host logs for policy or write failures and verify observed.jsonl in the evidence directory.',
      profile: 'All sessions · pwsh',
      guidance: 'Give the model generic command syntax in Enforce (no paths or values)',
      setup: 'Save paths in Settings → Guard assurance first.',
      pathsRequired: 'Enter a policy file or evidence directory path.',
      confirmObserve: 'Stop enforcing for every session in this profile and switch to Observe?',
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
      current: 'Configured',
      askMode: 'askMode',
      pwshOnly: 'pwsh only; file/PTC/outer coverage is out of scope.',
      policyPlaceholder: 'C:/path/to/policy.json',
      evidencePlaceholder: 'C:/path/to/evidence',
      confirmUnavailable: 'Confirmation unavailable. Guard mode was kept.',
      confirmOff: 'Turn off Guard assurance recording and enforcement?',
    };

    const dict = () => {
      const lang = String((typeof navigator !== 'undefined' && navigator.language) || 'en').toLowerCase();
      return lang.startsWith('zh') ? zh : en;
    };

    const CSS = `
.gua-form { display: flex; flex-direction: column; gap: 12px; padding: 12px 0; }
.gua-head { display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap; align-items: center; }
.gua-title { font-size: 14px; font-weight: 600; color: var(--dsw-alias-label-primary); }
.gua-muted { font-size: 12px; color: var(--dsw-alias-label-secondary); }
.gua-actions { display: flex; gap: 8px; flex-wrap: wrap; }
.gua-btn { appearance: none; font: inherit; cursor: pointer; border: 1px solid var(--dsw-alias-border-l2); border-radius: 8px; padding: 6px 14px; font-size: 13px; background: var(--dsw-alias-bg-layer-1); color: var(--dsw-alias-label-primary); }
.gua-btn:hover:not(:disabled) { border-color: var(--dsw-alias-brand-primary); }
.gua-btn[data-active="true"] { background: var(--dsw-alias-brand-primary); border-color: var(--dsw-alias-brand-primary); color: var(--dsw-alias-label-primary-inverted, #fff); }
.gua-btn:disabled { opacity: 0.5; cursor: default; }
.gua-dock { display:flex; flex-wrap:wrap; align-items:center; gap:8px; padding:4px 8px; font-size:12px; }
.gua-dock .gua-actions { gap:3px; }
.gua-dock .gua-btn { padding:3px 8px; font-size:12px; }
.gua-btn:focus-visible { outline:2px solid currentColor; outline-offset:2px; }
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
      try {
        // Accessing configForms on a context that did not inject it throws in
        // the client proxy. Treat that as "no scope" instead of crashing the
        // whole slot; the owner form prop remains the primary source.
        const forms = typeof ctx.get === 'function' ? ctx.get('configForms') : ctx.configForms;
        if (!forms) return null;
        for (const candidate of [ENTRY, 'include:' + ENTRY, PKG]) {
          try {
            const scope = forms.get(candidate);
            if (scope) return scope;
          } catch {
            // Try the next candidate.
          }
        }
      } catch {
        return null;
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

    function Health() {
      const zh = dict().off === '关闭';
      const [handle, select] = React.useState(null);
      const [text, show] = React.useState('');
      React.useEffect(() => {
        if (!handle) return;
        let done = false;
        async function refresh() {
          try {
            const file = await handle.getFile();
            if (file.size > 1024) throw Error();
            const {at,state,mode,decision,category,writeFailures,version,policyVersion,policyDigest} = JSON.parse(await file.text());
            const labels = {recorded:zh?'已记录':'Recorded','write-error':zh?'记录失败':'Write failed','policy-error':zh?'策略错误':'Policy error'};
            if (!Object.hasOwn(labels,state) || !['enforce','observe'].includes(mode) ||
                !['deny','allow','ask','unknown'].includes(decision) || !Number.isSafeInteger(at) || !Number.isSafeInteger(writeFailures)) throw Error();
            const versions = [];
            const semver = /^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$/;
            if (semver.test(version)) versions.push('Guard '+version);
            if (semver.test(policyVersion) && /^[a-f0-9]{64}$/.test(policyDigest))
              versions.push((zh?'策略 ':'Policy ')+policyVersion+' #'+policyDigest.slice(0,12));
            const reasons = {
              scope: zh ? '请核对工作目录和文件内容，必要时重新生成计划' : 'Check directory and file contents. Regenerate the plan if needed.',
              'approval-disabled': zh ? '当前配置未启用原生审批转交' : 'Native approval forwarding is disabled.',
              policy: zh ? '请核对策略规则和命令格式' : 'Check the policy rules and command syntax.',
            };
            const detail = decision === 'deny' && typeof category === 'string' && Object.hasOwn(reasons,category) ? [reasons[category]] : [];
            if (!done) show([new Date(at).toLocaleString(),...versions,dict()[mode],decision,labels[state],...detail,(zh?'累计写入失败 ':'Write failures ')+writeFailures].join(' · '));
          } catch { if (!done) show(zh?'状态不可读，请检查宿主日志':'Status unavailable. Check host logs.'); }
        }
        refresh();
        const timer = setInterval(refresh,2000);
        return () => { done = true; clearInterval(timer); };
      },[handle]);
      if (!window.showOpenFilePicker) return h('span',{className:'gua-muted'},zh?'请查看证据目录同级的 .guard-status.json':'Check the sibling .guard-status.json file');
      return h('div',{className:'gua-actions'},
        h('button',{type:'button',className:'gua-btn',onClick:async()=>{
          try {
            const [file] = await window.showOpenFilePicker();
            if (!file.name.endsWith('.guard-status.json')) throw Error();
            select(file);
          } catch (e) { if (e.name !== 'AbortError') {select(null);show(zh?'请选择 .guard-status.json':'Select a .guard-status.json file');} }
        }},zh?'查看最近预检 · 选择状态文件':'Last check · select status file'),
        h('span',{role:'status'},text));
    }

    function Form({ view, form: owner, ctx }) {
      const t = dict();
      const [scope] = React.useState(() => owner ? null : resolveScope(ctx));
      const dock = view === 'dock';
      const uid = React.useId();
      const [fallback, setFallback] = React.useState(() => snapshotOf(scope));
      const [policyFile, setPolicyFile] = React.useState('');
      const [evidenceDir, setEvidenceDir] = React.useState('');
      const [message, setMessage] = React.useState('');
      const [busy, setBusy] = React.useState(false);

      React.useEffect(() => {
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


      if (snapshot.status === 'loading') {
        return h('div', { className: 'gua-form' }, h('span', { className: 'gua-muted' }, t.loading));
      }
      if (snapshot.status === 'unavailable' || (!owner && !scope)) {
        return h('div', { className: 'gua-form' }, h('span', { className: 'gua-muted' }, t.unavailable));
      }

      if (view === 'summary') return h('span', { className: 'gua-muted' }, t[mode] + ' · ' + t.pwshOnly);
      const writable = snapshot.writable !== false && snapshot.status === 'ready';
      const disabled = !writable || busy;
      const dirty = policyFile !== (value.policyFile || '') || evidenceDir !== (value.evidenceDir || '');
      const zh = t.off === '关闭';

      async function write(ops) {
        // The page supplies { state, mutate }; `mutate(ops, revision)` pins the
        // fence to the snapshot the form was built from. The bare ConfigForm
        // scope exposes mutate/set with the same op shape.
        if (owner && typeof owner.mutate === 'function') return owner.mutate(ops, snapshot.revision);
        if (scope && typeof scope.mutate === 'function') return scope.mutate(ops, snapshot.revision);
        throw new Error(t.unavailable);
      }

      function confirmed(message) {
        try {
          const answer = window.confirm(message);
          if (typeof answer === 'boolean') return answer;
        } catch {
          // Some embedded hosts disable native dialogs.
        }
        setMessage(t.confirmUnavailable);
        return false;
      }

      async function choose(next) {
        setMessage('');
        if (dock && next !== 'off' && (!evidenceDir.trim() || (next === 'enforce' && !policyFile.trim()))) {
          setMessage(t.setup);
          return;
        }
        if (next === 'observe' && mode === 'enforce' && !confirmed(t.confirmObserve)) return;
        if (next !== 'off' && !evidenceDir.trim()) {
          setMessage(t.evidence + ': ' + t.evidencePlaceholder);
          return;
        }
        if (next === 'enforce' && !policyFile.trim()) {
          setMessage(t.policy + ': ' + t.policyPlaceholder);
          return;
        }
        if (next === 'off' && !confirmed(t.confirmOff)) {
          return;
        }
        setBusy(true);
        try {
          const ops = [];
          if (next === 'off') {
            ops.push({ op: 'set', path: ['observe'], value: false }, { op: 'set', path: ['enforce'], value: false });
          } else if (next === 'observe') {
            ops.push(
              { op: 'set', path: ['evidenceDir'], value: evidenceDir.trim() },
              { op: 'set', path: ['enforce'], value: false },
              { op: 'set', path: ['observe'], value: true },
            );
          } else {
            ops.push(
              { op: 'set', path: ['policyFile'], value: policyFile.trim() },
              { op: 'set', path: ['evidenceDir'], value: evidenceDir.trim() },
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
          if (!ops.length) return setMessage(t.pathsRequired);
          const accepted = await write(ops);
          setMessage(accepted ? t.saved : t.refused);
        } catch (error) {
          setMessage(String((error && error.message) || error));
        } finally {
          setBusy(false);
        }
      }

      const controls = h('div', { className: 'gua-actions', role: 'group', 'aria-label': t.title },
        ['off', 'observe', 'enforce'].map(key => h('button', {
          type: 'button', key, className: 'gua-btn', 'data-active': mode === key,
          'aria-pressed': mode === key, disabled: disabled || mode === key,
          onClick: () => choose(key),
        }, t[key])),
      );
      if (dock) return h('div', { className: 'gua-dock' },
        h('span', { title: t.description }, t.title + ' · ' + t.profile + ' · ' + t.current),
        controls,
        h('span', { role: 'status' }, writable ? message : t.readOnly),
      );

      return h('div', { className: 'gua-form' },
        h('div', { className: 'gua-head' },
          h('span', { className: 'gua-title' }, t.title),
          h('span', { className: 'gua-muted' }, snapshot.writable === false ? t.readOnly : ''),
        ),
        h('span', { className: 'gua-muted' }, t.description),
        h('span', { className: 'gua-muted' }, (zh ? '已配置策略文件 · ' : 'Configured policy · ') +
          ((value.policyFile || '').split(/[\\/]/).pop() || (zh ? '未配置' : 'Unset'))),
        h(Health),
        h('label', {className:'gua-muted'},
          h('input', {type:'checkbox',checked:value.guidance === true,disabled,
            onChange:async event=>{
              const enabled = event.target.checked;
              setBusy(true);
              try {
                const accepted = await write([{op:'set',path:['guidance'],value:enabled}]);
                setMessage(accepted ? t.saved : t.refused);
              } catch { setMessage(t.refused); }
              finally { setBusy(false); }
            },
          }), ' ', t.guidance),

        controls,
        h('div', { className: 'gua-field' },
          h('label', { htmlFor: uid + '-policy' }, t.policy),
          h('input', {
            id: uid + '-policy',
            className: 'gua-input',
            value: policyFile,
            disabled,
            placeholder: t.policyPlaceholder,
            onChange: (event) => setPolicyFile(event.target.value),
          }),
        ),
        h('div', { className: 'gua-field' },
          h('label', { htmlFor: uid + '-evidence' }, t.evidence),
          h('input', {
            id: uid + '-evidence',
            className: 'gua-input',
            value: evidenceDir,
            disabled,
            placeholder: t.evidencePlaceholder,
            onChange: (event) => setEvidenceDir(event.target.value),
          }),
        ),
        h('div', { className: 'gua-actions' },
          h('button', { type: 'button', className: 'gua-btn', disabled, onClick: savePaths }, t.save),
          dirty ? h('button', { type:'button', className:'gua-btn', disabled, onClick:()=>{
            setPolicyFile(value.policyFile || '');
            setEvidenceDir(value.evidenceDir || '');
            setMessage('');
          }}, zh ? '撤销路径修改' : 'Reset paths') : null,
          dirty ? h('span', {role:'status'}, zh ? '路径尚未保存，切换模式可能同时保存路径' : 'Unsaved paths. Switching mode may save them.') : null,
          message ? h('span', { className: message === t.saved ? 'gua-status' : 'gua-status gua-error', role: 'status' }, message) : null,
        ),
        h('span', { className: 'gua-muted' }, `${t.current}: ${t[mode]} · ${t.askMode}=${value.askMode || 'deny'}`),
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

      registerSlotWhenReady('conversation.input.dock', ENTRY, () =>
        ctx.slots.register(
          { name: 'conversation.input.dock', id: ENTRY, order: 20, inject: () => ({}) },
          () => h(Form, { ctx, view: 'dock' }),
        ),
      );
      registerSlotWhenReady('settings.section', ENTRY, () =>
        ctx.slots.register(
          { name: 'settings.section', id: ENTRY, order: 35, label: () => dict().title, inject: () => ({}) },
          () => h(Form, { ctx, view: 'page' }),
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
