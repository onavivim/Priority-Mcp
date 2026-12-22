import vm from 'node:vm';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { clientScript } from '../src/admin/client.js';

type Listener = (event: {
  target: El;
  defaultPrevented: boolean;
  preventDefault: () => void;
}) => void;

class ClassList {
  constructor(private el: El) {}

  private names(): string[] {
    return (this.el.attrs.class ?? '').split(/\s+/).filter(Boolean);
  }

  private write(names: string[]) {
    this.el.attrs.class = names.join(' ');
  }

  add(...extra: string[]) {
    const names = this.names();
    for (const name of extra) if (!names.includes(name)) names.push(name);
    this.write(names);
  }

  remove(...extra: string[]) {
    this.write(this.names().filter((name) => !extra.includes(name)));
  }

  contains(name: string) {
    return this.names().includes(name);
  }

  toggle(name: string, force?: boolean) {
    const on = force ?? !this.contains(name);
    if (on) this.add(name);
    else this.remove(name);
    return on;
  }
}

class El {
  tagName: string;
  attrs: Record<string, string>;
  children: El[] = [];
  parentNode: El | null = null;
  text = '';
  hidden = false;
  disabled = false;
  checked = false;
  value = '';
  open = false;
  classList: ClassList;
  private listeners: Record<string, Listener[]> = {};

  constructor(tag: string, attrs: Record<string, string> = {}) {
    this.tagName = tag.toUpperCase();
    this.attrs = { ...attrs };
    this.value = attrs.value ?? '';
    this.disabled = Object.hasOwn(attrs, 'disabled');
    this.classList = new ClassList(this);
  }

  get className() {
    return this.attrs.class ?? '';
  }

  set className(value: string) {
    this.attrs.class = value;
  }

  get textContent() {
    if (this.children.length === 0) return this.text;
    return this.children.map((child) => child.textContent).join('');
  }

  set textContent(value: string) {
    this.text = value;
    this.children = [];
  }

  get nextElementSibling(): El | null {
    if (!this.parentNode) return null;
    const index = this.parentNode.children.indexOf(this);
    return this.parentNode.children[index + 1] ?? null;
  }

  getAttribute(name: string) {
    return Object.hasOwn(this.attrs, name) ? (this.attrs[name] ?? null) : null;
  }

  setAttribute(name: string, value: string) {
    this.attrs[name] = String(value);
  }

  removeAttribute(name: string) {
    delete this.attrs[name];
  }

  addEventListener(type: string, fn: Listener) {
    const list = this.listeners[type] ?? [];
    list.push(fn);
    this.listeners[type] = list;
  }

  dispatch(type: string) {
    const event = {
      target: this,
      defaultPrevented: false,
      preventDefault() {
        event.defaultPrevented = true;
      },
    };
    const chain: El[] = [];
    let node: El | null = this;
    while (node) {
      chain.push(node);
      node = node.parentNode;
    }
    for (const current of chain) {
      for (const fn of [...(current.listeners[type] ?? [])]) fn(event);
    }
    return event;
  }

  querySelectorAll(selector: string): El[] {
    const out: El[] = [];
    const walk = (node: El) => {
      for (const child of node.children) {
        if (matches(child, selector)) out.push(child);
        walk(child);
      }
    };
    walk(this);
    return out;
  }

  querySelector(selector: string) {
    return this.querySelectorAll(selector)[0] ?? null;
  }

  getElementById(id: string) {
    return this.querySelectorAll('[id]').find((node) => node.getAttribute('id') === id) ?? null;
  }

  createElement(tag: string) {
    return new El(tag);
  }

  insertAdjacentElement(position: string, node: El) {
    if (position === 'beforeend') {
      node.parentNode = this;
      this.children.push(node);
      return node;
    }
    if (position !== 'afterend' || !this.parentNode) throw new Error(position);
    const index = this.parentNode.children.indexOf(this);
    node.parentNode = this.parentNode;
    this.parentNode.children.splice(index + 1, 0, node);
    return node;
  }

  remove() {
    this.parentNode?.children.splice(this.parentNode.children.indexOf(this), 1);
    this.parentNode = null;
  }
}

function matches(el: El, selector: string) {
  if (selector.startsWith('.')) return el.classList.contains(selector.slice(1));
  const attr = selector.match(/^\[([^\]=]+)(?:="([^"]*)")?\]$/);
  if (attr?.[1]) {
    const value = el.getAttribute(attr[1]);
    if (value == null) return false;
    return attr[2] == null || value === attr[2];
  }
  const tag = selector.match(/^([a-zA-Z][\w-]*)(?:\[([^\]=]+)="([^"]*)"\])?$/);
  if (!tag?.[1]) throw new Error(`Unsupported selector ${selector}`);
  if (el.tagName !== tag[1].toUpperCase()) return false;
  if (!tag[2]) return true;
  return el.getAttribute(tag[2]) === tag[3];
}

function h(tag: string, attrs: Record<string, string> = {}, kids: Array<El | string> = []) {
  const node = new El(tag, attrs);
  node.text = kids.filter((kid) => typeof kid === 'string').join('');
  for (const kid of kids) {
    if (typeof kid === 'string') continue;
    kid.parentNode = node;
    node.children.push(kid);
  }
  return node;
}

function mount(nodes: El[]) {
  const doc = new El('#document');
  for (const node of nodes) {
    node.parentNode = doc;
    doc.children.push(node);
  }
  return doc;
}

interface FetchCall {
  url: string;
  options: {
    method?: string;
    body?: string;
    headers?: Record<string, string>;
    credentials?: string;
  };
}

function install(
  doc: El,
  fetchImpl: (url: string, options: FetchCall['options']) => Promise<unknown>,
) {
  const scrolled: string[] = [];
  const window = {
    scrollY: 240,
    scrollTo() {
      scrolled.push('scroll');
    },
    setTimeout: (...args: Parameters<typeof setTimeout>) => globalThis.setTimeout(...args),
  };
  vm.runInContext(
    clientScript,
    vm.createContext({
      document: doc,
      navigator: {},
      window,
      fetch: fetchImpl,
      FormData: formData,
      URLSearchParams,
    }),
  );
  return { scrolled, window };
}

function formData(this: { pairs: [string, string][] }, form: El) {
  this.pairs = [];
  for (const control of form.querySelectorAll('input')) {
    const name = control.getAttribute('name');
    if (!name || control.disabled) continue;
    const type = (control.getAttribute('type') || '').toLowerCase();
    if ((type === 'checkbox' || type === 'radio') && !control.checked) continue;
    this.pairs.push([name, String(control.value ?? '')]);
  }
}
formData.prototype.forEach = function forEach(callback: (value: string, key: string) => void) {
  for (const [key, value] of this.pairs) callback(value, key);
};

function named(form: El, name: string) {
  const input = form.querySelector(`input[name="${name}"]`);
  if (!input) throw new Error(`missing ${name}`);
  return input;
}

function button(label: string, state: string, extra: Record<string, string> = {}) {
  return h('button', { class: `toggle ${state}`, type: 'submit', 'data-state': state, ...extra }, [
    label,
  ]);
}

function toggleForm(
  kind: 'screen' | 'field',
  action: string,
  fields: Record<string, string>,
  control: El,
) {
  return h('form', { method: 'post', action, 'data-toggle': kind }, [
    h('input', { type: 'hidden', name: 'csrf', value: 'tok' }),
    ...Object.entries(fields).map(([name, value]) => h('input', { type: 'hidden', name, value })),
    control,
  ]);
}

async function flush() {
  for (let i = 0; i < 8; i++) await Promise.resolve();
}

afterEach(() => {
  vi.useRealTimers();
});

describe('admin client behavior', () => {
  it('saves a screen toggle in place, keeps details open, and does not scroll', async () => {
    const parentButton = button('פתוח', 'on');
    const parent = toggleForm(
      'screen',
      '/users/1/screens',
      { form: 'CUSTOMERS', allowed: '0' },
      parentButton,
    );
    const childButton = button('סגור', 'off');
    const child = toggleForm(
      'screen',
      '/users/1/screens',
      { form: 'CUSTPERSONNEL_SUBFORM', allowed: '1' },
      childButton,
    );
    const details = h('details', {}, [h('summary', {}, ['תת-מסכים ועמודות']), child]);
    details.open = true;
    const doc = mount([h('div', { class: 'stack screen' }, [parent, details])]);
    const calls: FetchCall[] = [];
    vi.useFakeTimers();
    const { scrolled, window } = install(doc, async (url, options) => {
      calls.push({ url, options });
      return { ok: true, status: 200, text: async () => '<p class="ok">נשמר.</p>' };
    });

    const event = parent.dispatch('submit');
    await flush();

    expect(event.defaultPrevented).toBe(true);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('/users/1/screens');
    expect(calls[0]?.options.method).toBe('POST');
    expect(calls[0]?.options.credentials).toBe('same-origin');
    expect(calls[0]?.options.headers?.['Content-Type']).toBe('application/x-www-form-urlencoded');
    expect(calls[0]?.options.body).toBe('csrf=tok&form=CUSTOMERS&allowed=0');
    expect(parentButton.textContent).toBe('סגור');
    expect(parentButton.classList.contains('off')).toBe(true);
    expect(parentButton.classList.contains('on')).toBe(false);
    expect(parentButton.getAttribute('aria-pressed')).toBe('false');
    expect(named(parent, 'allowed').value).toBe('1');
    expect(parent.querySelector('.saved-flag')?.textContent).toBe('נשמר');
    expect(details.open).toBe(true);
    expect(details.querySelector('form')).toBe(child);
    expect(scrolled).toEqual([]);
    expect(window.scrollY).toBe(240);

    await vi.advanceTimersByTimeAsync(1600);
    expect(parent.querySelector('.saved-flag')).toBeNull();

    child.dispatch('submit');
    await flush();
    expect(childButton.textContent).toBe('פתוח');
    expect(childButton.classList.contains('on')).toBe(true);
    expect(named(child, 'allowed').value).toBe('0');
    expect(details.open).toBe(true);
    expect(calls[1]?.options.body).toBe('csrf=tok&form=CUSTPERSONNEL_SUBFORM&allowed=1');
  });

  it('shows the server error and leaves the toggle unchanged', async () => {
    const control = button('גלוי', 'shown');
    const form = toggleForm(
      'field',
      '/roles/1/fields',
      { form: 'CUSTOMERS', field: 'PHONE', hidden: '1' },
      control,
    );
    const details = h('details', {}, [form]);
    details.open = true;
    const doc = mount([details]);
    install(doc, async () => ({
      ok: false,
      status: 400,
      text: async () => '<p class="error" role="alert">לא ניתן &amp; להציג</p>',
    }));

    form.dispatch('submit');
    await flush();

    expect(control.textContent).toBe('גלוי');
    expect(control.classList.contains('shown')).toBe(true);
    expect(named(form, 'hidden').value).toBe('1');
    expect(form.nextElementSibling?.textContent).toBe('לא ניתן & להציג');
    expect(form.nextElementSibling?.getAttribute('role')).toBe('alert');
    expect(details.open).toBe(true);
    expect(form.getAttribute('data-pending')).toBeNull();
  });

  it('shows a fallback when the response has no alert, and a connection error when fetch fails', async () => {
    const control = button('סגור', 'off');
    const form = toggleForm(
      'screen',
      '/users/1/screens',
      { form: 'LOGPART', allowed: '1' },
      control,
    );
    const doc = mount([form]);
    let mode: 'status' | 'network' = 'status';
    install(doc, async () => {
      if (mode === 'network') throw new Error('offline');
      return { ok: false, status: 500, text: async () => 'Internal error' };
    });

    form.dispatch('submit');
    await flush();
    expect(form.nextElementSibling?.textContent).toBe('לא הצלחנו לשמור (קוד 500).');
    expect(control.textContent).toBe('סגור');

    mode = 'network';
    form.dispatch('submit');
    await flush();
    expect(form.nextElementSibling?.textContent).toBe('לא הצלחנו לשמור. בדקו את החיבור ונסו שוב.');
    expect(control.textContent).toBe('סגור');
    expect(named(form, 'allowed').value).toBe('1');
  });

  it('ignores a second click while a save is in flight and lets a plain form post', async () => {
    const control = button('פתוח', 'on');
    const form = toggleForm(
      'screen',
      '/users/1/screens',
      { form: 'ORDERS', allowed: '0' },
      control,
    );
    const plain = h('form', { method: 'post', action: '/logout' }, [
      h('input', { type: 'hidden', name: 'csrf', value: 'tok' }),
      h('button', { type: 'submit' }, ['יציאה']),
    ]);
    const doc = mount([form, plain]);
    const calls: string[] = [];
    let release: (value: unknown) => void = () => undefined;
    install(doc, () => {
      calls.push('toggle');
      return new Promise((resolve) => {
        release = resolve;
      });
    });

    form.dispatch('submit');
    form.dispatch('submit');
    expect(calls).toEqual(['toggle']);
    release({ ok: true, status: 200, text: async () => '' });
    await flush();
    expect(control.textContent).toBe('סגור');

    const logout = plain.dispatch('submit');
    expect(logout.defaultPrevented).toBe(false);
    expect(calls).toEqual(['toggle']);
  });

  it('leaves the form to post normally when fetch is unavailable', () => {
    const control = button('סגור', 'off');
    const form = toggleForm(
      'screen',
      '/users/1/screens',
      { form: 'ORDERS', allowed: '1' },
      control,
    );
    const doc = mount([form]);
    vm.runInContext(
      clientScript,
      vm.createContext({
        document: doc,
        navigator: {},
        window: { setTimeout },
        FormData: formData,
        URLSearchParams,
      }),
    );
    const event = form.dispatch('submit');
    expect(event.defaultPrevented).toBe(false);
    expect(control.textContent).toBe('סגור');
  });

  it('filters people by name, username, or Priority login and by the pills', () => {
    const search = h('input', { id: 'people-search', type: 'search', 'data-people-search': '' });
    const pills = [
      h(
        'button',
        { type: 'button', class: 'pill on', 'data-people-filter': 'all', 'aria-pressed': 'true' },
        ['הכול'],
      ),
      h(
        'button',
        { type: 'button', class: 'pill', 'data-people-filter': 'active', 'aria-pressed': 'false' },
        ['פעילים בלבד'],
      ),
      h(
        'button',
        { type: 'button', class: 'pill', 'data-people-filter': 'key', 'aria-pressed': 'false' },
        ['יש מפתח'],
      ),
    ];
    const rows = [
      h('tr', {
        'data-person': '',
        'data-name': 'דנה כהן',
        'data-user': 'dana',
        'data-login': 'DANA',
        'data-active': '1',
        'data-key': '1',
      }),
      h('tr', {
        'data-person': '',
        'data-name': 'נועם לוי',
        'data-user': 'noam',
        'data-login': '',
        'data-active': '0',
        'data-key': '0',
      }),
      h('tr', {
        'data-person': '',
        'data-name': 'ab',
        'data-user': 'cd',
        'data-login': '',
        'data-active': '1',
        'data-key': '0',
      }),
    ];
    const count = h('p', { 'data-people-count': '' }, ['מציג 3 מתוך 3']);
    const empty = h('p', { 'data-people-empty': '' }, ['אין אנשים שתואמים לחיפוש']);
    empty.hidden = true;
    const doc = mount([search, ...pills, count, empty, ...rows]);
    install(doc, async () => ({ ok: true, status: 200, text: async () => '' }));

    search.value = 'NOAM';
    search.dispatch('input');
    expect(rows.map((row) => row.hidden)).toEqual([true, false, true]);
    expect(count.textContent).toBe('מציג 1 מתוך 3');

    search.value = 'כהן';
    search.dispatch('input');
    expect(rows[0]?.hidden).toBe(false);
    expect(rows[1]?.hidden).toBe(true);

    search.value = 'bc';
    search.dispatch('input');
    expect(rows.every((row) => row.hidden)).toBe(true);
    expect(count.textContent).toBe('מציג 0 מתוך 3');
    expect(empty.hidden).toBe(false);

    search.value = '';
    pills[1]?.dispatch('click');
    expect(rows.map((row) => row.hidden)).toEqual([false, true, false]);
    expect(pills[1]?.getAttribute('aria-pressed')).toBe('true');
    expect(pills[0]?.classList.contains('on')).toBe(false);
    expect(count.textContent).toBe('מציג 2 מתוך 3');
    expect(empty.hidden).toBe(true);

    search.value = 'נועם';
    search.dispatch('input');
    expect(count.textContent).toBe('מציג 0 מתוך 3');

    search.value = '';
    pills[2]?.dispatch('click');
    expect(rows.map((row) => row.hidden)).toEqual([false, true, true]);
    expect(count.textContent).toBe('מציג 1 מתוך 3');

    pills[0]?.dispatch('click');
    expect(rows.every((row) => !row.hidden)).toBe(true);
    expect(count.textContent).toBe('מציג 3 מתוך 3');
  });

  it('still filters a labeled list from the search box', () => {
    const input = h('input', { 'data-filter': 'list' });
    const list = h('div', { id: 'list' }, [
      h('p', { 'data-label': 'לקוחות' }, ['לקוחות']),
      h('p', { 'data-label': 'פריטים' }, ['פריטים']),
    ]);
    const doc = mount([input, list]);
    install(doc, async () => ({ ok: true, status: 200, text: async () => '' }));
    input.value = 'פריט';
    input.dispatch('input');
    const labels = list.querySelectorAll('[data-label]');
    expect(labels[0]?.hidden).toBe(true);
    expect(labels[1]?.hidden).toBe(false);
  });

  it('filters screens by Hebrew label or form code and does not inject the query', async () => {
    expect(clientScript).not.toMatch(
      /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\s*\(/,
    );
    const search = h('input', { id: 'screen-search', type: 'search', 'data-screen-search': '' });
    const contacts = h(
      'div',
      {
        class: 'stack',
        'data-screen': '',
        'data-code': 'CUSTPERSONNEL_SUBFORM',
        'data-label': 'אנשי קשר (CUSTPERSONNEL_SUBFORM)',
      },
      [h('span', {}, ['אנשי קשר'])],
    );
    const details = h('details', {}, [h('summary', {}, ['תת-מסכים']), contacts]);
    const customers = h(
      'div',
      {
        class: 'stack screen',
        'data-screen': '',
        'data-code': 'CUSTOMERS',
        'data-label': 'לקוחות (CUSTOMERS)',
      },
      [h('strong', {}, ['לקוחות']), details],
    );
    const documents = h(
      'div',
      {
        class: 'stack',
        'data-screen': '',
        'data-code': 'DOCUMENTS_D',
        'data-label': 'תעודות משלוח (DOCUMENTS_D)',
      },
      [h('strong', {}, ['תעודות משלוח'])],
    );
    const doc = mount([search, customers, documents]);
    const before = doc.querySelectorAll('div').length;
    install(doc, async () => ({ ok: true, status: 200, text: async () => '' }));

    search.value = 'documents_d';
    search.dispatch('input');
    expect(documents.hidden).toBe(false);
    expect(customers.hidden).toBe(true);

    search.value = 'תעודות משלוח';
    search.dispatch('input');
    expect(documents.hidden).toBe(false);
    expect(customers.hidden).toBe(true);

    search.value = '<img src=x onerror=alert(1)>';
    search.dispatch('input');
    expect(doc.querySelectorAll('img')).toEqual([]);
    expect(doc.querySelectorAll('script')).toEqual([]);
    expect(doc.querySelectorAll('div')).toHaveLength(before);
    expect(documents.hidden).toBe(true);
    expect(customers.hidden).toBe(true);
    expect(search.value).toBe('<img src=x onerror=alert(1)>');

    search.value = 'אנשי קשר';
    search.dispatch('input');
    expect(customers.hidden).toBe(false);
    expect(contacts.hidden).toBe(false);
    expect(documents.hidden).toBe(true);
    expect(details.open).toBe(true);

    search.value = '';
    search.dispatch('input');
    expect(customers.hidden).toBe(false);
    expect(contacts.hidden).toBe(false);
    expect(documents.hidden).toBe(false);
  });

  it('expands matching privilege-tree branches and can filter to enabled screens', () => {
    const search = h('input', { id: 'screen-search', type: 'search', 'data-screen-search': '' });
    const expand = h('button', { type: 'button', 'data-tree-expand': 'all' }, ['פתיחת הכול']);
    const collapse = h('button', { type: 'button', 'data-tree-expand': 'none' }, ['סגירת הכול']);
    const all = h(
      'button',
      { type: 'button', class: 'pill on', 'data-screen-filter': 'all', 'aria-pressed': 'true' },
      ['הכול'],
    );
    const enabled = h(
      'button',
      { type: 'button', class: 'pill', 'data-screen-filter': 'enabled', 'aria-pressed': 'false' },
      ['פתוחים בלבד'],
    );
    const contacts = h(
      'div',
      {
        class: 'priv-node priv-leaf',
        'data-tree-node': '',
        'data-tree-kind': 'screen',
        'data-screen': '',
        'data-code': 'CUSTPERSONNEL_SUBFORM',
        'data-label': 'אנשי קשר (CUSTPERSONNEL_SUBFORM)',
        'data-enabled': '0',
        'data-own-mark': 'X',
      },
      [h('span', {}, ['אנשי קשר'])],
    );
    const customers = h(
      'details',
      {
        class: 'priv-node priv-screen',
        'data-tree-node': '',
        'data-tree-kind': 'screen',
        'data-screen': '',
        'data-code': 'CUSTOMERS',
        'data-label': 'לקוחות (CUSTOMERS)',
        'data-enabled': '1',
        'data-own-mark': 'R',
      },
      [h('summary', {}, ['לקוחות']), contacts],
    );
    const module = h(
      'details',
      {
        class: 'priv-node priv-module',
        'data-tree-node': '',
        'data-tree-kind': 'module',
        'data-label': 'קשרי לקוחות',
        'data-code': 'crm',
      },
      [h('summary', {}, ['קשרי לקוחות']), customers],
    );
    const root = h(
      'details',
      {
        class: 'priv-node priv-root',
        'data-tree-node': '',
        'data-tree-kind': 'root',
        'data-label': 'תפריט ראשי',
        'data-code': '',
      },
      [h('summary', {}, ['תפריט ראשי']), module],
    );
    root.open = true;
    const tree = h('div', { 'data-priv-tree': '', 'data-read-only': '1', 'data-can-write': '0' }, [
      root,
    ]);
    const count = h('p', { 'data-screen-count': '' }, ['']);
    const empty = h('p', { 'data-screen-empty': '' }, ['אין מסכים']);
    const doc = mount([search, expand, collapse, all, enabled, count, empty, tree]);
    install(doc, async () => ({ ok: true, status: 200, text: async () => '' }));

    search.value = 'אנשי קשר';
    search.dispatch('input');
    expect(contacts.hidden).toBe(false);
    expect(customers.hidden).toBe(false);
    expect(module.hidden).toBe(false);
    expect(module.open).toBe(true);
    expect(customers.open).toBe(true);

    search.value = '';
    search.dispatch('input');
    enabled.dispatch('click');
    expect(customers.hidden).toBe(false);
    expect(contacts.hidden).toBe(true);

    collapse.dispatch('click');
    expect(root.open).toBe(true);
    expect(module.open).toBe(false);
    expand.dispatch('click');
    expect(module.open).toBe(true);
    expect(customers.open).toBe(true);
  });

  it('filters פתוחים בלבד by Priority marks even when local toggles are off', () => {
    const search = h('input', { id: 'screen-search', type: 'search', 'data-screen-search': '' });
    const all = h(
      'button',
      { type: 'button', class: 'pill on', 'data-screen-filter': 'all', 'aria-pressed': 'true' },
      ['הכול'],
    );
    const enabled = h(
      'button',
      { type: 'button', class: 'pill', 'data-screen-filter': 'enabled', 'aria-pressed': 'false' },
      ['פתוחים בלבד'],
    );
    const contacts = h(
      'div',
      {
        class: 'priv-node priv-leaf',
        'data-tree-node': '',
        'data-tree-kind': 'screen',
        'data-screen': '',
        'data-code': 'CUSTPERSONNEL_SUBFORM',
        'data-label': 'אנשי קשר (CUSTPERSONNEL_SUBFORM)',
        'data-enabled': '0',
        'data-own-mark': 'X',
        'data-mark': 'X',
      },
      [h('span', {}, ['אנשי קשר'])],
    );
    const customers = h(
      'details',
      {
        class: 'priv-node priv-screen',
        'data-tree-node': '',
        'data-tree-kind': 'screen',
        'data-screen': '',
        'data-code': 'CUSTOMERS',
        'data-label': 'לקוחות (CUSTOMERS)',
        'data-enabled': '0',
        'data-own-mark': 'W',
        'data-mark': '!',
      },
      [h('summary', {}, ['לקוחות']), contacts],
    );
    const orders = h(
      'div',
      {
        class: 'priv-node priv-leaf',
        'data-tree-node': '',
        'data-tree-kind': 'screen',
        'data-screen': '',
        'data-code': 'ORDERS',
        'data-label': 'הזמנות (ORDERS)',
        'data-enabled': '0',
        'data-own-mark': 'R',
        'data-mark': 'R',
      },
      [h('span', {}, ['הזמנות'])],
    );
    const porders = h(
      'div',
      {
        class: 'priv-node priv-leaf',
        'data-tree-node': '',
        'data-tree-kind': 'screen',
        'data-screen': '',
        'data-code': 'PORDERS',
        'data-label': 'הזמנות רכש (PORDERS)',
        'data-enabled': '0',
        'data-own-mark': 'X',
        'data-mark': 'X',
      },
      [h('span', {}, ['הזמנות רכש'])],
    );
    const crm = h(
      'details',
      {
        class: 'priv-node priv-module',
        'data-tree-node': '',
        'data-tree-kind': 'module',
        'data-label': 'קשרי לקוחות',
        'data-code': 'crm',
      },
      [h('summary', {}, ['קשרי לקוחות']), customers],
    );
    const sales = h(
      'details',
      {
        class: 'priv-node priv-module',
        'data-tree-node': '',
        'data-tree-kind': 'module',
        'data-label': 'מכירות',
        'data-code': 'sales',
      },
      [h('summary', {}, ['מכירות']), orders],
    );
    const purchasing = h(
      'details',
      {
        class: 'priv-node priv-module',
        'data-tree-node': '',
        'data-tree-kind': 'module',
        'data-label': 'רכש',
        'data-code': 'purchasing',
      },
      [h('summary', {}, ['רכש']), porders],
    );
    const root = h(
      'details',
      {
        class: 'priv-node priv-root',
        'data-tree-node': '',
        'data-tree-kind': 'root',
        'data-label': 'תפריט ראשי',
        'data-code': '',
      },
      [h('summary', {}, ['תפריט ראשי']), crm, sales, purchasing],
    );
    root.open = true;
    const tree = h('div', { 'data-priv-tree': '', 'data-read-only': '0', 'data-can-write': '1' }, [
      root,
    ]);
    const count = h('p', { 'data-screen-count': '' }, ['']);
    const empty = h('p', { 'data-screen-empty': '' }, ['אין מסכים שתואמים לחיפוש או לסינון.']);
    empty.hidden = true;
    const doc = mount([search, all, enabled, count, empty, tree]);
    install(doc, async () => ({ ok: true, status: 200, text: async () => '' }));

    enabled.dispatch('click');
    expect(customers.hidden).toBe(false);
    expect(orders.hidden).toBe(false);
    expect(contacts.hidden).toBe(true);
    expect(porders.hidden).toBe(true);
    expect(crm.hidden).toBe(false);
    expect(sales.hidden).toBe(false);
    expect(purchasing.hidden).toBe(true);
    expect(root.hidden).toBe(false);
    expect(empty.hidden).toBe(true);
    expect(count.textContent).toContain('מציג');

    search.value = 'הזמנות רכש';
    search.dispatch('input');
    expect(porders.hidden).toBe(true);
    expect(orders.hidden).toBe(true);
    expect(empty.hidden).toBe(false);

    search.value = 'לקוחות';
    search.dispatch('input');
    expect(customers.hidden).toBe(false);
    expect(orders.hidden).toBe(true);
    expect(empty.hidden).toBe(true);

    all.dispatch('click');
    search.value = '';
    search.dispatch('input');
    expect(porders.hidden).toBe(false);
    expect(contacts.hidden).toBe(false);
  });
});
