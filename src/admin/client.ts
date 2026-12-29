/** Same-origin settings script. No inline handlers. CSP allows script-src 'self' only. */
export const clientScript = `(function () {
  document.querySelectorAll('[data-filter]').forEach(function (input) {
    input.addEventListener('input', function () {
      var rootId = input.getAttribute('data-filter');
      var root = rootId ? document.getElementById(rootId) : null;
      if (!root) return;
      var query = input.value.trim().toLowerCase();
      root.querySelectorAll('[data-label]').forEach(function (row) {
        var label = (row.getAttribute('data-label') || '').toLowerCase();
        row.hidden = query.length > 0 && label.indexOf(query) === -1;
      });
    });
  });

  document.querySelectorAll('[data-copy]').forEach(function (button) {
    button.addEventListener('click', function () {
      var nodeId = button.getAttribute('data-copy');
      var node = nodeId ? document.getElementById(nodeId) : null;
      var text = node ? (node.textContent || '').trim() : '';
      if (!text || !navigator.clipboard || !navigator.clipboard.writeText) {
        button.textContent = 'סמנו את המפתח והעתיקו';
        return;
      }
      navigator.clipboard.writeText(text).then(
        function () {
          button.textContent = 'הועתק';
        },
        function () {
          button.textContent = 'סמנו את המפתח והעתיקו';
        },
      );
    });
  });

  var peopleSearch = document.querySelector('[data-people-search]');
  var peopleCount = document.querySelector('[data-people-count]');
  if (peopleSearch && peopleCount) {
    var peopleFilter = 'all';
    var peoplePills = document.querySelectorAll('[data-people-filter]');
    var peopleEmpty = document.querySelector('[data-people-empty]');
    var applyPeople = function () {
      var query = peopleSearch.value.trim().toLowerCase();
      var rows = document.querySelectorAll('[data-person]');
      var shown = 0;
      rows.forEach(function (row) {
        var hay = [
          row.getAttribute('data-name') || '',
          row.getAttribute('data-user') || '',
          row.getAttribute('data-login') || '',
        ]
          .join('\\n')
          .toLowerCase();
        var matchesQuery = query.length === 0 || hay.indexOf(query) !== -1;
        var active = row.getAttribute('data-active') === '1';
        var keyed = row.getAttribute('data-key') === '1';
        var matchesFilter =
          peopleFilter === 'all' ||
          (peopleFilter === 'active' && active) ||
          (peopleFilter === 'key' && keyed);
        var visible = matchesQuery && matchesFilter;
        row.hidden = !visible;
        if (visible) shown += 1;
      });
      peopleCount.textContent = 'מציג ' + shown + ' מתוך ' + rows.length;
      if (peopleEmpty) peopleEmpty.hidden = shown !== 0;
    };
    peopleSearch.addEventListener('input', applyPeople);
    peoplePills.forEach(function (pill) {
      pill.addEventListener('click', function () {
        peopleFilter = pill.getAttribute('data-people-filter') || 'all';
        peoplePills.forEach(function (other) {
          var on = other === pill;
          other.classList.toggle('on', on);
          other.setAttribute('aria-pressed', on ? 'true' : 'false');
        });
        applyPeople();
      });
    });
  }

  var screenSearch = document.querySelector('[data-screen-search]');
  var screenFilter = 'all';
  var screenTree = document.querySelector('[data-priv-tree]');
  var applyScreens = function () {};
  var dialog = document.querySelector('.branch-dialog');
  if (dialog && screenTree) {
    var nodes = Array.from(screenTree.querySelectorAll('[data-tree-node]'));
    var saved = /^#branch-([0-9]+)$/.exec(location.hash);
    if (saved && nodes[Number(saved[1])]) {
      var selected = nodes[Number(saved[1])];
      for (var parent = selected.parentElement; parent && parent !== screenTree; parent = parent.parentElement) {
        if (parent.tagName === 'DETAILS') parent.open = true;
      }
      var savedRow = selected.querySelector('.priv-row');
      if (savedRow) {
        savedRow.setAttribute('tabindex','-1');
        savedRow.focus({preventScroll:true});
        savedRow.scrollIntoView({block:'center'});
      }
    }
    var branchForm = dialog.querySelector('form');
    var branchTitle = dialog.querySelector('strong');
    var countText = dialog.querySelector('[data-branch-count]');
    function chooseBranch(event) {
      var row = event.target.closest('.priv-row,.priv-toggle');
      if (!row) return;
      var node = row.closest('[data-tree-node]');
      if (!node || !node.contains(row)) return;
      event.preventDefault();
      var codes = new Set();
      [node].concat(Array.from(node.querySelectorAll('[data-screen]'))).forEach(function(item) {
        if (item.hasAttribute('data-screen') && item.dataset.ceiling && item.dataset.locked === '0')
          codes.add(item.dataset.code);
      });
      branchForm.elements.namedItem('index').value = String(nodes.indexOf(node));
      branchTitle.textContent = node.dataset.label;
      countText.textContent = codes.size ? codes.size + ' מסכים מורשים, כולל כל תתי הענפים גם אם סוננו' : 'אין מסכים מורשים בענף';
      dialog.querySelectorAll('button[type=submit]').forEach(function(b){ b.disabled = !codes.size; });
      dialog.showModal();
      var rect = row.getBoundingClientRect();
      var x = event.clientX || rect.right;
      var y = event.clientY || rect.bottom;
      dialog.style.left = Math.max(8, Math.min(x-dialog.offsetWidth, innerWidth-dialog.offsetWidth-8)) + 'px';
      dialog.style.top = Math.max(8, Math.min(y, innerHeight-dialog.offsetHeight-8)) + 'px';
    }
    screenTree.querySelectorAll('.priv-leaf > .priv-row').forEach(function(row){ row.tabIndex = 0; });
    screenTree.addEventListener('contextmenu', chooseBranch);
    screenTree.addEventListener('keydown', function(event) {
      if (event.key === 'ContextMenu' || (event.shiftKey && event.key === 'F10')) chooseBranch(event);
    });
    dialog.querySelector('[data-cancel]').onclick = function(){ dialog.close(); };
    dialog.addEventListener('click', function(e){ if (e.target === dialog) dialog.close(); });
    branchForm.addEventListener('submit', function(e){
      if (!e.submitter || !window.confirm([e.submitter.textContent,branchTitle.textContent,countText.textContent,
        'השינוי חל על המסכים בכל מקום שבו הם מופיעים אצל המשתמש הזה. להמשיך?'].join(' · '))) e.preventDefault();
    });
  }
  if (screenSearch || screenTree) {
    applyScreens = function () {
      var query = screenSearch ? String(screenSearch.value || '').trim().toLowerCase() : '';
      var rows = collectScreenRows(document);
      for (var i = 0; i < rows.length; i++) {
        var row = rows[i];
        var hay =
          (row.getAttribute('data-label') || '') + '\\n' + (row.getAttribute('data-code') || '');
        var hit = query.length === 0 || hay.toLowerCase().indexOf(query) !== -1;
        row.setAttribute('data-hit', hit ? '1' : '0');
      }
      var shown = 0;
      var screens = 0;
      for (var j = 0; j < rows.length; j++) {
        var item = rows[j];
        var selfHit = item.getAttribute('data-hit') === '1';
        var nested = collectScreenRows(item);
        var childHit = false;
        for (var k = 0; k < nested.length; k++) {
          if (nested[k] !== item && nested[k].getAttribute('data-hit') === '1') childHit = true;
        }
        var parentHit = false;
        var node = item.parentNode;
        while (node) {
          if (
            node.getAttribute &&
            (node.getAttribute('data-tree-node') != null || node.getAttribute('data-screen') != null) &&
            node.getAttribute('data-hit') === '1'
          ) {
            parentHit = true;
            break;
          }
          node = node.parentNode;
        }
        var enabledOk = true;
        if (screenFilter === 'enabled') {
          if (item.getAttribute('data-tree-kind') === 'screen') {
            enabledOk = privilegeOpen(item);
          } else {
            var leaves = item.querySelectorAll('[data-tree-kind="screen"]');
            enabledOk = false;
            for (var e = 0; e < leaves.length; e++) {
              if (privilegeOpen(leaves[e])) enabledOk = true;
            }
          }
        }
        var queryOk = query.length === 0 || selfHit || childHit || parentHit;
        item.hidden = !(queryOk && enabledOk);
        if (item.getAttribute('data-tree-kind') === 'screen' || item.getAttribute('data-screen') != null) {
          screens += 1;
          if (!item.hidden) shown += 1;
        }
        if ((query.length > 0 && (childHit || selfHit)) || screenFilter === 'enabled') {
          if (item.tagName === 'DETAILS' && !item.hidden && (childHit || screenFilter === 'enabled')) {
            item.open = true;
          }
          var details = item.querySelector('details');
          if (details && childHit) details.open = true;
        }
      }
      var count = document.querySelector('[data-screen-count]');
      if (count) count.textContent = 'מציג ' + shown + ' מתוך ' + screens;
      var empty = document.querySelector('[data-screen-empty]');
      if (empty) empty.hidden = shown !== 0 || screens === 0;
    };
    if (screenSearch) screenSearch.addEventListener('input', applyScreens);
    var filterPills = document.querySelectorAll('[data-screen-filter]');
    filterPills.forEach(function (pill) {
      pill.addEventListener('click', function () {
        screenFilter = pill.getAttribute('data-screen-filter') || 'all';
        filterPills.forEach(function (other) {
          var on = other === pill;
          other.classList.toggle('on', on);
          other.setAttribute('aria-pressed', on ? 'true' : 'false');
        });
        applyScreens();
      });
    });
    document.querySelectorAll('[data-tree-expand]').forEach(function (button) {
      button.addEventListener('click', function () {
        var open = button.getAttribute('data-tree-expand') === 'all';
        var tree = document.querySelector('[data-priv-tree]');
        var nodes = tree ? tree.querySelectorAll('details') : [];
        for (var i = 0; i < nodes.length; i++) nodes[i].open = open;
        if (!open && tree) {
          var roots = tree.querySelectorAll('details');
          if (roots[0]) roots[0].open = true;
        }
      });
    });
    applyScreens();
  }

  document.addEventListener('submit', function (event) {
    var form = event.target;
    if (!form || !form.getAttribute) return;
    var kind = form.getAttribute('data-toggle');
    if (kind !== 'screen' && kind !== 'field') return;
    if (typeof fetch !== 'function' || typeof FormData !== 'function' || typeof URLSearchParams !== 'function') {
      return;
    }
    event.preventDefault();
    if (form.getAttribute('data-pending') === '1') return;
    var button = form.querySelector('button[type="submit"]');
    if (!button || button.disabled) return;
    form.setAttribute('data-pending', '1');
    button.setAttribute('aria-busy', 'true');
    clearToggleError(form);
    var flag = form.querySelector('.saved-flag');
    if (flag) flag.remove();
    var params = new URLSearchParams();
    new FormData(form).forEach(function (value, key) {
      params.append(String(key), String(value));
    });
    var action = form.getAttribute('action') || '';
    fetch(action, {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'follow',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'text/html',
      },
      body: params.toString(),
    }).then(
      function (response) {
        return response.text().then(
          function (html) {
            return { response: response, html: html };
          },
          function () {
            return { failed: true };
          },
        );
      },
      function () {
        return { failed: true };
      },
    ).then(function (result) {
      form.removeAttribute('data-pending');
      button.removeAttribute('aria-busy');
      if (!result || result.failed) {
        showToggleError(form, 'לא הצלחנו לשמור. בדקו את החיבור ונסו שוב.');
        return;
      }
      if (!result.response.ok) {
        showToggleError(form, toggleErrorText(result.html, result.response.status));
        return;
      }
      applyToggleResult(form, button, kind, params);
      showSaved(form, button);
    });
  });

  function applyToggleResult(form, button, kind, params) {
    if (kind === 'screen') {
      var open = params.get('allowed') === '1';
      var peers = document.querySelectorAll('form[data-toggle="screen"]');
      for (var i = 0; i < peers.length; i++) {
        var code = peers[i].querySelector('input[name="form"]');
        var peerButton = peers[i].querySelector('button[type="submit"]');
        if (!code || code.value !== params.get('form') || !peerButton) continue;
        paintToggle(peerButton, open ? 'on' : 'off', open ? 'פתוח' : 'סגור');
        setNamed(peers[i], 'allowed', open ? '0' : '1');
        refreshScreenMarks(peers[i], open);
      }
      applyScreens();
      return;
    }
    var hidden = params.get('hidden') === '1';
    paintToggle(button, hidden ? 'hidden' : 'shown', hidden ? 'מוסתר' : 'גלוי');
    setNamed(form, 'hidden', hidden ? '0' : '1');
  }

  function refreshScreenMarks(form, open) {
    var screen = form;
    while (screen && !(screen.getAttribute && screen.getAttribute('data-tree-kind') === 'screen')) {
      screen = screen.parentNode;
    }
    if (!screen) return;
    var locked = screen.getAttribute('data-locked') === '1';
    screen.setAttribute('data-enabled', open && !locked ? '1' : '0');
    var own = leafMark(screen, open && !locked);
    screen.setAttribute('data-own-mark', own);
    paintBranch(screen);
    var node = screen.parentNode;
    while (node) {
      if (node.getAttribute && node.getAttribute('data-tree-node') != null) paintBranch(node);
      node = node.parentNode;
    }
  }

  function privilegeOpen(node) {
    var mark = node.getAttribute('data-mark') || node.getAttribute('data-own-mark') || 'X';
    return mark === 'W' || mark === 'R' || mark === '!';
  }

  function leafMark(screen, open) {
    if (screen.getAttribute('data-locked') === '1') return 'X';
    var ceiling = screen.getAttribute('data-ceiling');
    if (ceiling === 'write') return 'W';
    if (ceiling === 'read') return 'R';
    if (!open) return 'X';
    var tree = document.querySelector('[data-priv-tree]');
    if (tree && tree.getAttribute('data-read-only') === '1') return 'R';
    if (tree && tree.getAttribute('data-can-write') !== '1') return 'R';
    return 'W';
  }

  function descendantMarks(node) {
    var marks = [];
    if (node.getAttribute && node.getAttribute('data-tree-kind') === 'screen') {
      marks.push(node.getAttribute('data-own-mark') || 'X');
    }
    var kids = node.querySelectorAll('[data-tree-kind="screen"]');
    for (var i = 0; i < kids.length; i++) {
      if (kids[i] === node) continue;
      marks.push(kids[i].getAttribute('data-own-mark') || 'X');
    }
    return marks;
  }

  function rollup(marks) {
    if (!marks.length) return 'X';
    var first = marks[0];
    for (var i = 1; i < marks.length; i++) if (marks[i] !== first) return '!';
    return first;
  }

  function paintBranch(node) {
    var mark = node.getAttribute('data-tree-kind') === 'screen' && !node.querySelector('[data-tree-kind="screen"]')
      ? node.getAttribute('data-own-mark') || 'X'
      : rollup(descendantMarks(node));
    node.setAttribute('data-mark', mark);
    var badge = node.querySelector('.priv-mark');
    if (!badge) return;
    badge.textContent = mark;
    badge.setAttribute('data-mark', mark);
    badge.classList.remove('w');
    badge.classList.remove('r');
    badge.classList.remove('x');
    badge.classList.remove('mixed');
    badge.classList.add(mark === 'W' ? 'w' : mark === 'R' ? 'r' : mark === '!' ? 'mixed' : 'x');
  }

  function collectScreenRows(root) {
    var rows = [];
    var treeNodes = root.querySelectorAll('[data-tree-node]');
    var screens = root.querySelectorAll('[data-screen]');
    for (var i = 0; i < treeNodes.length; i++) rows.push(treeNodes[i]);
    for (var j = 0; j < screens.length; j++) {
      if (rows.indexOf(screens[j]) === -1) rows.push(screens[j]);
    }
    return rows;
  }

  function paintToggle(button, state, label) {
    var names = ['on', 'off', 'shown', 'hidden'];
    for (var i = 0; i < names.length; i++) button.classList.remove(names[i]);
    button.classList.add(state);
    button.textContent = label;
    button.setAttribute('data-state', state === 'on' ? 'open' : state === 'off' ? 'closed' : state);
    button.setAttribute('aria-pressed', state === 'on' || state === 'hidden' ? 'true' : 'false');
  }

  function setNamed(form, name, value) {
    var input = form.querySelector('input[name="' + name + '"]');
    if (input) input.value = value;
  }

  function showSaved(form, button) {
    var flag = document.createElement('span');
    flag.className = 'saved-flag';
    flag.setAttribute('role', 'status');
    flag.textContent = 'נשמר';
    button.insertAdjacentElement('afterend', flag);
    window.setTimeout(function () {
      if (flag.parentNode) flag.remove();
    }, 1600);
  }

  function clearToggleError(form) {
    var next = form.nextElementSibling;
    if (next && next.classList && next.classList.contains('toggle-error')) next.remove();
  }

  function showToggleError(form, message) {
    clearToggleError(form);
    var note = document.createElement('p');
    note.className = 'error toggle-error';
    note.setAttribute('role', 'alert');
    note.textContent = message;
    form.insertAdjacentElement('afterend', note);
  }

  function toggleErrorText(html, status) {
    var match = /role="alert"[^>]*>([\\s\\S]*?)<\\/p>/.exec(String(html || ''));
    var text = match
      ? decodeText(match[1].replace(/<[^>]+>/g, ' ')).replace(/\\s+/g, ' ').trim()
      : '';
    if (text) return text;
    return 'לא הצלחנו לשמור (קוד ' + status + ').';
  }

  function decodeText(value) {
    return value
      .replace(/&lt;/g, '<')
      .replace(/&gt;/g, '>')
      .replace(/&quot;/g, '"')
      .replace(/&#39;/g, "'")
      .replace(/&amp;/g, '&');
  }
})();
`;
