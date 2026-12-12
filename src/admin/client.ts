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
  if (screenSearch) {
    var applyScreens = function () {
      var query = String(screenSearch.value || '').trim().toLowerCase();
      var rows = document.querySelectorAll('[data-screen]');
      for (var i = 0; i < rows.length; i++) {
        var row = rows[i];
        var hay =
          (row.getAttribute('data-label') || '') + '\\n' + (row.getAttribute('data-code') || '');
        var hit = query.length === 0 || hay.toLowerCase().indexOf(query) !== -1;
        row.setAttribute('data-hit', hit ? '1' : '0');
      }
      for (var j = 0; j < rows.length; j++) {
        var item = rows[j];
        var selfHit = item.getAttribute('data-hit') === '1';
        var nested = item.querySelectorAll('[data-screen]');
        var childHit = false;
        for (var k = 0; k < nested.length; k++) {
          if (nested[k].getAttribute('data-hit') === '1') childHit = true;
        }
        var parentHit = false;
        var node = item.parentNode;
        while (node) {
          if (
            node.getAttribute &&
            node.getAttribute('data-screen') != null &&
            node.getAttribute('data-hit') === '1'
          ) {
            parentHit = true;
            break;
          }
          node = node.parentNode;
        }
        item.hidden = query.length > 0 && !selfHit && !childHit && !parentHit;
        if (query.length > 0 && childHit) {
          var details = item.querySelector('details');
          if (details) details.open = true;
        }
      }
    };
    screenSearch.addEventListener('input', applyScreens);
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
      paintToggle(button, open ? 'on' : 'off', open ? 'פתוח' : 'סגור');
      setNamed(form, 'allowed', open ? '0' : '1');
      return;
    }
    var hidden = params.get('hidden') === '1';
    paintToggle(button, hidden ? 'hidden' : 'shown', hidden ? 'מוסתר' : 'גלוי');
    setNamed(form, 'hidden', hidden ? '0' : '1');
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
