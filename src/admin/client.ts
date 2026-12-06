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
        button.textContent = 'Select the token and copy it';
        return;
      }
      navigator.clipboard.writeText(text).then(
        function () {
          button.textContent = 'Copied';
        },
        function () {
          button.textContent = 'Select the token and copy it';
        },
      );
    });
  });
})();
`;
