internal static partial class Dashboard
{
    private static string QueryButton(RecentQueries.Query query) =>
        DomainButton(query.Domain, query.Client, query.Type, query.Decision == "Blocked by upstream answer");

    private static string DomainButton(string domain, string? client, ushort type, bool answerBlock) =>
        $"""<button type="button" class="query-domain-action mono" data-domain="{Escape(domain)}" data-client="{Escape(client)}" data-type="{type}" data-answer="{(answerBlock ? "true" : "false")}" aria-haspopup="dialog" title="Block or allow this domain">{Escape(domain)}</button>""";

    private const string DomainMenu = """
        <div id="query-context-menu" class="query-context-menu" role="dialog" aria-label="Domain actions" tabindex="-1" hidden></div>
        <script>
        (() => {
          const menu = document.getElementById('query-context-menu');
          let target, request, serial = 0;
          function close() { serial++; menu.hidden = true; }
          async function open(event) {
            const button = event.target.closest('button[data-domain]');
            if (!button) return;
            event.preventDefault();
            target = button;
            const rect = button.getBoundingClientRect();
            const x = event.clientX || rect.left, y = event.clientY || rect.bottom;
            const {domain, client, type, answer} = button.dataset;
            request = new URLSearchParams({domain, client, type, answerBlock:answer});
            const id = ++serial;
            menu.textContent = 'Checking rules...';
            menu.hidden = false;
            function position() {
              menu.style.left = Math.max(8, Math.min(x, innerWidth-menu.offsetWidth-8))+'px';
              menu.style.top = Math.max(8, Math.min(y, innerHeight-menu.offsetHeight-8))+'px';
            }
            position();
            try {
              const response = await fetch('/dashboard/queries/rule', {method:'POST', body:request});
              if (response.redirected) return location.assign('/');
              const html = await response.text();
              if (id !== serial) return;
              if (response.ok) menu.innerHTML = html;
              else menu.textContent = 'Cannot load actions for this name.';
            } catch { if (id === serial) menu.textContent = 'Could not load rules.'; }
            if (id !== serial) return;
            position();
            (menu.querySelector('button') || menu).focus({preventScroll:true});
          }
          menu.addEventListener('click', async event => {
            const choice = event.target.dataset.choice;
            if (!choice) return;
            const id = ++serial;
            request.set('choice', choice);
            menu.textContent = 'Saving...';
            try {
              const response = await fetch('/dashboard/queries/rule', {method:'POST', body:request});
              if (response.redirected) return location.assign('/');
              const message = await response.text();
              if (id !== serial) return;
              menu.textContent = response.headers.get('content-type')?.startsWith('text/plain') ? message : 'Could not save rule.';
              if (response.ok) setTimeout(() => { if (id === serial) close(); }, 2200);
            } catch { if (id === serial) menu.textContent = 'Could not save rule.'; }
          });
          document.addEventListener('contextmenu', open);
          document.addEventListener('click', open);
          document.addEventListener('pointerdown', e => { if (!menu.contains(e.target)) close(); });
          document.addEventListener('keydown', e => {
            if (e.key === 'Escape' && !menu.hidden) { close(); target.focus(); }
          });
        })();
        </script>
        """;
}
