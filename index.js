async function renderViewNote(request, env, role, note) {
  const tpl = await loadTemplate(
    request,
    env,
    "/view_note.html",
    `{{TOP_BAR}}<h1>{{TITLE}}</h1><p><strong>UUID:</strong> <code>{{ID}}</code></p><p><strong>Date:</strong> {{DATE}}</p><p><strong>Author:</strong> {{AUTHOR}}</p><p><strong>Private:</strong> {{PRIVATE}} (read-only)</p><pre>{{BODY}}</pre>`
  );
  const html = render(tpl, {
    TOP_BAR: topBarHtml(role),
    ID: escapeHtml(note.id),
    DATE: escapeHtml(note.date),
    AUTHOR: escapeHtml(note.author),
    PRIVATE: note.private ? "true" : "false",
    TITLE: escapeHtml(note.title),
    BODY: escapeHtml(note.body),
  });
  return new Response(html, { headers: { "Content-Type": "text/html; charset=utf-8" } });
}

async function renderEditNote(request, env, role, note, status = "", httpStatus = 200) {
  const tpl = await loadTemplate(
    request,
    env,
    "/edit_note.html",
    `{{TOP_BAR}}<p>{{STATUS}}</p><p><strong>UUID:</strong> <code>{{ID}}</code></p><form method="GET" action="/log/delete"><input type="hidden" name="id" value="{{ID}}" /><button type="submit">delete</button></form><p><strong>Author:</strong> {{AUTHOR}} (immutable)</p><form method="POST" action="/log/note?id={{ID}}"><label for="title">title</label><br><input id="title" type="text" name="title" value="{{TITLE}}" required /><br><br><label for="date">date</label><br><input id="date" type="text" name="date" value="{{DATE}}" required /><br><br><label><input type="checkbox" name="private" value="1" {{PRIVATE_CHECKED}} /> private</label><br><br><button type="submit">Save changes</button></form><pre>{{BODY}}</pre>`
  );
  const html = render(tpl, {
    TOP_BAR: topBarHtml(role),
    ID: escapeHtml(note.id),
    DATE: escapeHtml(note.date),
    AUTHOR: escapeHtml(note.author),
    PRIVATE_CHECKED: note.private ? "checked" : "",
    TITLE: escapeHtml(note.title),
    BODY: escapeHtml(note.body),
    STATUS: status ? escapeHtml(status) : "",
  });
  return new Response(html, { status: httpStatus, headers: { "Content-Type": "text/html; charset=utf-8" } });
}

async function renderDeleteConfirm(request, env, role, note, status = "", httpStatus = 200) {
  const tpl = await loadTemplate(
    request,
    env,
    "/delete_confirm.html",
    `{{TOP_BAR}}<h1>Delete note?</h1><p>{{STATUS}}</p><p><strong>UUID:</strong> <code>{{ID}}</code></p><p><strong>Date:</strong> {{DATE}}</p><p><strong>Author:</strong> {{AUTHOR}}</p><p><strong>Private:</strong> {{PRIVATE}}</p><p><strong>Title:</strong> {{TITLE}}</p><form method="POST" action="/log/delete?id={{ID}}" style="display:inline"><button type="submit">Yes, delete</button></form><a href="/log/note?id={{ID}}" style="margin-left:12px">Cancel</a>`
  );
  const html = render(tpl, {
    TOP_BAR: topBarHtml(role),
    ID: escapeHtml(note.id),
    DATE: escapeHtml(note.date),
    AUTHOR: escapeHtml(note.author),
    PRIVATE: note.private ? "true" : "false",
    TITLE: escapeHtml(note.title),
    STATUS: status ? escapeHtml(status) : "",
  });
  return new Response(html, { status: httpStatus, headers: { "Content-Type": "text/html; charset=utf-8" } });
}
