const GITHUB_OWNER = "yellowmoss";
const GITHUB_REPO = "minimal-worker-log";
const GITHUB_BRANCH = "main";
const NOTES_DIR = "notes";
const LOCATIONS_DIR = "locations";
const COOKIE_NAME = "mw_session";
const SESSION_MAX_AGE = 60 * 60 * 24 * 30;
const MAX_UPLOAD_BYTES = 256 * 1024;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/") {
      return Response.redirect(new URL("/log/index", request.url), 302);
    }

    if (path === "/log/logout") {
      return new Response(null, {
        status: 303,
        headers: { Location: "/log/index", "Set-Cookie": clearSessionCookie(request) },
      });
    }

    if (path === "/log/login") {
      if (request.method !== "POST") return new Response("Method not allowed", { status: 405 });
      const form = await request.formData();
      const role = String(form.get("role") || "").trim();
      const password = String(form.get("password") || "");
      if (role !== "user" && role !== "admin") return renderLogin(request, env, "Invalid role.", 400);
      if (!(await verifyRolePassword(role, password, env))) {
        return renderLogin(request, env, "Invalid credentials.", 401, true);
      }
      const exp = Math.floor(Date.now() / 1000) + SESSION_MAX_AGE;
      const cookieValue = await signSession(role, exp, env);
      return new Response(null, {
        status: 303,
        headers: {
          Location: role === "admin" ? "/log/admin" : "/log/user",
          "Set-Cookie": buildSessionCookie(request, cookieValue),
        },
      });
    }

    if (path === "/log/index") {
      if (request.method !== "GET") return new Response("Method not allowed", { status: 405 });
      return renderLogin(request, env);
    }

    if (path === "/log/admin" || path === "/log/user") {
      const role = path === "/log/admin" ? "admin" : "user";
      const session = await readSession(request, env);
      if (!session || session.role !== role) {
        return Response.redirect(new URL("/log/index", request.url), 303);
      }
      if (request.method !== "GET") return new Response("Method not allowed", { status: 405 });
      return renderHome(request, env, role);
    }

    if (path === "/log/new") {
      const session = await readSession(request, env);
      if (!session) return Response.redirect(new URL("/log/index", request.url), 303);

      if (request.method === "GET") {
        return renderNewNote(request, env, session.role);
      }

      if (request.method !== "POST") return new Response("Method not allowed", { status: 405 });

      const form = await request.formData();
      const file = form.get("file");
      if (!file || typeof file.text !== "function") {
        return renderNewNote(request, env, session.role, "Please choose a text file.", 400);
      }
      if (file.size === 0 || file.size > MAX_UPLOAD_BYTES) {
        return renderNewNote(request, env, session.role, "File must be non-empty and under 256 KB.", 400);
      }

      const body = await file.text();
      if (!body.trim()) {
        return renderNewNote(request, env, session.role, "Uploaded file is empty.", 400);
      }

      const id = generateBase36Id(8);
      const date = todayUtcDate();
      const note = {
        id,
        date,
        author: session.role,
        private: true,
        staged: true,
        location_id: null,
        wikidata_id: null,
        title: extractTitle(body),
        body,
      };

      const filePath = `${NOTES_DIR}/${date}-${id}.json`;
      const existing = await getJsonFile(env, filePath);
      if (existing.exists) {
        return renderNewNote(request, env, session.role, "Note ID collision, try again.", 409);
      }

      const put = await putJsonFile(env, filePath, note, null, `Stage note ${id} by ${session.role}`);
      if (!put.ok) return renderNewNote(request, env, session.role, put.error, 500);

      return Response.redirect(new URL(`/log/new/preview?id=${encodeURIComponent(id)}`, request.url), 303);
    }

    if (path === "/log/new/preview") {
      const session = await readSession(request, env);
      if (!session) return Response.redirect(new URL("/log/index", request.url), 303);
      if (request.method !== "GET") return new Response("Method not allowed", { status: 405 });

      const id = String(url.searchParams.get("id") || "").trim().toLowerCase();
      if (!/^[0-9a-z]{8}$/.test(id)) return new Response("Invalid note id", { status: 400 });

      const found = await findNoteById(env, id);
      if (!found) return new Response("Note not found", { status: 404 });
      if (session.role !== "admin" && found.note.author !== session.role) {
        return new Response("Forbidden", { status: 403 });
      }

      const loc = found.note.location_id ? await findLocationById(env, found.note.location_id) : null;
      return renderReviewNote(request, env, session.role, found.note, loc?.location || null);
    }

    if (path === "/log/new/cancel") {
      const session = await readSession(request, env);
      if (!session) return Response.redirect(new URL("/log/index", request.url), 303);
      if (request.method !== "POST") return new Response("Method not allowed", { status: 405 });

      const id = String(url.searchParams.get("id") || "").trim().toLowerCase();
      if (!/^[0-9a-z]{8}$/.test(id)) return new Response("Invalid note id", { status: 400 });

      const found = await findNoteById(env, id);
      if (!found) return Response.redirect(new URL(homeHref(session.role), request.url), 303);
      if (session.role !== "admin" && found.note.author !== session.role) {
        return new Response("Forbidden", { status: 403 });
      }

      const del = await deleteFile(env, found.path, found.sha, `Cancel staged note ${id}`);
      if (!del.ok) {
        const loc = found.note.location_id ? await findLocationById(env, found.note.location_id) : null;
        return renderReviewNote(request, env, session.role, found.note, loc?.location || null, del.error, 409);
      }

      return Response.redirect(new URL(homeHref(session.role), request.url), 303);
    }

    if (path === "/log/new/commit") {
      const session = await readSession(request, env);
      if (!session) return Response.redirect(new URL("/log/index", request.url), 303);
      if (request.method !== "POST") return new Response("Method not allowed", { status: 405 });

      const id = String(url.searchParams.get("id") || "").trim().toLowerCase();
      if (!/^[0-9a-z]{8}$/.test(id)) return new Response("Invalid note id", { status: 400 });

      const found = await findNoteById(env, id);
      if (!found) return new Response("Note not found", { status: 404 });
      if (session.role !== "admin" && found.note.author !== session.role) {
        return new Response("Forbidden", { status: 403 });
      }

      const form = await request.formData();
      const title = String(form.get("title") || "").trim() || found.note.title;
      const date = String(form.get("date") || "").trim();
      const isPrivate = form.get("private") === "1" || form.get("private") === "true";

      if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) {
        const loc = found.note.location_id ? await findLocationById(env, found.note.location_id) : null;
        return renderReviewNote(request, env, session.role, found.note, loc?.location || null, "Invalid YYYY-MM-DD date.", 400);
      }

      // Immutable fields (id, author, body) stay verbatim from disk
      const updated = {
        ...found.note,
        title,
        date,
        private: isPrivate,
        staged: false,
      };
      const nextPath = `${NOTES_DIR}/${date}-${id}.json`;

      if (nextPath === found.path) {
        const put = await putJsonFile(env, found.path, updated, found.sha, `Commit note ${id}`);
        if (!put.ok) {
          const loc = found.note.location_id ? await findLocationById(env, found.note.location_id) : null;
          return renderReviewNote(request, env, session.role, found.note, loc?.location || null, put.error, 409);
        }
      } else {
        const putNew = await putJsonFile(env, nextPath, updated, null, `Move note ${id} to ${date}`);
        if (!putNew.ok) {
          const loc = found.note.location_id ? await findLocationById(env, found.note.location_id) : null;
          return renderReviewNote(request, env, session.role, found.note, loc?.location || null, putNew.error, 409);
        }
        const delOld = await deleteFile(env, found.path, found.sha, `Remove staged path for note ${id}`);
        if (!delOld.ok) {
          const loc = updated.location_id ? await findLocationById(env, updated.location_id) : null;
          return renderReviewNote(request, env, session.role, updated, loc?.location || null, delOld.error, 500);
        }
      }

      return Response.redirect(new URL(`/log/new/added?id=${encodeURIComponent(id)}`, request.url), 303);
    }

    if (path === "/log/new/added") {
      const session = await readSession(request, env);
      if (!session) return Response.redirect(new URL("/log/index", request.url), 303);
      if (request.method !== "GET") return new Response("Method not allowed", { status: 405 });

      const id = String(url.searchParams.get("id") || "").trim().toLowerCase();
      if (!/^[0-9a-z]{8}$/.test(id)) return new Response("Invalid note id", { status: 400 });

      const found = await findNoteById(env, id);
      if (!found) return new Response("Note not found", { status: 404 });
      if (session.role !== "admin" && found.note.author !== session.role) {
        return new Response("Forbidden", { status: 403 });
      }

      return renderNoteAdded(request, env, session.role, found.note.title);
    }

    if (path === "/log/location/wikidata") {
      const session = await readSession(request, env);
      if (!session) return Response.redirect(new URL("/log/index", request.url), 303);

      const locIdParam = String(url.searchParams.get("id") || "").trim().toLowerCase();
      const locId = /^[0-9a-z]{8}$/.test(locIdParam) ? locIdParam : "";

      const noteIdParam = String(url.searchParams.get("note") || "").trim().toLowerCase();
      const noteId = /^[0-9a-z]{8}$/.test(noteIdParam) ? noteIdParam : "";

      const existingLoc = locId ? await findLocationById(env, locId) : null;
      const linkedNote = noteId ? await findNoteById(env, noteId) : null;
      const initialWikidataId = existingLoc?.location?.wikidata_id || linkedNote?.note?.wikidata_id || "";

      if (request.method === "GET") {
        return renderLocationWikidata(request, env, session.role, locId, noteId, initialWikidataId);
      }

      if (request.method !== "POST") return new Response("Method not allowed", { status: 405 });

      const form = await request.formData();
      const wikidataId = normalizeWikidataId(form.get("wikidata_id"));
      const addDetails = form.get("add_details") === "1" || form.get("add_details") === "true";

      if (!wikidataId) {
        return renderLocationWikidata(
          request,
          env,
          session.role,
          locId,
          noteId,
          initialWikidataId,
          "Enter a valid Wikidata ID (e.g. Q1342).",
          400
        );
      }

      const wd = await fetchWikidataLocation(wikidataId);
      if (!wd.ok) {
        return renderLocationWikidata(request, env, session.role, locId, noteId, wikidataId, wd.error, 502);
      }

      const targetLocId = existingLoc ? existingLoc.location.id : generateBase36Id(8);
      const locPath = `${LOCATIONS_DIR}/${targetLocId}.json`;

      const locObj = addDetails
        ? {
            id: targetLocId,
            placename: wd.placename,
            wikidata_id: null,
            parent_wikidata_id: wikidataId,
            plus_code: existingLoc?.location?.plus_code ?? null,
            lat: wd.lat,
            lon: wd.lon,
            created_by: existingLoc?.location?.created_by || session.role,
          }
        : {
            id: targetLocId,
            placename: wd.placename,
            wikidata_id: wikidataId,
            parent_wikidata_id: existingLoc?.location?.parent_wikidata_id ?? null,
            plus_code: existingLoc?.location?.plus_code ?? null,
            lat: wd.lat,
            lon: wd.lon,
            created_by: existingLoc?.location?.created_by || session.role,
          };

      const putLoc = await putJsonFile(
        env,
        locPath,
        locObj,
        existingLoc ? existingLoc.sha : null,
        existingLoc ? `Update location ${targetLocId} from ${wikidataId}` : `Create location ${targetLocId} from ${wikidataId}`
      );
      if (!putLoc.ok) {
        return renderLocationWikidata(request, env, session.role, locId, noteId, wikidataId, putLoc.error, 500);
      }

      if (linkedNote && (session.role === "admin" || linkedNote.note.author === session.role)) {
        const updatedNote = {
          ...linkedNote.note,
          location_id: targetLocId,
          wikidata_id: addDetails ? null : wikidataId,
        };
        await putJsonFile(
          env,
          linkedNote.path,
          updatedNote,
          linkedNote.sha,
          `Link location ${targetLocId} to note ${noteId}`
        );
      }

      if (addDetails) {
        const noteParam = noteId ? `&note=${encodeURIComponent(noteId)}` : "";
        return Response.redirect(
          new URL(`/log/location/edit?id=${encodeURIComponent(targetLocId)}${noteParam}`, request.url),
          303
        );
      }

      if (linkedNote) {
        const dest = linkedNote.note.staged
          ? `/log/new/preview?id=${encodeURIComponent(noteId)}`
          : `/log/note?id=${encodeURIComponent(noteId)}`;
        return Response.redirect(new URL(dest, request.url), 303);
      }

      return Response.redirect(new URL(`/log/location/edit?id=${encodeURIComponent(targetLocId)}`, request.url), 303);
    }

    if (path === "/log/location/new") {
      const session = await readSession(request, env);
      if (!session) return Response.redirect(new URL("/log/index", request.url), 303);

      const noteIdParam = String(url.searchParams.get("note") || "").trim().toLowerCase();
      const noteId = /^[0-9a-z]{8}$/.test(noteIdParam) ? noteIdParam : "";
      const linkedNote = noteId ? await findNoteById(env, noteId) : null;
      const defaultParentWikidataId = linkedNote?.note?.wikidata_id || "";

      if (request.method === "GET") {
        return renderLocationNew(request, env, session.role, noteId, defaultParentWikidataId);
      }

      if (request.method !== "POST") return new Response("Method not allowed", { status: 405 });

      const form = await request.formData();
      const id = String(form.get("id") || "").trim().toLowerCase();
      const placename = String(form.get("placename") || "").trim() || null;
      const wikidataId = normalizeWikidataId(form.get("wikidata_id"));
      const parentWikidataId = normalizeWikidataId(form.get("parent_wikidata_id"));
      const plusCode = String(form.get("plus_code") || "").trim() || null;
      const lat = parseOptionalCoord(form.get("lat"));
      const lon = parseOptionalCoord(form.get("lon"));

      if (!/^[0-9a-z]{8}$/.test(id)) {
        return renderLocationNew(request, env, session.role, noteId, defaultParentWikidataId, "Invalid location UUID.", 400);
      }
      if (lat === "invalid" || lon === "invalid") {
        return renderLocationNew(request, env, session.role, noteId, defaultParentWikidataId, "Invalid lat/lon value.", 400);
      }

      const locPath = `${LOCATIONS_DIR}/${id}.json`;
      const existingLoc = await getJsonFile(env, locPath);
      if (existingLoc.exists) {
        return renderLocationNew(request, env, session.role, noteId, defaultParentWikidataId, "Location UUID already exists.", 409);
      }

      const locationObj = {
        id,
        placename,
        wikidata_id: wikidataId,
        parent_wikidata_id: parentWikidataId,
        plus_code: plusCode,
        lat,
        lon,
        created_by: session.role,
      };

      const putLoc = await putJsonFile(env, locPath, locationObj, null, `Create location ${id}`);
      if (!putLoc.ok) {
        return renderLocationNew(request, env, session.role, noteId, defaultParentWikidataId, putLoc.error, 500);
      }

      if (linkedNote && (session.role === "admin" || linkedNote.note.author === session.role)) {
        const updatedNote = {
          ...linkedNote.note,
          location_id: id,
          wikidata_id: wikidataId || linkedNote.note.wikidata_id || parentWikidataId || null,
        };
        await putJsonFile(
          env,
          linkedNote.path,
          updatedNote,
          linkedNote.sha,
          `Link location ${id} to note ${noteId}`
        );
        const dest = linkedNote.note.staged
          ? `/log/new/preview?id=${encodeURIComponent(noteId)}`
          : `/log/note?id=${encodeURIComponent(noteId)}`;
        return Response.redirect(new URL(dest, request.url), 303);
      }

      return renderLocationNew(request, env, session.role, "", "", `Location ${id} saved.`, 200);
    }

    if (path === "/log/location/edit") {
      const session = await readSession(request, env);
      if (!session) return Response.redirect(new URL("/log/index", request.url), 303);

      const id = String(url.searchParams.get("id") || "").trim().toLowerCase();
      if (!/^[0-9a-z]{8}$/.test(id)) return new Response("Invalid location id", { status: 400 });

      const noteIdParam = String(url.searchParams.get("note") || "").trim().toLowerCase();
      const noteId = /^[0-9a-z]{8}$/.test(noteIdParam) ? noteIdParam : "";

      const found = await findLocationById(env, id);
      if (!found) return new Response("Location not found", { status: 404 });

      if (request.method === "GET") {
        return renderLocationEdit(request, env, session.role, found.location, noteId);
      }

      if (request.method !== "POST") return new Response("Method not allowed", { status: 405 });

      const form = await request.formData();
      const placename = String(form.get("placename") || "").trim() || null;
      const wikidataId = normalizeWikidataId(form.get("wikidata_id"));
      const parentWikidataId = normalizeWikidataId(form.get("parent_wikidata_id"));
      const plusCode = String(form.get("plus_code") || "").trim() || null;
      const lat = parseOptionalCoord(form.get("lat"));
      const lon = parseOptionalCoord(form.get("lon"));

      if (lat === "invalid" || lon === "invalid") {
        return renderLocationEdit(request, env, session.role, found.location, noteId, "Invalid lat/lon value.", 400);
      }

      const updatedLoc = {
        ...found.location,
        id: found.location.id,
        placename,
        wikidata_id: wikidataId,
        parent_wikidata_id: parentWikidataId,
        plus_code: plusCode,
        lat,
        lon,
      };

      const putLoc = await putJsonFile(env, found.path, updatedLoc, found.sha, `Update location ${id}`);
      if (!putLoc.ok) {
        return renderLocationEdit(request, env, session.role, found.location, noteId, putLoc.error, 409);
      }

      if (noteId) {
        const linkedNote = await findNoteById(env, noteId);
        if (linkedNote && (session.role === "admin" || linkedNote.note.author === session.role)) {
          await putJsonFile(
            env,
            linkedNote.path,
            { ...linkedNote.note, wikidata_id: wikidataId },
            linkedNote.sha,
            `Sync wikidata_id for note ${noteId}`
          );
          const dest = linkedNote.note.staged
            ? `/log/new/preview?id=${encodeURIComponent(noteId)}`
            : `/log/note?id=${encodeURIComponent(noteId)}`;
          return Response.redirect(new URL(dest, request.url), 303);
        }
        return Response.redirect(new URL(`/log/note?id=${encodeURIComponent(noteId)}`, request.url), 303);
      }
      return renderLocationEdit(request, env, session.role, updatedLoc, "", "Location updated.", 200);
    }

    if (path === "/log/notes") {
      const session = await readSession(request, env);
      if (!session) return Response.redirect(new URL("/log/index", request.url), 303);
      if (request.method !== "GET") return new Response("Method not allowed", { status: 405 });
      const notes = await listNotes(env);
      return renderNotesList(request, env, session.role, "Notes", "/notes.html", notes);
    }

    if (path === "/log/recent") {
      const session = await readSession(request, env);
      if (!session) return Response.redirect(new URL("/log/index", request.url), 303);
      if (request.method !== "GET") return new Response("Method not allowed", { status: 405 });
      const notes = (await listNotes(env)).filter((n) => isWithinLastDays(n.date, 7));
      return renderNotesList(request, env, session.role, "Notes (last 7 days)", "/recent.html", notes);
    }

    if (path === "/log/delete") {
      const session = await readSession(request, env);
      if (!session) return Response.redirect(new URL("/log/index", request.url), 303);

      const id = String(url.searchParams.get("id") || "").trim().toLowerCase();
      if (!/^[0-9a-z]{8}$/.test(id)) return new Response("Invalid note id", { status: 400 });

      const found = await findNoteById(env, id);
      if (!found) return new Response("Note not found", { status: 404 });

      const canEdit = session.role === "admin" || found.note.author === session.role;
      if (!canEdit) return new Response("Forbidden", { status: 403 });

      if (request.method === "GET") {
        return renderDeleteConfirm(request, env, session.role, found.note);
      }

      if (request.method !== "POST") return new Response("Method not allowed", { status: 405 });

      const del = await deleteFile(env, found.path, found.sha, `Delete note ${id} by ${session.role}`);
      if (!del.ok) {
        return renderDeleteConfirm(request, env, session.role, found.note, del.error, 409);
      }

      return Response.redirect(new URL("/log/notes", request.url), 303);
    }

    if (path === "/log/note") {
      const session = await readSession(request, env);
      if (!session) return Response.redirect(new URL("/log/index", request.url), 303);

      const id = String(url.searchParams.get("id") || "").trim().toLowerCase();
      if (!/^[0-9a-z]{8}$/.test(id)) return new Response("Invalid note id", { status: 400 });

      const found = await findNoteById(env, id);
      if (!found) return new Response("Note not found", { status: 404 });

      const notePrivate = Boolean(found.note.private);
      const canView = session.role === "admin" || found.note.author === session.role || !notePrivate;
      if (!canView) return new Response("Forbidden", { status: 403 });

      const canEdit = session.role === "admin" || found.note.author === session.role;
      const zoomMode = url.searchParams.get("zoom") === "1";

      if (request.method === "GET") {
        if (!canEdit) return renderViewNote(request, env, session.role, found.note);
        const locEntry = found.note.location_id ? await findLocationById(env, found.note.location_id) : null;
        return renderEditNote(request, env, session.role, found.note, locEntry?.location || null, {
          zoomMode,
        });
      }

      if (request.method !== "POST") return new Response("Method not allowed", { status: 405 });
      if (!canEdit) return new Response("Forbidden", { status: 403 });

      const form = await request.formData();
      const nextTitle = String(form.get("title") || "").trim();
      const nextDate = String(form.get("date") || "").trim();
      const nextPrivate = form.get("private") === "1" || form.get("private") === "true";
      const isZoomSubmit = form.get("zoom_mode") === "1";

      const locEntry = found.note.location_id ? await findLocationById(env, found.note.location_id) : null;
      const existingLoc = locEntry?.location || null;

      if (!nextTitle || !/^\d{4}-\d{2}-\d{2}$/.test(nextDate)) {
        return renderEditNote(request, env, session.role, found.note, existingLoc, {
          zoomMode: isZoomSubmit || zoomMode,
          status: "Title and valid YYYY-MM-DD date are required.",
          httpStatus: 400,
        });
      }

      let nextWikidataId = normalizeWikidataId(form.get("wikidata_id"));
      let nextParentWikidataId = existingLoc?.parent_wikidata_id ?? null;
      let nextPlacename = existingLoc?.placename ?? null;
      let nextLat = existingLoc?.lat ?? null;
      let nextLon = existingLoc?.lon ?? null;
      let nextPlusCode = existingLoc?.plus_code ?? null;
      let nextLocationId = found.note.location_id ?? null;

      if (isZoomSubmit) {
        const shiftedParent =
          normalizeWikidataId(form.get("parent_wikidata_id")) ||
          normalizeWikidataId(existingLoc?.wikidata_id) ||
          normalizeWikidataId(found.note.wikidata_id) ||
          null;
        const parsedLat = parseOptionalCoord(form.get("lat"));
        const parsedLon = parseOptionalCoord(form.get("lon"));
        const parsedPlacename = String(form.get("placename") || "").trim() || null;
        const parsedPlusCode = String(form.get("plus_code") || "").trim() || null;

        if (parsedLat === "invalid" || parsedLon === "invalid") {
          return renderEditNote(request, env, session.role, found.note, existingLoc, {
            zoomMode: true,
            status: "Invalid lat/lon value.",
            httpStatus: 400,
          });
        }

        nextWikidataId = null;
        nextParentWikidataId = shiftedParent;
        nextPlacename = parsedPlacename;
        nextLat = parsedLat;
        nextLon = parsedLon;
        nextPlusCode = parsedPlusCode;

        const targetLocId = existingLoc?.id || generateBase36Id(8);
        const locObj = {
          id: targetLocId,
          placename: nextPlacename,
          wikidata_id: null,
          parent_wikidata_id: nextParentWikidataId,
          plus_code: nextPlusCode,
          lat: nextLat,
          lon: nextLon,
          created_by: existingLoc?.created_by || session.role,
        };
        const putLoc = await putJsonFile(
          env,
          `${LOCATIONS_DIR}/${targetLocId}.json`,
          locObj,
          existingLoc ? locEntry.sha : null,
          `Zoom in location ${targetLocId} for note ${id}`
        );
        if (!putLoc.ok) {
          return renderEditNote(request, env, session.role, found.note, existingLoc, {
            zoomMode: true,
            status: putLoc.error,
            httpStatus: 500,
          });
        }
        nextLocationId = targetLocId;
      } else {
        const storedWikidataId = normalizeWikidataId(existingLoc?.wikidata_id);
        const hasResolvedWikidata = Boolean(
          existingLoc &&
            nextWikidataId !== null &&
            storedWikidataId === nextWikidataId &&
            existingLoc.placename &&
            existingLoc.lat !== null &&
            existingLoc.lon !== null
        );

        const submittedPlacename = String(form.get("placename") || "").trim();
        if (nextWikidataId && existingLoc?.wikidata_id && submittedPlacename) {
          nextPlacename = submittedPlacename;
        }

        if (nextWikidataId && !hasResolvedWikidata) {
          const wd = await fetchWikidataLocation(nextWikidataId);
          if (!wd.ok) {
            return renderEditNote(request, env, session.role, found.note, existingLoc, {
              status: wd.error,
              httpStatus: 502,
            });
          }
          nextPlacename = wd.placename;
          nextLat = wd.lat;
          nextLon = wd.lon;

          const targetLocId = existingLoc?.id || generateBase36Id(8);
          const locObj = {
            id: targetLocId,
            placename: nextPlacename,
            wikidata_id: nextWikidataId,
            parent_wikidata_id: nextParentWikidataId,
            plus_code: nextPlusCode,
            lat: nextLat,
            lon: nextLon,
            created_by: existingLoc?.created_by || session.role,
          };
          const putLoc = await putJsonFile(
            env,
            `${LOCATIONS_DIR}/${targetLocId}.json`,
            locObj,
            existingLoc ? locEntry.sha : null,
            `Sync location ${targetLocId} from ${nextWikidataId}`
          );
          if (!putLoc.ok) {
            return renderEditNote(request, env, session.role, found.note, existingLoc, {
              status: putLoc.error,
              httpStatus: 500,
            });
          }
          nextLocationId = targetLocId;
        } else if (existingLoc && submittedPlacename && submittedPlacename !== existingLoc.placename) {
          const locObj = {
            ...existingLoc,
            placename: submittedPlacename,
          };
          const putLoc = await putJsonFile(
            env,
            locEntry.path,
            locObj,
            locEntry.sha,
            `Update placename for location ${existingLoc.id}`
          );
          if (!putLoc.ok) {
            return renderEditNote(request, env, session.role, found.note, existingLoc, {
              status: putLoc.error,
              httpStatus: 409,
            });
          }
          nextPlacename = submittedPlacename;
        }
      }

      // Immutable fields (id, author, body) stay verbatim from disk
      const updatedNote = {
        ...found.note,
        title: nextTitle,
        date: nextDate,
        private: nextPrivate,
        wikidata_id: nextWikidataId,
        location_id: nextLocationId,
      };
      const nextPath = `${NOTES_DIR}/${nextDate}-${id}.json`;

      if (nextPath === found.path) {
        const put = await putJsonFile(env, found.path, updatedNote, found.sha, `Update note ${id}`);
        if (!put.ok) {
          return renderEditNote(request, env, session.role, found.note, existingLoc, {
            status: put.error,
            httpStatus: 409,
          });
        }
      } else {
        const putNew = await putJsonFile(env, nextPath, updatedNote, null, `Move note ${id} to ${nextDate}`);
        if (!putNew.ok) {
          return renderEditNote(request, env, session.role, found.note, existingLoc, {
            status: putNew.error,
            httpStatus: 409,
          });
        }
        const delOld = await deleteFile(env, found.path, found.sha, `Remove old path for note ${id}`);
        if (!delOld.ok) {
          return renderEditNote(request, env, session.role, updatedNote, existingLoc, {
            status: delOld.error,
            httpStatus: 500,
          });
        }
      }

      const refreshedLoc = nextLocationId ? (await findLocationById(env, nextLocationId))?.location || null : null;
      return renderEditNote(request, env, session.role, updatedNote, refreshedLoc, {
        status: "Note updated.",
        httpStatus: 200,
      });
    }

    return new Response("Not found", { status: 404 });
  },
};

async function fetchWikidataLocation(qid) {
  const endpoint = `https://www.wikidata.org/w/api.php?action=wbgetentities&ids=${encodeURIComponent(qid)}&props=labels|claims&languages=en&format=json&origin=*`;
  const res = await fetch(endpoint, {
    headers: {
      Accept: "application/json",
      "User-Agent": "minimal-worker-log/1.0 (Cloudflare Worker)",
    },
  });
  if (!res.ok) return { ok: false, error: `Wikidata API error (${res.status}).` };

  const data = await res.json();
  const entity = data?.entities?.[qid];
  if (!entity || Object.prototype.hasOwnProperty.call(entity, "missing")) {
    return { ok: false, error: `Wikidata entity ${qid} not found.` };
  }

  const placename = entity.labels?.en?.value || null;
  const coordsClaim = entity.claims?.P625?.[0]?.mainsnak?.datavalue?.value;
  const lat = typeof coordsClaim?.latitude === "number" ? coordsClaim.latitude : null;
  const lon = typeof coordsClaim?.longitude === "number" ? coordsClaim.longitude : null;

  return { ok: true, placename, lat, lon };
}

function normalizeWikidataId(raw) {
  const s = String(raw || "").trim().toUpperCase();
  return /^Q\d+$/.test(s) ? s : null;
}

function parseOptionalCoord(raw) {
  const s = String(raw ?? "").trim();
  if (!s) return null;
  const n = Number(s);
  return Number.isFinite(n) ? n : "invalid";
}

async function findLocationById(env, id) {
  const cleanId = String(id || "").trim().toLowerCase();
  if (!/^[0-9a-z]{8}$/.test(cleanId)) return null;
  const path = `${LOCATIONS_DIR}/${cleanId}.json`;
  const file = await getJsonFile(env, path);
  return file.exists ? { path, sha: file.sha, location: file.note } : null;
}

function homeHref(role) {
  return role === "admin" ? "/log/admin" : "/log/user";
}

function topBarHtml(role) {
  return (
    `<p><a href="/log/logout">logout</a> (${escapeHtml(role)})<br>` +
    `<a href="${homeHref(role)}">back</a></p>`
  );
}

async function loadTemplate(request, env, assetPath, fallbackBody) {
  try {
    const res = await env.ASSETS.fetch(new Request(new URL(assetPath, request.url)));
    if (res && res.ok) {
      const text = await res.text();
      if (text.trim()) return text;
    }
  } catch {}
  return `<!DOCTYPE html><html lang="en"><body style="font-family:sans-serif;max-width:680px;margin:40px auto">${fallbackBody}</body></html>`;
}

function todayUtcDate() {
  return new Date().toISOString().slice(0, 10);
}

function generateBase36Id(length = 8) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  const alphabet = "0123456789abcdefghijklmnopqrstuvwxyz";
  let out = "";
  for (let i = 0; i < length; i++) out += alphabet[bytes[i] % 36];
  return out;
}

function formatLocationLine(note) {
  const encodedNoteId = encodeURIComponent(note.id);
  if (note.location_id) {
    return `<code>${escapeHtml(note.location_id)}</code> <a href="/log/location/edit?id=${encodeURIComponent(note.location_id)}&note=${encodedNoteId}" style="margin-left:8px">edit</a>`;
  }
  return `null <a href="/log/location/wikidata?note=${encodedNoteId}" style="margin-left:8px">add</a>`;
}

function formatNoteLinks(notes, role) {
  if (!notes.length) return "<li>No notes.</li>";
  return notes
    .map((n) => {
      const isPrivate = Boolean(n.private);
      const isOwner = n.author === role;
      const isAdmin = role === "admin";
      const canEdit = isAdmin || isOwner;
      const canView = isAdmin || isOwner || !isPrivate;
      const privTag = isPrivate ? "private" : "public";
      const locTag = n.location_id ? `loc:${n.location_id}` : "loc:null";
      const meta = `${escapeHtml(n.date)} | <code>${escapeHtml(n.id)}</code> | ${escapeHtml(n.author)} | ${privTag} | ${escapeHtml(locTag)} | ${escapeHtml(n.title)}`;

      if (!canView) return `<li>[hidden] ${meta}</li>`;
      const mode = canEdit ? "edit" : "view";
      return `<li><a href="/log/note?id=${encodeURIComponent(n.id)}">[${mode}] ${meta}</a></li>`;
    })
    .join("\n");
}

function isWithinLastDays(dateStr, days) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(dateStr || ""))) return false;
  const parsed = Date.parse(`${dateStr}T00:00:00Z`);
  if (Number.isNaN(parsed)) return false;
  const now = Date.now();
  return parsed >= now - days * 24 * 60 * 60 * 1000 && parsed <= now + 24 * 60 * 60 * 1000;
}

function extractTitle(body) {
  const firstPara = body.trim().split(/\r?\n\s*\r?\n/)[0] || "";
  const lines = firstPara.split(/\r?\n/).slice(0, 15).map((l) => l.trim()).filter(Boolean);
  return lines.join(" ").slice(0, 200) || "Untitled";
}

async function listNotes(env) {
  const res = await fetch(
    `https://api.github.com/repos/${GITHUB_OWNER}/${GITHUB_REPO}/contents/${NOTES_DIR}?ref=${encodeURIComponent(GITHUB_BRANCH)}`,
    { headers: githubHeaders(env) }
  );
  if (!res.ok) return [];
  const entries = await res.json();
  if (!Array.isArray(entries)) return [];

  const jsonFiles = entries.filter((e) => e.type === "file" && e.name.endsWith(".json"));
  const notes = await Promise.all(
    jsonFiles.map(async (f) => {
      const file = await getJsonFile(env, f.path);
      return file.exists ? file.note : null;
    })
  );
  return notes.filter(Boolean).sort((a, b) => b.date.localeCompare(a.date));
}

async function findNoteById(env, id) {
  const res = await fetch(
    `https://api.github.com/repos/${GITHUB_OWNER}/${GITHUB_REPO}/contents/${NOTES_DIR}?ref=${encodeURIComponent(GITHUB_BRANCH)}`,
    { headers: githubHeaders(env) }
  );
  if (!res.ok) return null;
  const entries = await res.json();
  const match = Array.isArray(entries)
    ? entries.find((e) => e.type === "file" && e.name.endsWith(`-${id}.json`))
    : null;
  if (!match) return null;
  const file = await getJsonFile(env, match.path);
  return file.exists ? { path: match.path, sha: file.sha, note: file.note } : null;
}

function githubHeaders(env) {
  return {
    Authorization: `Bearer ${env.GITHUB_PAT}`,
    Accept: "application/vnd.github+json",
    "User-Agent": "cf-worker-role-gate",
    "X-GitHub-Api-Version": "2022-11-28",
  };
}

async function getJsonFile(env, path) {
  const url = `https://api.github.com/repos/${GITHUB_OWNER}/${GITHUB_REPO}/contents/${encodePath(path)}?ref=${encodeURIComponent(GITHUB_BRANCH)}`;
  const res = await fetch(url, { headers: githubHeaders(env) });
  if (!res.ok) return { exists: false };
  const data = await res.json();
  return { exists: true, sha: data.sha, note: JSON.parse(decodeBase64Utf8(data.content)) };
}

async function putJsonFile(env, path, obj, sha, message) {
  const url = `https://api.github.com/repos/${GITHUB_OWNER}/${GITHUB_REPO}/contents/${encodePath(path)}`;
  const res = await fetch(url, {
    method: "PUT",
    headers: { ...githubHeaders(env), "Content-Type": "application/json" },
    body: JSON.stringify({
      message,
      content: encodeBase64Utf8(JSON.stringify(obj, null, 2) + "\n"),
      branch: GITHUB_BRANCH,
      ...(sha ? { sha } : {}),
    }),
  });
  if (!res.ok) return { ok: false, error: `GitHub write error (${res.status}): ${await res.text()}` };
  return { ok: true };
}

async function deleteFile(env, path, sha, message) {
  const url = `https://api.github.com/repos/${GITHUB_OWNER}/${GITHUB_REPO}/contents/${encodePath(path)}`;
  const res = await fetch(url, {
    method: "DELETE",
    headers: { ...githubHeaders(env), "Content-Type": "application/json" },
    body: JSON.stringify({ message, sha, branch: GITHUB_BRANCH }),
  });
  if (!res.ok) return { ok: false, error: `GitHub delete error (${res.status}): ${await res.text()}` };
  return { ok: true };
}

function encodePath(path) {
  return path.split("/").filter(Boolean).map(encodeURIComponent).join("/");
}

function decodeBase64Utf8(b64) {
  const bin = atob((b64 || "").replace(/\n/g, ""));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

function encodeBase64Utf8(text) {
  const bytes = new TextEncoder().encode(text);
  const chunkSize = 0x8000;
  let bin = "";
  for (let i = 0; i < bytes.length; i += chunkSize) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
  }
  return btoa(bin);
}

function render(html, vars) {
  return html.replace(/\{\{(\w+)\}\}/g, (_, key) =>
    Object.prototype.hasOwnProperty.call(vars, key) ? String(vars[key]) : ""
  );
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function renderLogin(request, env, status = "", httpStatus = 200, clearCookie = false) {
  const tpl = await loadTemplate(request, env, "/login.html", "");
  const html = render(tpl, { STATUS: status ? escapeHtml(status) : "" });
  const headers = { "Content-Type": "text/html; charset=utf-8" };
  if (clearCookie) headers["Set-Cookie"] = clearSessionCookie(request);
  return new Response(html, { status: httpStatus, headers });
}

async function renderHome(request, env, role, status = "", httpStatus = 200) {
  const tpl = await loadTemplate(request, env, "/home.html", "");
  const html = render(tpl, {
    ROLE: escapeHtml(role),
    STATUS: status ? escapeHtml(status) : "",
  });
  return new Response(html, { status: httpStatus, headers: { "Content-Type": "text/html; charset=utf-8" } });
}

async function renderNewNote(request, env, role, status = "", httpStatus = 200) {
  const tpl = await loadTemplate(request, env, "/new_note.html", "");
  const html = render(tpl, {
    TOP_BAR: topBarHtml(role),
    STATUS: status ? escapeHtml(status) : "",
  });
  return new Response(html, { status: httpStatus, headers: { "Content-Type": "text/html; charset=utf-8" } });
}

async function renderReviewNote(request, env, role, note, _loc = null, status = "", httpStatus = 200) {
  const tpl = await loadTemplate(request, env, "/review_note.html", "");
  const html = render(tpl, {
    TOP_BAR: topBarHtml(role),
    ID: escapeHtml(note.id),
    AUTHOR: escapeHtml(note.author),
    TITLE: escapeHtml(note.title),
    DATE: escapeHtml(note.date),
    BODY: escapeHtml(note.body),
    STATUS: status ? escapeHtml(status) : "",
  });
  return new Response(html, { status: httpStatus, headers: { "Content-Type": "text/html; charset=utf-8" } });
}

async function renderNoteAdded(request, env, role, title) {
  const tpl = await loadTemplate(
    request,
    env,
    "/note_added.html",
    `<p><a href="/log/logout">logout</a> ({{ROLE}})</p><p>{{TITLE}} successfully added</p><p><a href="/log/new">add note</a><br><a href="/log/notes">view notes</a><br><a href="/log/recent">last 7 days</a></p>`
  );
  const html = render(tpl, {
    ROLE: escapeHtml(role),
    TITLE: escapeHtml(title),
  });
  return new Response(html, { headers: { "Content-Type": "text/html; charset=utf-8" } });
}

async function renderLocationWikidata(
  request,
  env,
  role,
  locId = "",
  noteId = "",
  wikidataId = "",
  status = "",
  httpStatus = 200
) {
  const tpl = await loadTemplate(request, env, "/location_wikidata.html", "");
  const params = [];
  if (locId) params.push(`id=${encodeURIComponent(locId)}`);
  if (noteId) params.push(`note=${encodeURIComponent(noteId)}`);
  const queryString = params.length ? `?${params.join("&")}` : "";

  const html = render(tpl, {
    TOP_BAR: topBarHtml(role),
    HEADING: locId ? "Edit Wikidata ID" : "Add Wikidata ID",
    QUERY_STRING: queryString,
    WIKIDATA_ID: escapeHtml(wikidataId),
    STATUS: status ? escapeHtml(status) : "",
  });
  return new Response(html, { status: httpStatus, headers: { "Content-Type": "text/html; charset=utf-8" } });
}

async function renderLocationNew(
  request,
  env,
  role,
  noteId = "",
  defaultParentWikidataId = "",
  status = "",
  httpStatus = 200
) {
  const tpl = await loadTemplate(request, env, "/location_new.html", "");
  const html = render(tpl, {
    TOP_BAR: topBarHtml(role),
    NEW_LOC_ID: escapeHtml(generateBase36Id(8)),
    DEFAULT_PARENT_WIKIDATA_ID: escapeHtml(defaultParentWikidataId),
    RETURN_QUERY: noteId ? `?note=${encodeURIComponent(noteId)}` : "",
    STATUS: status ? escapeHtml(status) : "",
  });
  return new Response(html, { status: httpStatus, headers: { "Content-Type": "text/html; charset=utf-8" } });
}

async function renderLocationEdit(request, env, role, loc, noteId = "", status = "", httpStatus = 200) {
  const tpl = await loadTemplate(request, env, "/location_edit.html", "");
  const html = render(tpl, {
    TOP_BAR: topBarHtml(role),
    ID: escapeHtml(loc.id),
    PLACENAME: escapeHtml(loc.placename ?? ""),
    WIKIDATA_ID: escapeHtml(loc.wikidata_id ?? ""),
    PARENT_WIKIDATA_ID: escapeHtml(loc.parent_wikidata_id ?? ""),
    PLUS_CODE: escapeHtml(loc.plus_code ?? ""),
    LAT: loc.lat === null || loc.lat === undefined ? "" : escapeHtml(String(loc.lat)),
    LON: loc.lon === null || loc.lon === undefined ? "" : escapeHtml(String(loc.lon)),
    RETURN_QUERY: noteId ? `&note=${encodeURIComponent(noteId)}` : "",
    STATUS: status ? escapeHtml(status) : "",
  });
  return new Response(html, { status: httpStatus, headers: { "Content-Type": "text/html; charset=utf-8" } });
}

async function renderNotesList(request, env, role, heading, assetPath, notes) {
  const tpl = await loadTemplate(request, env, assetPath, "");
  const html = render(tpl, {
    TOP_BAR: topBarHtml(role),
    NOTES_LIST: formatNoteLinks(notes, role),
  });
  return new Response(html, { headers: { "Content-Type": "text/html; charset=utf-8" } });
}

async function renderViewNote(request, env, role, note) {
  const tpl = await loadTemplate(request, env, "/view_note.html", "");
  const html = render(tpl, {
    TOP_BAR: topBarHtml(role),
    ID: escapeHtml(note.id),
    DATE: escapeHtml(note.date),
    AUTHOR: escapeHtml(note.author),
    PRIVATE: note.private ? "true" : "false",
    LOCATION_ID: escapeHtml(note.location_id ?? "null"),
    WIKIDATA_ID: escapeHtml(note.wikidata_id ?? "null"),
    TITLE: escapeHtml(note.title),
    BODY: escapeHtml(note.body),
  });
  return new Response(html, { headers: { "Content-Type": "text/html; charset=utf-8" } });
}

async function renderEditNote(request, env, role, note, loc = null, opts = {}) {
  const { zoomMode = false, status = "", httpStatus = 200 } = opts;
  const currentWikidataId = normalizeWikidataId(loc?.wikidata_id ?? note.wikidata_id);
  const currentParentWikidataId = normalizeWikidataId(loc?.parent_wikidata_id);
  const hasAnyWikidata = Boolean(currentWikidataId || currentParentWikidataId);

  if (!zoomMode && !hasAnyWikidata) {
    const tpl = await loadTemplate(request, env, "/edit_new_note.html", "");
    const html = render(tpl, {
      TOP_BAR: topBarHtml(role),
      ID: escapeHtml(note.id),
      DATE: escapeHtml(note.date),
      AUTHOR: escapeHtml(note.author),
      WIKIDATA_ID: escapeHtml(currentWikidataId ?? ""),
      PRIVATE_CHECKED: note.private ? "checked" : "",
      TITLE: escapeHtml(note.title),
      BODY: escapeHtml(note.body),
      STATUS: status ? escapeHtml(status) : "",
    });
    return new Response(html, { status: httpStatus, headers: { "Content-Type": "text/html; charset=utf-8" } });
  }

  const tpl = await loadTemplate(request, env, "/edit_note.html", "");
  const encodedId = encodeURIComponent(note.id);
  const displayWikidataId = currentWikidataId ?? currentParentWikidataId ?? "";

  let wikidataSection = "";
  let zoomFields = "";

  if (zoomMode) {
    const parentVal = currentParentWikidataId ?? currentWikidataId ?? "";
    wikidataSection =
      `<label for="placename">placename (required)</label><br>` +
      `<input id="placename" type="text" name="placename" value="${escapeHtml(loc?.placename ?? "")}" required style="width:100%" /><br><br>`;
    zoomFields =
      `<input type="hidden" name="zoom_mode" value="1" />` +
      `<input type="hidden" name="wikidata_id" value="" />` +
      `<label for="parent_wikidata_id">parent wikidata id</label><br>` +
      `<input id="parent_wikidata_id" type="text" name="parent_wikidata_id" value="${escapeHtml(parentVal)}" style="width:100%" /><br><br>` +
      `<label for="lat">lat</label><br>` +
      `<input id="lat" type="text" name="lat" value="${escapeHtml(loc?.lat ?? "")}" inputmode="decimal" style="width:100%" /><br><br>` +
      `<label for="lon">lon</label><br>` +
      `<input id="lon" type="text" name="lon" value="${escapeHtml(loc?.lon ?? "")}" inputmode="decimal" style="width:100%" /><br><br>` +
      `<label for="plus_code">Google Plus Code</label><br>` +
      `<input id="plus_code" type="text" name="plus_code" value="${escapeHtml(loc?.plus_code ?? "")}" style="width:100%" /><br><br>`;
  } else {
    wikidataSection =
      `<label for="wikidata_id">wikidata id</label><br>` +
      `<input id="wikidata_id" type="text" name="wikidata_id" value="${escapeHtml(displayWikidataId)}" style="width:70%" />` +
      `<a href="/log/note?id=${encodedId}&zoom=1" style="margin-left:10px">zoom in</a><br><br>` +
      `<label for="placename">placename (required)</label><br>` +
      `<input id="placename" type="text" name="placename" value="${escapeHtml(loc?.placename ?? "")}" required style="width:100%" /><br><br>`;
  }

  const html = render(tpl, {
    TOP_BAR: topBarHtml(role),
    ID: escapeHtml(note.id),
    DATE: escapeHtml(note.date),
    AUTHOR: escapeHtml(note.author),
    LOCATION_ID_LINE: formatLocationLine(note),
    WIKIDATA_SECTION: wikidataSection,
    ZOOM_FIELDS: zoomFields,
    PRIVATE_CHECKED: note.private ? "checked" : "",
    TITLE: escapeHtml(note.title),
    BODY: escapeHtml(note.body),
    STATUS: status ? escapeHtml(status) : "",
  });
  return new Response(html, { status: httpStatus, headers: { "Content-Type": "text/html; charset=utf-8" } });
}

async function renderDeleteConfirm(request, env, role, note, status = "", httpStatus = 200) {
  const tpl = await loadTemplate(request, env, "/delete_confirm.html", "");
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

function parseCookies(request) {
  const header = request.headers.get("Cookie") || "";
  const out = {};
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}

function isHttps(request) {
  return new URL(request.url).protocol === "https:";
}

function buildSessionCookie(request, value) {
  const parts = [`${COOKIE_NAME}=${value}`, "Path=/", `Max-Age=${SESSION_MAX_AGE}`, "HttpOnly", "SameSite=Lax"];
  if (isHttps(request)) parts.push("Secure");
  return parts.join("; ");
}

function clearSessionCookie(request) {
  const parts = [`${COOKIE_NAME}=`, "Path=/", "Max-Age=0", "HttpOnly", "SameSite=Lax"];
  if (isHttps(request)) parts.push("Secure");
  return parts.join("; ");
}

async function getSigningKey(env) {
  const material = env.COOKIE_SECRET || `${env.ADMIN_PASSWORD || ""}\0${env.USER_PASSWORD || ""}`;
  return crypto.subtle.importKey("raw", new TextEncoder().encode(material), { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
    "verify",
  ]);
}

function toBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str) {
  const pad = str.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(pad + "=".repeat((4 - (pad.length % 4)) % 4));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function signSession(role, exp, env) {
  const payload = toBase64Url(new TextEncoder().encode(JSON.stringify({ role, exp })));
  const key = await getSigningKey(env);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload)));
  return `${payload}.${toBase64Url(sig)}`;
}

async function readSession(request, env) {
  const raw = parseCookies(request)[COOKIE_NAME];
  if (!raw || !raw.includes(".")) return null;
  const [payload, sigB64] = raw.split(".", 2);
  if (!payload || !sigB64) return null;
  try {
    const key = await getSigningKey(env);
    const ok = await crypto.subtle.verify("HMAC", key, fromBase64Url(sigB64), new TextEncoder().encode(payload));
    if (!ok) return null;
    const data = JSON.parse(new TextDecoder().decode(fromBase64Url(payload)));
    if (data.role !== "user" && data.role !== "admin") return null;
    if (typeof data.exp !== "number" || data.exp <= Math.floor(Date.now() / 1000)) return null;
    return { role: data.role, exp: data.exp };
  } catch {
    return null;
  }
}

async function sha256(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return new Uint8Array(buf);
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function verifyRolePassword(role, input, env) {
  if (!input) return false;
  const secret = role === "admin" ? env.ADMIN_PASSWORD : env.USER_PASSWORD;
  if (!secret) return false;
  return timingSafeEqual(await sha256(input), await sha256(secret));
}
