# Westy fork — patches on top of upstream

This is Westy's fork of [nesquena/hermes-webui](https://github.com/nesquena/hermes-webui).
`master` tracks upstream. Westy patches live on dedicated branches, listed
here so upstream syncs do not silently drop them.

Upstream sync: GitHub **Sync fork** (or `git fetch upstream && git merge upstream/master`),
then verify each patch below still applies.

## `westy/user-attribution`

Attribute WebUI sessions to the authenticated user.

- OIDC logins capture the validated identity (email, falling back to the
  token subject) into the auth session (`auth_type="oidc"`), and
  `/api/auth/status` reports `user` for OIDC sessions the same way it does
  for trusted-header logins.
- Optional hosted-domain restriction: `webui_oidc.hd` /
  `HERMES_WEBUI_OIDC_HD` adds the `hd` parameter to the authorization
  request, so Google returns the `hd` claim in the ID token (required for
  `allow_claim: hd` domain gating) and the account chooser stays scoped to
  the Workspace domain.
- `/api/session/new` records the authenticated username on the session
  (`Session.created_by`, persisted in the sidecar; `null` for password /
  no-auth deployments).
- `api/state_sync.sync_session_identity()` stamps `user_id` /
  `display_name` / `origin_json` onto the session's `state.db` row from the
  streaming path, **before** the Agent's first write — the Agent store fills
  `user_id` only on a row's first insert and never backfills it later. Not
  gated by `sync_to_insights`; a no-op without a username and for ephemeral
  (`/btw`) turns.
- Sidebar rows show a creator chip (email local part; full address in the
  tooltip) when `created_by` is set.

Touch points: `api/routes.py` (OIDC callback, `/api/auth/status`,
`/api/session/new`), `api/models.py` (`Session.created_by`, `compact()`,
`new_session()`), `api/state_sync.py`, `api/streaming.py` (one call before
`run_conversation`), `static/sessions.js` (chip), and
`tests/test_westy_user_attribution.py`.
