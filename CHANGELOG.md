# Changelog

## Unreleased

### Added

- `GET /openapi.json`: an OpenAPI 3.1 description of every route (`/events`, `/audit`,
  `/notifications`, `/health`, `/openapi.json`), with request and response shapes, the
  `text/event-stream` framing of `/notifications`, and the authentication each route enforces.
  Unauthenticated, like `/health`.
- `openapi_test.go`: fails when the registered routes and the document differ, or when a
  route's declared security differs from whether it sits behind `requireBearer`.

### Changed

- `newRouter` registers through `buildMux`, which also returns the table of registered routes.
  No route, status or header changed.
