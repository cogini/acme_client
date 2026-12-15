# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

Elixir library (Hex package `acme_client`) implementing a client for the ACME certificate protocol ([RFC8555](https://tools.ietf.org/html/rfc8555)), as used by Let's Encrypt. Built for bulk certificate registration with HTTP-01 and DNS-01 validation. Let's Encrypt diverges from RFC8555 in places (e.g. no API to list an account's outstanding orders): see https://github.com/letsencrypt/boulder/blob/master/docs/acme-divergences.md.

## Commands

```console
mix deps.get                    # or: mix setup
mix compile --warnings-as-errors   # CI compiles this way
mix test
mix test test/acme_client_account_test.exs       # single file
mix test test/acme_client_account_test.exs:5     # single test by line
mix format
mix quality                     # format check, credo, unused deps, deps.audit, dialyzer (runs in MIX_ENV=test)
mix quality.ci                  # CI variant
mix coveralls.html              # coverage
mix docs
```

- Tests write JUnit XML to `_build/test/junit-reports/` (configured in `test/test_helper.exs` and `config/test.exs`).
- Test coverage is thin: a key round-trip test and the `AcmeClient` doctests. Tests make no network calls. Testcontainers is a dependency, but its startup in `test/test_helper.exs` is commented out.
- Configuration: `config/config.exs` defaults to the Let's Encrypt **production** directory; `config/dev.exs` and `config/test.exs` switch to **staging**. `config/runtime.exs` loads `.env.default`, `.env.<env>` and the OS environment (via Dotenvy) and maps `ACME_CLIENT_ACCOUNT_KID`, `ACME_CLIENT_DIRECTORY_URL` and `ACME_CLIENT_RATE_LIMIT_{ID,LIMIT,SCALE}` into the `:acme_client` app env. `ACME_CLIENT_ACCOUNT_KEY` may be raw JWK JSON (as `.envrc` sets it) or base64-encoded JSON. `LOG_LEVEL` (or `TEST_LOG_LEVEL` in test) sets the log level at runtime.
- Tesla's logger config is compile-time: after changing it, run `mix deps.clean --build tesla && mix deps.compile tesla`.
- Versions are pinned in `.tool-versions`; `mix.exs` requires Elixir `~> 1.17`. `AcmeClient.Plug` uses OTP's `:json` module, so OTP 27+ is required. The CI matrix (`.github/workflows/test.yml`) runs on push to `main` only.

## Architecture

- **`AcmeClient`** (`lib/acme_client.ex`): the stateless public API. Every ACME call takes an `AcmeClient.Session` and returns `{:ok, session, result}` / `{:error, session, reason}`. The session carries the replay nonce, which changes on every response, so callers must always thread the **returned** session into the next call. `create_session/1` = `new_session/1` (builds the Tesla client, fetches the directory) + `new_nonce/1`; with no options it reads `directory_url`, `account_key`, `account_kid` from the `:acme_client` app env.
  - Signed requests use JOSE JWS (ES256) with `kid` = account URL. `post_as_get/3` is the core signed-request helper; it retries automatically on `badNonce`.
  - Client-side rate limiting via `ExRated`, keyed by `session.rate_limit_*` (defaults: id `"acme_client"`, 10 per 1000 ms, overridable through opts or app env); throttling returns `{:error, session, :throttled}`. `new_nonce/1` shares the same bucket. `new_account/2` and `new_order/2` sign and send their own requests, bypassing both the rate limiter and the `badNonce` retry.
  - Return shapes are not uniform: transport errors come back as 2-tuples `{:error, reason}`, HTTP errors as `{:error, session, %Tesla.Env{}}`. Callers matching on HTTP status must use the 3-tuple form.
  - Tesla middleware stack includes OpenTelemetry and JSON (also decoding `application/problem+json`). The adapter is set via `config :tesla, :adapter, Tesla.Adapter.Mint`; Mint is a dev/test-only dependency, so library users supply their own adapter.
  - The account key is a `JOSE.JWK` holding the private key: redact `session.account_key` before logging a session or Poller args.
- **`AcmeClient.Session`**: plain struct (key, kid, Tesla client, nonce, directory URL map, callback module, rate-limit settings).
- **`AcmeClient.Poller`**: a `:temporary` GenServer per order that drives it through the RFC8555 state machine (pending → ready → processing → valid/invalid) by polling on a timer (default 60 s, first tick randomized to spread load). The order is created synchronously *before* the Poller starts. Pollers register under `{:via, Registry, {AcmeClient.Registry, domain}}`, but this app's supervision tree (`AcmeClient.Application`) starts nothing, so the host application must start `AcmeClient.Registry` and supervise pollers. App-specific behavior is delegated to a callback module (`cb_mod`) through `apply/3`, with no formal `@behaviour`. Read `poller.ex` for the functions it expects (`init/1`, `publish_challenge_responses/1`, `get_csr/1`, `process_certificate/2`, `ack_order/1`, `invalid_order/1`, `handle_finalization_error/2`).
  - State lives in a plain map. Each step schedules the next with `Process.send_after(self(), :timeout, ms)` and returns `{:noreply, state}`; `handle_info(:timeout, ...)` clauses are selected by `status`, `session` (`nil` forces a new session), `challenge_responses` and `dns_records`. Every non-stop path must schedule exactly one timer: none stalls the Poller, two start a duplicate polling loop. `get_order_status/1` returns either `{:ok, session, order}` or a ready-made `{:noreply, state}` (timer already scheduled, on a status transition or error), which callers pass through with `with`.
  - In practice the Poller only handles DNS-01: it builds `dns-01` responses, checks NS records against the `valid_ns` arg (skipped when it is empty), waits for the TXT records to appear, and then notifies the server.
- **`AcmeClient.Crypto`**: CSR and private-key generation (via `x509`).
- **`AcmeClient.Plug`**: serves `/.well-known/acme-challenge/<token>` from a JSON file holding a token → response object, re-read on every request; other paths pass through untouched. The file path is the plug's init option, or else the compile-time `:http_challenge_responses_path` config (default `/var/lib/acme-client/http_challenge_responses.json`).
- `priv/repo/migrations` and the commented-out Ecto config are leftovers: there is no Repo or Ecto dependency.
