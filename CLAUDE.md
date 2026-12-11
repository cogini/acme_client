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
- `config/test.exs` holds a fixed test account key; tests make no network calls. The `.envrc` sets `ACME_CLIENT_ACCOUNT_KEY` / `ACME_CLIENT_ACCOUNT_KID` for the Let's Encrypt **staging** directory, which `config/dev.exs` reads for interactive use in `iex -S mix`.
- Tesla's logger config is compile-time: after changing it, run `mix deps.clean --build tesla && mix deps.compile tesla`.
- Versions are pinned in `.tool-versions`; `mix.exs` requires Elixir `~> 1.20`.

## Architecture

- **`AcmeClient`** (`lib/acme_client.ex`): the stateless public API. Every ACME call takes an `AcmeClient.Session` and returns `{:ok, session, result}` / `{:error, session, reason}`. The session carries the replay nonce, which changes on every response, so callers must always thread the **returned** session into the next call. `create_session/1` = `new_session/1` (builds the Tesla client, fetches the directory) + `new_nonce/1`; with no options it reads `directory_url`, `account_key`, `account_kid` from the `:acme_client` app env.
  - Signed requests use JOSE JWS (ES256) with `kid` = account URL. `post_as_get/3` is the core signed-request helper; it retries automatically on `badNonce`.
  - Client-side rate limiting via `ExRated`, keyed by `session.rate_limit_*` (defaults: id `"http"`, 10 per 1000 ms); throttling returns `{:error, session, :throttled}`.
  - Tesla middleware stack includes OpenTelemetry and JSON (also decoding `application/problem+json`). The dev/test adapter is Hackney, which is a dev/test-only dependency: library users supply their own adapter.
- **`AcmeClient.Session`**: plain struct (key, kid, Tesla client, nonce, directory URL map, callback module, rate-limit settings).
- **`AcmeClient.Poller`**: a `:temporary` GenServer per order that drives it through the RFC8555 state machine (pending → ready → processing → valid/invalid) by polling on a timer (default 60 s, first tick randomized to spread load). The order is created synchronously *before* the Poller starts. Pollers register under `{:via, Registry, {AcmeClient.Registry, domain}}`, but this app's supervision tree (`AcmeClient.Application`) starts nothing, so the host application must start `AcmeClient.Registry` and supervise pollers. App-specific behavior is delegated to a callback module (`cb_mod`) through `apply/3`, with no formal `@behaviour`. Read `poller.ex` for the functions it expects (`init/1`, `publish_challenge_responses/1`, `get_csr/1`, `process_certificate/2`, `ack_order/1`, `invalid_order/1`, `handle_finalization_error/2`).
- **`AcmeClient.Crypto`**: CSR and private-key generation (via `x509`).
- **`AcmeClient.Plug`**: serves `/.well-known/acme-challenge/<token>` from a file holding an Erlang-term-encoded (`:erlang.term_to_binary`) map of token → response. The default path is the compile-time `:http_responses_path` config.
- `priv/repo/migrations` and the commented-out Ecto config are leftovers: there is no Repo or Ecto dependency.
