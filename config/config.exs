import Config

# config :acme_client,
#   ecto_repos: [AcmeClient.Repo]

# config :acme_client, AcmeClient.Repo,
#   database: Path.join(System.get_env("ACME_CLIENT_STATE_DIR", "/var/lib/acme-client"), "acme-client.db")

config :logger, :default_formatter,
  format: "$time $metadata[$level] $message\n",
  metadata: [:pid, :module, :function, :line]

config :logger,
  level: :info

config :tesla, :adapter, Tesla.Adapter.Mint

config :tesla, Tesla.Middleware.Logger, debug: false

# Logging configuration is evaluated at compile time, so Tesla must be
# recompiled for the above configuration to take effect:
#   mix deps.clean --build tesla
#   mix deps.compile tesla

import_config "#{config_env()}.exs"
