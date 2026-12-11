import Config

config :acme_client,
  # Session defaults
  # Production ACME server URL
  directory_url: "https://acme-v02.api.letsencrypt.org/directory",
  # Staging is `https://acme-staging-v02.api.letsencrypt.org/directory`
  # Cached result of calling `directory/0` to avoid unnecessary requests to the ACME server
  # directory: 
  # account_kid: 
  # account_key: 
  # Name of ExRated bucket
  rate_limit_id: "acme_client",
  # Rate limit requests to server to 10 requests per 1000 ms (1 sec)
  rate_limit_limit: 10,
  rate_limit_scale: 1000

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
