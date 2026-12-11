import Config

config :acme_client,
  # Staging ACME server URL
  directory_url: "https://acme-staging-v02.api.letsencrypt.org/directory"
  # account_key: System.get_env("ACME_CLIENT_ACCOUNT_KEY"),
  # account_kid: System.get_env("ACME_CLIENT_ACCOUNT_KID")

config :logger, :default_formatter,
  format: "$time $metadata[$level] $message\n",
  metadata: [:pid, :file, :line]

config :logger,
  level: :info,
  always_evaluate_messages: true

# config :tesla, adapter: Tesla.Adapter.Hackney
config :tesla, :adapter, Tesla.Adapter.Mint

# Configure Tesla logging
config :tesla, Tesla.Middleware.Logger, debug: true

# Logging configuration is evaluated at compile time, so Tesla must be
# recompiled for the configuration to take effect:
#   mix deps.clean --build tesla
#   mix deps.compile tesla
