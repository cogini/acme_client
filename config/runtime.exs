import Config
import Dotenvy

source([
  ".env.default",
  ".env.#{config_env()}",
  System.get_env()
])

# Set log level at runtime
if config_env() != :test and System.get_env("LOG_LEVEL") do
  config :logger,
    level: String.to_existing_atom(System.get_env("LOG_LEVEL"))
end

if config_env() == :test and System.get_env("TEST_LOG_LEVEL") do
  config :logger,
    level: String.to_existing_atom(System.get_env("TEST_LOG_LEVEL"))
end

# Optionally set values from OS environment vars
env_config = [
  {"ACME_CLIENT_ACCOUNT_KEY", :acme_client, :account_key},
  {"ACME_CLIENT_ACCOUNT_KID", :acme_client, :account_kid},
  {"ACME_CLIENT_DIRECTORY_URL", :acme_client, :directory_url},
  {"ACME_CLIENT_RATE_LIMIT_ID", :acme_client, :rate_limit_id},
  {"ACME_CLIENT_RATE_LIMIT_LIMIT", :acme_client, :rate_limit_limit},
  {"ACME_CLIENT_RATE_LIMIT_SCALE", :acme_client, :rate_limit_scale},
  {"BUGSNAG_API_KEY", :string, :bugsnag, :api_key},
  {"BUGSNAG_APP_VERSION", :string, :bugsnag, :app_version},
  {"BUGSNAG_RELEASE_STAGE", :string, :bugsnag, :release_stage},
  {"KAFKA_START", :boolean, :cert_manager, :kafka_start},
  {"LOG_SENDER", :boolean, :cert_manager, :log_sender_enabled},
  {"SENTRY_DSN", :string, :sentry, :dsn}
]

for {env, type, app, key} <- env_config, env!(env, :string, nil) do
  config(app, [{key, env!(env, type)}])
end

for {env, type, app, parent_key, key} <- env_config, env!(env, :string, nil) do
  config(app, parent_key, [{key, env!(env, type)}])
end
