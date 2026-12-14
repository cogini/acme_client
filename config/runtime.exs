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
  {"ACME_CLIENT_ACCOUNT_KID", :string, :acme_client, :account_kid},
  {"ACME_CLIENT_DIRECTORY_URL", :string, :acme_client, :directory_url},
  {"ACME_CLIENT_RATE_LIMIT_ID", :string, :acme_client, :rate_limit_id},
  {"ACME_CLIENT_RATE_LIMIT_LIMIT", :integer, :acme_client, :rate_limit_limit},
  {"ACME_CLIENT_RATE_LIMIT_SCALE", :integer, :acme_client, :rate_limit_scale}
]

for {env, type, app, key} <- env_config, env!(env, :string, nil) do
  config(app, [{key, env!(env, type)}])
end

# for {env, type, app, parent_key, key} <- env_config, env!(env, :string, nil) do
#   config(app, parent_key, [{key, env!(env, type)}])
# end

# ACME account private key
case env!("ACME_CLIENT_ACCOUNT_KEY", :string, nil) do
  nil ->
    :ok

  # Handle JSON string representation of the key
  "{" <> _rest = account_key ->
    config :acme_client, account_key: account_key

  # Handle Base64-encoded key
  account_key ->
    config :acme_client, account_key: Base.decode64!(account_key)
end
