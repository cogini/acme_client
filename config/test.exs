import Config

config :acme_client,
  # Staging ACME server URL
  directory_url: "https://acme-staging-v02.api.letsencrypt.org/directory",
  account_key:
    "{\"alg\":\"ES256\",\"crv\":\"P-256\",\"d\":\"CBbzro67SpHuMdKDvCdWlAGrVa-FPpFQYZWSPwwiO-4\",\"kty\":\"EC\",\"use\":\"sig\",\"x\":\"pZdm5JkVjULRH0RyJFxsc8BIXm0bRMHJBsuaN5aeSIA\",\"y\":\"GUWG_WobuxqZj6xpa3FC8zLIAA5UR0nptG3QO3d2dfM\"}"

config :junit_formatter,
  report_dir: "#{Mix.Project.build_path()}/junit-reports",
  automatic_create_dir?: true,
  # print_report_file: true,
  # prepend_project_name?: true,
  include_filename?: true,
  include_file_line?: true

config :logger, :default_formatter,
  format: "$time $metadata[$level] $message\n",
  metadata: [:pid, :file, :line]

config :logger,
  level: :warning,
  always_evaluate_messages: true

# config :tesla, adapter: Tesla.Adapter.Hackney
config :tesla, :adapter, Tesla.Adapter.Mint

# Configure Tesla logging
config :tesla, Tesla.Middleware.Logger, debug: true

# Logging configuration is evaluated at compile time, so Tesla must be
# recompiled for the configuration to take effect:
#   mix deps.clean --build tesla
#   mix deps.compile tesla
