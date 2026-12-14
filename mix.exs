defmodule AcmeClient.MixProject do
  use Mix.Project

  @github "https://github.com/cogini/acme_client"
  @version "0.1.0"

  def project do
    [
      aliases: aliases(),
      app: :acme_client,
      deps: deps(),
      description: description(),
      dialyzer: [
        plt_add_apps: [
          :ex_unit,
          :mix,
          :public_key
        ],
        # plt_add_deps: true,
        # flags: ["-Werror_handling", "-Wrace_conditions"],
        # flags: ["-Wunmatched_returns", :error_handling, :race_conditions, :underspecs],
        ignore_warnings: ".dialyzer_ignore.exs"
      ],
      docs: docs(),
      elixir: "~> 1.17",
      elixirc_paths: elixirc_paths(Mix.env()),
      homepage_url: @github,
      package: package(),
      source_url: @github,
      start_permanent: Mix.env() not in [:dev, :test],
      test_coverage: [tool: ExCoveralls],
      version: @version
    ]
  end

  defp aliases do
    [
      setup: ["deps.get"],
      # setup: ["deps.get", "ecto.setup"],
      # "ecto.setup": ["ecto.create", "ecto.migrate", "run priv/repo/seeds.exs"],
      # "ecto.reset": ["ecto.drop", "ecto.setup"],
      # test: ["ecto.create --quiet", "ecto.migrate --quiet", "test"],
      quality: [
        "format --check-formatted",
        "credo --mute-exit-status",
        # "xref graph --label compile-connected --fail-above 0",
        # Run `mix deps.clean --unlock --unused` to clean things identified below
        "deps.unlock --check-unused",
        # "hex.outdated",
        # "hex.audit",
        "deps.audit --ignore-package-names hackney,earmark",
        # "deps.audit",
        # "sobelow --exit",
        "dialyzer --quiet-with-result"
      ],
      "quality.ci": [
        "format --check-formatted",
        # "deps.unlock --check-unused",
        # "hex.outdated",
        # "hex.audit",
        # "deps.audit --ignore-package-names cowlib",
        "deps.audit --ignore-package-names hackney,earmark",
        "credo --mute-exit-status --all",
        "dialyzer --quiet-with-result"
      ]
    ]
  end

  def application do
    [
      extra_applications: [:logger] ++ extra_applications(Mix.env()),
      mod: {AcmeClient.Application, []}
    ]
  end

  def cli do
    [
      preferred_envs: [
        coveralls: :test,
        "coveralls.detail": :test,
        "coveralls.post": :test,
        "coveralls.html": :test,
        "coveralls.lcov": :test,
        quality: :test,
        "quality.ci": :test
      ]
    ]
  end

  defp deps do
    [
      {:castore, "~> 1.0"},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false},
      {:dotenvy, "~> 1.2.0", only: [:dev, :test], runtime: false},
      {:earmark, "~> 1.4", only: [:dev, :test], runtime: false},
      {:ex_doc, "~> 0.40.0", only: :dev, runtime: false},
      {:ex_rated, "~> 2.1"},
      {:excoveralls, "~> 0.18.0", only: [:dev, :test], runtime: false},
      {:idna, "~> 8.0", override: true},
      # {:hackney, "~> 1.17", only: [:dev, :test]},
      {:jason, "~> 1.2"},
      {:jose, "~> 1.11"},
      {:junit_formatter, "~> 3.3", only: [:dev, :test], runtime: false},
      # dep of mix_audit
      {:yaml_elixir, "~> 2.13", only: [:dev, :test], runtime: false, override: true},
      {:mint, "~> 1.11", only: [:dev, :test], runtime: false, override: true},
      {:mix_audit, "~> 2.0", only: [:dev, :test], runtime: false},
      {:opentelemetry_api, "~> 1.4"},
      # {:opentelemetry_ecto, "~> 1.2"},
      {:opentelemetry_tesla, "~> 2.5"},
      {:plug, "~> 1.16"},
      {:sobelow, "~> 0.13", only: [:dev, :test], runtime: false},
      {:styler, "~> 1.12.0", only: [:dev, :test], runtime: false},
      {:testcontainers, "~> 2.4", only: [:dev, :test], runtime: false},
      # {:telemetry, "~> 1.0"},
      {:tesla, "~> 1.23"},
      {:x509, "~> 0.9.0"}
    ]
  end

  defp description do
    "Client for ACME certificate management protocol RFC8555"
  end

  defp extra_applications(:dev), do: [:tools, :hackney]
  defp extra_applications(:test), do: [:tools, :hackney]
  defp extra_applications(_), do: []

  defp elixirc_paths(:dev), do: ["lib", "test/support"]
  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  defp package do
    [
      description: description(),
      maintainers: ["Jake Morrison"],
      licenses: ["Apache-2.0"],
      links: %{
        "Changelog" =>
          "#{@github}/blob/#{@version}/CHANGELOG.md##{String.replace(@version, ".", "")}",
        "GitHub" => @github
      }
    ]
  end

  defp docs do
    [
      main: "readme",
      source_url: @github,
      source_ref: @version,
      extras: [
        "README.md",
        "CHANGELOG.md": [title: "Changelog"],
        "LICENSE.md": [title: "License (Apache-2.0)"],
        "CONTRIBUTING.md": [title: "Contributing"],
        "CODE_OF_CONDUCT.md": [title: "Code of Conduct"]
      ],
      # api_reference: false,
      source_url_pattern: "#{@github}/blob/master/%{path}#L%{line}"
    ]
  end
end
