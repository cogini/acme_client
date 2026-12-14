# {:ok, _} = Testcontainers.start_link()

ExUnit.configure(formatters: [JUnitFormatter, ExUnit.CLIFormatter])
ExUnit.start()
