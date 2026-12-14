defmodule AcmeClient.Plug do
  @moduledoc """
  Handle ACME /.well-known/acme-challenge/ requests
  """
  @app :acme_client

  @behaviour Plug

  require Logger
  import Plug.Conn

  @file_path Application.compile_env(
               @app,
               :http_challenge_responses_path,
               "/var/lib/acme-client/http_challenge_responses.json"
             )

  @impl true
  def init(path) when is_binary(path), do: path
  def init(_), do: @file_path

  @impl true
  def call(%Plug.Conn{request_path: "/.well-known/acme-challenge/" <> challenge} = conn, path) do
    with {:ok, data} <- File.read(path),
         {:ok, responses} <- decode_data(data),
         {:ok, response} <- Map.fetch(responses, challenge) do
      Logger.debug("ACME HTTP challenge response: #{inspect(challenge)} #{inspect(response)}")

      conn
      |> put_resp_content_type("application/octet-stream")
      |> send_resp(200, response)
      |> halt()
    else
      :error ->
        Logger.warning("ACME HTTP: Response not found for challenge: #{inspect(challenge)}")
        return_404(conn)

      {:error, reason} ->
        Logger.warning(
          "ACME HTTP: Failed to read challenge responses file #{path}: #{inspect(reason)}"
        )

        return_404(conn)
    end
  end

  def call(conn, _path), do: conn

  # Wrap :json.decode/1 to return success/error tuple
  defp decode_data(data) do
    responses = :json.decode(data)
    {:ok, responses}
  catch
    :error, reason ->
      {:error, reason}
  end

  defp return_404(conn) do
    conn
    |> put_resp_content_type("text/plain")
    |> resp(404, "Not Found")
    |> halt()
  end
end
