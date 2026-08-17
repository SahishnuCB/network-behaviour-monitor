defmodule NbmDashboardWeb.PageController do
  use NbmDashboardWeb, :controller

  @analysis_file "../data/analysis_result.json"

  def home(conn, _params) do
    analysis_result =
      @analysis_file
      |> File.read!()
      |> Jason.decode!()

    render(conn, :home, analysis_result: analysis_result)
  end

  def run_analysis(conn, _params) do
    project_root = Path.expand("..", File.cwd!())

    capture_script =
      Path.join(project_root, "src/capture_packets.py")

    analysis_script =
      Path.join(project_root, "src/main.py")

    with {capture_output, 0} <-
          System.cmd(
            "py",
            [capture_script],
            cd: project_root,
            stderr_to_stdout: true
          ),
        {analysis_output, 0} <-
          System.cmd(
            "py",
            [analysis_script],
            cd: project_root,
            stderr_to_stdout: true
          ) do
      conn
      |> put_flash(:info, "Capture and analysis completed successfully.")
      |> redirect(to: ~p"/")
    else
      {output, exit_code} ->
        conn
        |> put_flash(
          :error,
          "Run failed with exit code #{exit_code}: #{output}"
        )
        |> redirect(to: ~p"/")
    end
  end
end
