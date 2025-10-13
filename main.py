import time
import typer

from modules import (
    anomaly_detection,
    dynamic_analysis,
    explainability,
    sequence_model,
    static_analysis,
)


app = typer.Typer(help="Hybrid Behavioural Security Analysis Tool for Android APKs")

VERSION = "0.1.0"


@app.command()
def analyze(apk_path: str):
    """Analyze an APK for suspicious behavioral patterns."""

    typer.secho(
        f"\nStarting Analysis for: {apk_path}", fg=typer.colors.BRIGHT_BLUE, bold=True
    )

    typer.echo("\n[1] Static Analysis")
    static_data = static_analysis.run(apk_path)
    time.sleep(1)

    typer.echo("\n[2] Dynamic Analysis")
    log_data = dynamic_analysis.run(apk_path)
    time.sleep(1)

    typer.echo("\n[3] Sequence Extraction")
    sequences = sequence_model.extract(log_data)
    time.sleep(1)

    typer.echo("\n[4] Anomaly Detection")
    verdict = anomaly_detection.detect(sequences)
    time.sleep(1)

    typer.echo("\n[5] Explainability & Reporting")
    report = explainability.generate(verdict, static_data)
    time.sleep(1)

    typer.secho("\nAnalysis Complete!", fg=typer.colors.GREEN, bold=True)
    typer.echo(report)


@app.command()
def train(dataset_path: str = "data/"):
    """(Future) Train anomaly detection model on benign APK dataset."""
    typer.echo(f"Training placeholder - will use data from: {dataset_path}")
    typer.secho("Model training module coming soon.", fg=typer.colors.YELLOW)


@app.command()
def report():
    """Show latest analysis report."""
    typer.echo("Displaying demo report:\n")
    with open("results/reports/demo_report.txt", "r") as f:
        typer.echo(f.read())


@app.command()
def version():
    """Display current tool version."""
    typer.secho(
        f"Behavioural Security Tool v{VERSION}", fg=typer.colors.CYAN, bold=True
    )


if __name__ == "__main__":
    app()
