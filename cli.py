#!/usr/bin/env python3

import asyncio
import os
import sys
import time
from datetime import datetime

import click
from rich.console import Console
from rich.prompt import Prompt, Confirm

console = Console()


def _validate_domain(ctx, param, value):
    if not value:
        return value
    domain = value.strip().lower()
    for prefix in ["https://", "http://", "ftp://"]:
        domain = domain.replace(prefix, "")
    domain = domain.split("/")[0].split("?")[0].lstrip("*.")
    if "." not in domain or len(domain) < 4:
        raise click.BadParameter(f"Invalid domain: '{value}'")
    return domain


@click.group(invoke_without_command=True)
@click.pass_context
def cli(ctx):
    """
    \b
    ███████╗ █████╗ ███████╗████████╗███████╗███████╗ ██████╗██╗  ██╗
    ██╔════╝██╔══██╗██╔════╝╚══██╔══╝██╔════╝██╔════╝██╔════╝██║  ██║
    █████╗  ███████║███████╗   ██║   ███████╗█████╗  ██║     ███████║
    ██╔══╝  ██╔══██║╚════██║   ██║   ╚════██║██╔══╝  ██║     ██╔══██║
    ██║     ██║  ██║███████║   ██║   ███████║███████╗╚██████╗██║  ██║
    ╚═╝     ╚═╝  ╚═╝╚══════╝   ╚═╝   ╚══════╝╚══════╝ ╚═════╝╚═╝  ╚═╝

    \b
    Fast Subdomain Scanner with Local AI Analysis
    """
    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())


@cli.command()
@click.argument("domain", callback=_validate_domain)
@click.option("-w", "--wordlist", type=click.Path(exists=True), default=None, metavar="FILE")
@click.option("-t", "--threads", default=100, show_default=True, type=click.IntRange(1, 1000))
@click.option("--timeout", default=3.0, show_default=True, type=click.FloatRange(0.5, 30.0))
@click.option("--dns", default=None, metavar="IP,IP")
@click.option("-o", "--output", default="results", show_default=True, metavar="DIR")
@click.option("--format", "output_format", type=click.Choice(["json", "csv", "txt", "all"]), default="json", show_default=True)
@click.option("--ports/--no-ports", default=False)
@click.option("--smart/--no-smart", default=False)
@click.option("--live/--no-live", default=True, show_default=True)
@click.option("--ai/--no-ai", default=False, help="Enable local AI analysis via Ollama")
@click.option("--ai-model", default=None, metavar="MODEL", help="Ollama model name (e.g. llama3, mistral, gemma)")
@click.option("--ai-host", default="http://localhost:11434", show_default=True, metavar="URL")
@click.option("-q", "--quiet", is_flag=True, default=False)
@click.version_option(version="1.0.0", prog_name="FastSech")
def scan(
    domain, wordlist, threads, timeout, dns,
    output, output_format, ports, smart, live,
    ai, ai_model, ai_host, quiet,
):
    """Scan subdomains for DOMAIN.

    \b
    Examples:
      fastsech scan example.com
      fastsech scan example.com -t 200 --ports --smart
      fastsech scan example.com --ai --ai-model mistral
      fastsech scan example.com -w wordlist.txt --format all
    """
    from fastsech.config import Config
    from fastsech.scanner import FastSechScanner
    from fastsech.reporter import (
        print_banner, print_result_live, print_results_table,
        print_stats, save_json, save_csv, save_txt,
    )

    if not quiet:
        print_banner()

    config = Config(
        THREADS=threads,
        TIMEOUT=timeout,
        DNS_SERVERS=[s.strip() for s in dns.split(",")] if dns else None,
        OLLAMA_HOST=ai_host,
        OLLAMA_MODEL=ai_model or os.getenv("OLLAMA_MODEL", "llama3"),
    )

    if not quiet:
        _print_scan_info(domain, config, wordlist, ports, smart, ai)

    def on_found(result):
        if live and not quiet:
            print_result_live(result)

    scanner = FastSechScanner(
        domain=domain,
        config=config,
        wordlist_path=wordlist,
        threads=threads,
        check_ports=ports,
        smart_mode=smart,
        on_found=on_found,
    )

    if not quiet:
        console.print("[bold cyan]Starting scan...[/bold cyan]\n")

    start_time = time.time()

    try:
        results = asyncio.run(
            scanner.run(show_progress=not live and not quiet)
        )
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted[/yellow]")
        results = scanner.results

    scan_time = time.time() - start_time

    if not results:
        console.print("\n[yellow]No subdomains found[/yellow]")
        return

    if not quiet:
        print_results_table(results)
        print_stats(scanner.get_stats(), scan_time)

    os.makedirs(output, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = os.path.join(output, f"{domain}_{ts}")

    if output_format in ("json", "all"):
        save_json(results, f"{base}.json")
    if output_format in ("csv", "all"):
        save_csv(results, f"{base}.csv")
    if output_format in ("txt", "all"):
        save_txt(results, f"{base}.txt")

    if ai:
        _run_ai_analysis(results, domain, config, base)


@cli.command("models")
@click.option("--host", default="http://localhost:11434", show_default=True)
def list_models(host):
    """Show available local AI models from Ollama."""
    from fastsech.ai_analyzer import LocalAIAnalyzer
    from fastsech.reporter import print_available_models

    analyzer = LocalAIAnalyzer(host=host)

    if not analyzer.is_available():
        console.print(
            "[red]Ollama is not running.[/red]\n"
            "Install it from [cyan]https://ollama.ai[/cyan] and start with: [cyan]ollama serve[/cyan]"
        )
        return

    models = analyzer.list_models()
    print_available_models(models)

    if not models:
        console.print(
            "\nPull a model with: [cyan]ollama pull llama3[/cyan]"
        )


@cli.command("interactive")
def interactive_mode():
    """Interactive setup wizard."""
    from fastsech.reporter import print_banner
    from fastsech.ai_analyzer import LocalAIAnalyzer, AVAILABLE_MODELS

    print_banner()
    console.print("[bold cyan]Interactive Setup[/bold cyan]\n")

    domain = Prompt.ask("[bold]Target domain[/bold]")
    domain = _validate_domain(None, None, domain)

    threads = int(Prompt.ask("Threads", default="100"))
    wordlist = Prompt.ask("Wordlist path (Enter = built-in)", default="") or None

    if wordlist and not os.path.exists(wordlist):
        console.print("[yellow]File not found, using built-in wordlist[/yellow]")
        wordlist = None

    ports = Confirm.ask("Scan ports?", default=False)
    smart = Confirm.ask("Smart mode (permutations)?", default=False)
    use_ai = Confirm.ask("Enable AI analysis?", default=False)

    ai_model = None
    ai_host = "http://localhost:11434"

    if use_ai:
        analyzer = LocalAIAnalyzer(host=ai_host)
        if not analyzer.is_available():
            console.print(
                "[red]Ollama not found. Install from https://ollama.ai[/red]"
            )
            use_ai = False
        else:
            installed = analyzer.list_models()
            if installed:
                console.print("\n[bold]Installed models:[/bold]")
                for m in installed:
                    console.print(f"  • {m}")
                ai_model = Prompt.ask("Model to use", default=installed[0])
            else:
                console.print(
                    "[yellow]No models installed.[/yellow]\n"
                    "Run: [cyan]ollama pull llama3[/cyan]"
                )
                use_ai = False

    ctx = click.get_current_context()
    ctx.invoke(
        scan,
        domain=domain,
        threads=threads,
        wordlist=wordlist,
        ports=ports,
        smart=smart,
        ai=use_ai,
        ai_model=ai_model,
        ai_host=ai_host,
        quiet=False,
        live=True,
        output="results",
        output_format="json",
        timeout=3.0,
        dns=None,
    )


@cli.command("version")
def show_version():
    """Show version and environment info."""
    from fastsech import __version__

    console.print(f"\n[bold cyan]FastSech[/bold cyan] v[bold]{__version__}[/bold]")
    console.print(f"Python {sys.version.split()[0]}\n")

    deps = {
        "aiohttp": True,
        "aiodns": True,
        "rich": True,
        "click": True,
        "requests": True,
        "ollama": False,
    }

    console.print("[bold]Dependencies:[/bold]")
    for pkg, required in deps.items():
        try:
            mod = __import__(pkg)
            ver = getattr(mod, "__version__", "?")
            console.print(f"  ✅ {pkg} {ver}")
        except ImportError:
            tag = "[red]missing[/red]" if required else "[dim]optional[/dim]"
            console.print(f"  ❌ {pkg} — {tag}")

    console.print("\n[bold]Ollama status:[/bold]")
    try:
        import requests
        resp = requests.get("http://localhost:11434/api/tags", timeout=2)
        if resp.status_code == 200:
            models = [m["name"] for m in resp.json().get("models", [])]
            console.print(f"  ✅ Running — {len(models)} model(s) installed")
            for m in models:
                console.print(f"     • {m}")
        else:
            console.print("  ⚠️  Ollama responded with unexpected status")
    except Exception:
        console.print(
            "  ❌ Not running — install from [cyan]https://ollama.ai[/cyan]"
        )


def _print_scan_info(domain, config, wordlist, ports, smart, ai):
    from rich.table import Table
    from rich import box

    table = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    table.add_column(style="dim")
    table.add_column(style="cyan bold")

    table.add_row("Target",   domain)
    table.add_row("Threads",  str(config.THREADS))
    table.add_row("Timeout",  f"{config.TIMEOUT}s")
    table.add_row("Wordlist", wordlist or "built-in")
    table.add_row("Ports",    "on" if ports else "off")
    table.add_row("Smart",    "on" if smart else "off")
    table.add_row("AI",       f"on ({config.OLLAMA_MODEL})" if ai else "off")

    console.print(table)
    console.print()


def _run_ai_analysis(results, domain, config, base_path):
    from fastsech.ai_analyzer import LocalAIAnalyzer
    from fastsech.reporter import print_ai_analysis

    analyzer = LocalAIAnalyzer(host=config.OLLAMA_HOST, model=config.OLLAMA_MODEL)

    if not analyzer.is_available():
        console.print(
            "[red]Ollama is not running.[/red]\n"
            "Start it with: [cyan]ollama serve[/cyan]"
        )
        return

    installed_models = analyzer.list_models()
    if config.OLLAMA_MODEL not in installed_models and installed_models:
        console.print(
            f"[yellow]Model '{config.OLLAMA_MODEL}' not found.[/yellow]\n"
            f"Available: {', '.join(installed_models)}\n"
            f"Or pull it: [cyan]ollama pull {config.OLLAMA_MODEL}[/cyan]"
        )
        if not Confirm.ask(f"Pull '{config.OLLAMA_MODEL}' now?", default=False):
            return
        console.print(f"Pulling {config.OLLAMA_MODEL}...")
        if not analyzer._pull_model(config.OLLAMA_MODEL):
            console.print("[red]Failed to pull model[/red]")
            return

    console.print(
        f"\n[bold cyan]Running AI analysis with {config.OLLAMA_MODEL}...[/bold cyan]"
    )

    try:
        analysis = analyzer.analyze(results, domain)
    except ConnectionError as e:
        console.print(f"[red]{e}[/red]")
        return
    except Exception as e:
        console.print(f"[red]AI error: {e}[/red]")
        return

    print_ai_analysis(analysis)

    import json
    report_path = f"{base_path}_ai.json"
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump({
            "domain": domain,
            "model": analysis.model_used,
            "overall_risk": analysis.overall_risk,
            "summary": analysis.summary,
            "critical_findings": analysis.critical_findings,
            "attack_vectors": analysis.attack_vectors,
            "recommendations": analysis.recommendations,
            "detailed_analysis": analysis.detailed_analysis,
        }, f, indent=2, ensure_ascii=False)

    console.print(f"[green]AI report saved: {report_path}[/green]")

    if Confirm.ask("\nAsk AI about results?", default=False):
        while True:
            q = Prompt.ask("\n[cyan]Question[/cyan] (q to exit)")
            if q.lower() in ("q", "quit", "exit"):
                break
            try:
                answer = analyzer.ask(q, results, domain)
                console.print(f"\n[bold]AI:[/bold] {answer}")
            except Exception as e:
                console.print(f"[red]Error: {e}[/red]")


if __name__ == "__main__":
    cli()
