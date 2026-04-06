import json
import os
import csv
from datetime import datetime
from typing import List

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich import box

from fastsech.checker import SubdomainResult


console = Console()

RISK_COLORS = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "green",
    "unknown": "dim",
}

RISK_ICONS = {
    "critical": "🚨",
    "high": "⚠️ ",
    "medium": "🔶",
    "low": "✅",
    "unknown": "❓",
}


def print_banner():
    banner = r"""
███████╗ █████╗ ███████╗████████╗███████╗███████╗ ██████╗██╗  ██╗
██╔════╝██╔══██╗██╔════╝╚══██╔══╝██╔════╝██╔════╝██╔════╝██║  ██║
█████╗  ███████║███████╗   ██║   ███████╗█████╗  ██║     ███████║
██╔══╝  ██╔══██║╚════██║   ██║   ╚════██║██╔══╝  ██║     ██╔══██║
██║     ██║  ██║███████║   ██║   ███████║███████╗╚██████╗██║  ██║
╚═╝     ╚═╝  ╚═╝╚══════╝   ╚═╝   ╚══════╝╚══════╝ ╚═════╝╚═╝  ╚═╝
    """
    console.print(banner, style="bold cyan")
    console.print(
        "    [dim]v1.0 — Fast Subdomain Scanner with Local AI[/dim]",
        justify="center",
    )
    console.print()


def print_result_live(result: SubdomainResult):
    color = RISK_COLORS.get(result.risk_level, "white")
    icon = RISK_ICONS.get(result.risk_level, "❓")

    parts = []
    if result.https_status:
        parts.append(f"HTTPS:{result.https_status}")
    elif result.http_status:
        parts.append(f"HTTP:{result.http_status}")
    if result.ip_addresses:
        parts.append(f"IP:{result.ip_addresses[0]}")
    if result.ssl_valid:
        parts.append("SSL:✓")

    status = " | ".join(parts)
    console.print(
        f"  {icon} [{color}]{result.full_domain:<45}[/{color}] [dim]{status}[/dim]"
    )

    if result.http_title:
        console.print(
            f"      [italic dim]Title: {result.http_title[:60]}[/italic dim]"
        )


def print_results_table(results: List[SubdomainResult]):
    if not results:
        console.print("[yellow]No subdomains found[/yellow]")
        return

    table = Table(
        box=box.ROUNDED,
        show_header=True,
        header_style="bold cyan",
        title=f"[bold]Found {len(results)} subdomains[/bold]",
        expand=True,
    )

    table.add_column("Risk", width=10, justify="center")
    table.add_column("Subdomain", min_width=30)
    table.add_column("IP", width=16)
    table.add_column("HTTP", width=6, justify="center")
    table.add_column("HTTPS", width=7, justify="center")
    table.add_column("SSL", width=4, justify="center")
    table.add_column("Tech", min_width=18)
    table.add_column("Title", min_width=25)

    for r in results:
        color = RISK_COLORS.get(r.risk_level, "white")
        icon = RISK_ICONS.get(r.risk_level, "❓")
        title = r.http_title or "-"
        if len(title) > 35:
            title = title[:35] + "..."

        table.add_row(
            Text(f"{icon} {r.risk_level.upper()}", style=color),
            Text(r.full_domain, style="bold"),
            r.ip_addresses[0] if r.ip_addresses else r.cname or "-",
            str(r.http_status) if r.http_status else "-",
            str(r.https_status) if r.https_status else "-",
            "✓" if r.ssl_valid else "✗",
            ", ".join(r.technologies[:3]) if r.technologies else "-",
            title,
        )

    console.print(table)

    critical = [r for r in results if r.risk_level in ("critical", "high")]
    if critical:
        console.print("\n[bold red]Critical / High risk details:[/bold red]")
        for r in critical:
            content = "\n".join(f"  {reason}" for reason in r.risk_reasons)
            if r.technologies:
                content += f"\n  Tech: {', '.join(r.technologies)}"
            if r.ssl_expiry:
                content += f"\n  SSL expires: {r.ssl_expiry}"
            console.print(Panel(
                content.strip(),
                title=f"[bold red]{r.full_domain}[/bold red]",
                border_style="red",
            ))


def print_stats(stats: dict, scan_time: float):
    console.print()
    console.print(Panel(
        f"[bold]Scan Statistics[/bold]\n\n"
        f"  Time:        [cyan]{scan_time:.1f}s[/cyan]\n"
        f"  Checked:     [cyan]{stats['total_scanned']}[/cyan]\n"
        f"  Found:       [green]{stats['alive']}[/green]\n\n"
        f"  Critical:    [bold red]{stats['critical']}[/bold red]\n"
        f"  High:        [red]{stats['high']}[/red]\n"
        f"  Medium:      [yellow]{stats['medium']}[/yellow]\n"
        f"  Low:         [green]{stats['low']}[/green]\n\n"
        f"  With SSL:    [cyan]{stats['with_ssl']}[/cyan]",
        border_style="cyan",
        title="FastSech",
    ))


def print_ai_analysis(analysis):
    risk_colors = {
        "CRITICAL": "bold red",
        "HIGH": "red",
        "MEDIUM": "yellow",
        "LOW": "green",
    }
    rc = risk_colors.get(analysis.overall_risk, "white")

    console.print()
    console.print(Panel(
        f"[bold]Overall risk:[/bold] [{rc}]{analysis.overall_risk}[/{rc}]\n"
        f"[dim]Model: {analysis.model_used}[/dim]\n\n"
        f"[bold]Summary:[/bold]\n{analysis.summary}",
        title="[bold cyan]AI Security Analysis[/bold cyan]",
        border_style="cyan",
    ))

    if analysis.critical_findings:
        console.print("\n[bold red]Critical Findings:[/bold red]")
        for f in analysis.critical_findings:
            console.print(f"  • {f}")

    if analysis.attack_vectors:
        console.print("\n[bold yellow]Attack Vectors:[/bold yellow]")
        for v in analysis.attack_vectors:
            console.print(f"  → {v}")

    if analysis.recommendations:
        console.print("\n[bold green]Recommendations:[/bold green]")
        for i, r in enumerate(analysis.recommendations, 1):
            console.print(f"  {i}. {r}")

    if analysis.detailed_analysis:
        console.print("\n[bold]Detailed Analysis:[/bold]")
        console.print(f"[dim]{analysis.detailed_analysis}[/dim]")


def print_available_models(models: List[str]):
    console.print("\n[bold cyan]Installed Ollama models:[/bold cyan]")
    if not models:
        console.print("  [yellow]No models found[/yellow]")
        return
    for m in models:
        console.print(f"  • {m}")


def save_json(results: List[SubdomainResult], filepath: str):
    os.makedirs(os.path.dirname(filepath) or ".", exist_ok=True)
    data = {
        "scan_time": datetime.now().isoformat(),
        "total": len(results),
        "results": [r.to_dict() for r in results],
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    console.print(f"[green]Saved: {filepath}[/green]")


def save_csv(results: List[SubdomainResult], filepath: str):
    os.makedirs(os.path.dirname(filepath) or ".", exist_ok=True)
    fields = [
        "full_domain", "ip_addresses", "http_status",
        "https_status", "ssl_valid", "risk_level",
        "http_title", "server_header", "technologies",
    ]
    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for r in results:
            writer.writerow({
                "full_domain": r.full_domain,
                "ip_addresses": "; ".join(r.ip_addresses),
                "http_status": r.http_status or "",
                "https_status": r.https_status or "",
                "ssl_valid": r.ssl_valid,
                "risk_level": r.risk_level,
                "http_title": r.http_title or "",
                "server_header": r.server_header or "",
                "technologies": "; ".join(r.technologies),
            })
    console.print(f"[green]Saved: {filepath}[/green]")


def save_txt(results: List[SubdomainResult], filepath: str):
    os.makedirs(os.path.dirname(filepath) or ".", exist_ok=True)
    with open(filepath, "w", encoding="utf-8") as f:
        for r in results:
            f.write(f"{r.full_domain}\n")
    console.print(f"[green]Saved: {filepath}[/green]")
